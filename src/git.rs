//! Thin wrappers over the `git` binary

use std::{
    collections::HashSet,
    io::{BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
};

use anyhow::{Context, Result, bail};

/// Blobs larger than this are skipped when scanning history
const MAX_BLOB_BYTES: u64 = 2 * 1024 * 1024;

fn git(root: &Path) -> Command {
    let mut cmd = Command::new("git");
    cmd.arg("-C").arg(root);
    cmd
}

/// Run git and return trimmed stdout.
pub fn run(root: &Path, args: &[&str]) -> Result<String> {
    let output = git(root)
        .args(args)
        .output()
        .context("failed to run git (is it installed?)")?;
    if !output.status.success() {
        bail!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout)
        .trim_end()
        .to_string())
}

/// Whether `root` is the top of a git work tree
pub fn is_repo(root: &Path) -> bool {
    run(root, &["rev-parse", "--show-toplevel"]).is_ok_and(|top| {
        let top = PathBuf::from(top);
        match (top.canonicalize(), root.canonicalize()) {
            (Ok(a), Ok(b)) => a == b,
            _ => false,
        }
    })
}

/// Whether the repository has at least one commit
pub fn has_commits(root: &Path) -> bool {
    run(root, &["rev-parse", "--verify", "--quiet", "HEAD"]).is_ok()
}

pub fn is_clean(root: &Path) -> Result<bool> {
    Ok(run(root, &["status", "--porcelain"])?.is_empty())
}

/// Files tracked in the index
pub fn tracked_files(root: &Path) -> Result<Vec<PathBuf>> {
    Ok(run(root, &["ls-files", "-z"])?
        .split('\0')
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .collect())
}

pub fn config_value(root: &Path, key: &str) -> Option<String> {
    run(root, &["config", "--get", key])
        .ok()
        .filter(|v| !v.is_empty())
}

pub fn current_branch(root: &Path) -> Option<String> {
    run(root, &["symbolic-ref", "--quiet", "--short", "HEAD"]).ok()
}

/// Unique `Name <email>` identities across all refs
pub fn identities(root: &Path) -> Result<Vec<String>> {
    if !has_commits(root) {
        return Ok(Vec::new());
    }
    let out = run(root, &["log", "--all", "--format=%an <%ae>%n%cn <%ce>"])?;
    let mut seen = HashSet::new();
    Ok(out
        .lines()
        .filter(|l| !l.is_empty() && seen.insert((*l).to_string()))
        .map(str::to_string)
        .collect())
}

/// A blob reachable from history, with one path it appeared at
#[derive(Debug, Clone)]
pub struct HistoryBlob {
    pub oid: String,
    pub path: PathBuf,
}

/// Every text-sized blob reachable from any ref, deduplicated by object id
pub fn history_blobs(root: &Path) -> Result<Vec<HistoryBlob>> {
    if !has_commits(root) {
        return Ok(Vec::new());
    }
    let objects = run(root, &["rev-list", "--objects", "--all"])?;
    let mut paths = Vec::new();
    let mut input = String::new();
    for line in objects.lines() {
        if let Some((oid, path)) = line.split_once(' ') {
            input.push_str(oid);
            input.push('\n');
            paths.push((oid.to_string(), path.to_string()));
        }
    }

    let output = pipe(
        root,
        &[
            "cat-file",
            "--batch-check=%(objectname) %(objecttype) %(objectsize)",
        ],
        input.into_bytes(),
    )?;
    let mut blobs = HashSet::new();
    for line in String::from_utf8_lossy(&output).lines() {
        let mut parts = line.split(' ');
        if let (Some(oid), Some("blob"), Some(size)) = (parts.next(), parts.next(), parts.next())
            && size.parse::<u64>().is_ok_and(|s| s <= MAX_BLOB_BYTES)
        {
            blobs.insert(oid.to_string());
        }
    }

    let mut seen = HashSet::new();
    Ok(paths
        .into_iter()
        .filter(|(oid, _)| blobs.contains(oid) && seen.insert(oid.clone()))
        .map(|(oid, path)| HistoryBlob {
            oid,
            path: PathBuf::from(path),
        })
        .collect())
}

/// Blob ids in the current `HEAD` tree
pub fn head_blob_ids(root: &Path) -> Result<HashSet<String>> {
    if !has_commits(root) {
        return Ok(HashSet::new());
    }
    Ok(run(root, &["ls-tree", "-r", "HEAD"])?
        .lines()
        .filter_map(|l| l.split_whitespace().nth(2).map(str::to_string))
        .collect())
}

/// Stream blob contents for `oids` through `visit`.
pub fn read_blobs(
    root: &Path,
    oids: &[String],
    mut visit: impl FnMut(&str, Vec<u8>),
) -> Result<()> {
    if oids.is_empty() {
        return Ok(());
    }
    let mut child = git(root)
        .args(["cat-file", "--batch"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("failed to run git cat-file")?;

    let mut stdin = child.stdin.take().context("no stdin")?;
    let mut input = String::new();
    for oid in oids {
        input.push_str(oid);
        input.push('\n');
    }
    let writer = thread::spawn(move || stdin.write_all(input.as_bytes()));

    let mut reader = BufReader::new(child.stdout.take().context("no stdout")?);
    let mut header = String::new();
    for _ in oids {
        header.clear();
        if reader.read_line(&mut header)? == 0 {
            break;
        }
        let parts: Vec<&str> = header.split_whitespace().collect();
        let (Some(oid), Some(kind)) = (parts.first(), parts.get(1)) else {
            continue;
        };
        if *kind == "missing" {
            continue;
        }
        let oid = (*oid).to_string();
        let size: usize = parts.get(2).and_then(|s| s.parse().ok()).unwrap_or(0);
        let mut data = vec![0; size];
        reader.read_exact(&mut data)?;
        let mut newline = [0u8; 1];
        reader.read_exact(&mut newline)?;
        visit(&oid, data);
    }

    writer
        .join()
        .map_err(|_| anyhow::anyhow!("cat-file writer panicked"))??;
    child.wait()?;
    Ok(())
}

/// Run git with `input` on stdin and return stdout.
pub fn pipe(root: &Path, args: &[&str], input: Vec<u8>) -> Result<Vec<u8>> {
    let mut child = git(root)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("failed to run git {}", args.join(" ")))?;
    let mut stdin = child.stdin.take().context("no stdin")?;
    let writer = thread::spawn(move || stdin.write_all(&input));
    let output = child.wait_with_output()?;
    writer
        .join()
        .map_err(|_| anyhow::anyhow!("git writer panicked"))??;
    if !output.status.success() {
        bail!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(output.stdout)
}

/// Normalize a remote URL to an https web URL when it points at a known forge
pub fn web_url(remote: &str) -> String {
    let trimmed = remote.trim().trim_end_matches(".git");
    if let Some(rest) = trimmed.strip_prefix("git@")
        && let Some((host, path)) = rest.split_once(':')
    {
        return format!("https://{host}/{path}");
    }
    if let Some(rest) = trimmed.strip_prefix("ssh://git@") {
        return format!("https://{rest}");
    }
    trimmed.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_remotes() {
        assert_eq!(
            web_url("git@github.com:acme/api.git"),
            "https://github.com/acme/api"
        );
        assert_eq!(
            web_url("https://github.com/acme/api.git"),
            "https://github.com/acme/api"
        );
    }
}
