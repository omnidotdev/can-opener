//! Git history rewriting: scrub secrets, remap authors, drop paths, or squash

use std::{
    collections::{BTreeSet, HashMap, HashSet},
    io::{BufRead, BufReader, BufWriter, IsTerminal, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use anyhow::{Context, Result, bail};
use globset::GlobSet;
use serde::Serialize;

use crate::{
    config::Config,
    git,
    sanitize::{Sanitizer, Skip},
    secrets::Finding,
    workspace::{self, StepReport},
};

/// Author/committer remapping rules
#[derive(Debug, Default)]
pub struct AuthorMap {
    exact: HashMap<String, (Option<String>, String)>,
    domains: Vec<(String, String)>,
}

impl AuthorMap {
    pub fn new(map: &std::collections::BTreeMap<String, String>) -> Self {
        let mut out = Self::default();
        for (from, to) in map {
            if let (Some(from_domain), Some(to_domain)) =
                (from.strip_prefix('@'), to.strip_prefix('@'))
            {
                out.domains
                    .push((from_domain.to_ascii_lowercase(), to_domain.to_string()));
            } else {
                let target = match to.split_once('<') {
                    Some((name, rest)) => (
                        Some(name.trim().to_string()).filter(|n| !n.is_empty()),
                        rest.trim_end_matches('>').trim().to_string(),
                    ),
                    None => (None, to.trim().to_string()),
                };
                out.exact.insert(from.to_ascii_lowercase(), target);
            }
        }
        out
    }

    /// New (name, email) for an identity, or `None` when unchanged
    pub fn remap(&self, name: &str, email: &str) -> Option<(String, String)> {
        let lower = email.to_ascii_lowercase();
        if let Some((new_name, new_email)) = self.exact.get(&lower) {
            return Some((
                new_name.clone().unwrap_or_else(|| name.to_string()),
                new_email.clone(),
            ));
        }
        let (local, domain) = lower.split_once('@')?;
        self.domains
            .iter()
            .find(|(from, _)| domain == from || domain.ends_with(&format!(".{from}")))
            .map(|(_, to)| (name.to_string(), format!("{local}@{to}")))
    }
}

/// Rewrite an `author`/`committer`/`tagger` line
fn remap_line(line: &[u8], authors: &AuthorMap) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(line).ok()?;
    let (keyword, rest) = text.split_once(' ')?;
    let open = rest.find('<')?;
    let close = open + rest[open..].find('>')?;
    let name = rest[..open].trim_end();
    let email = &rest[open + 1..close];
    let tail = &rest[close + 1..];
    let (new_name, new_email) = authors.remap(name, email)?;
    Some(format!("{keyword} {new_name} <{new_email}>{tail}").into_bytes())
}

/// Decode a fast-export path, which may be C-quoted
fn unquote(raw: &str) -> String {
    let Some(inner) = raw.strip_prefix('"').and_then(|r| r.strip_suffix('"')) else {
        return raw.to_string();
    };
    let mut bytes = Vec::with_capacity(inner.len());
    let mut chars = inner.bytes().peekable();
    while let Some(b) = chars.next() {
        if b != b'\\' {
            bytes.push(b);
            continue;
        }
        match chars.next() {
            Some(b'n') => bytes.push(b'\n'),
            Some(b't') => bytes.push(b'\t'),
            Some(d @ b'0'..=b'7') => {
                let mut value = u32::from(d - b'0');
                for _ in 0..2 {
                    if let Some(n @ b'0'..=b'7') = chars.peek().copied() {
                        value = value * 8 + u32::from(n - b'0');
                        chars.next();
                    }
                }
                bytes.push(u8::try_from(value).unwrap_or(b'?'));
            }
            Some(other) => bytes.push(other),
            None => {}
        }
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

/// Counters from a rewrite
#[derive(Debug, Default, Serialize)]
pub struct Stats {
    pub blobs_cleaned: usize,
    pub secrets: usize,
    pub domains: usize,
    pub messages_cleaned: usize,
    pub identities_remapped: usize,
    pub paths_dropped: usize,
}

struct Rules<'a> {
    sanitizer: Option<&'a Sanitizer>,
    authors: &'a AuthorMap,
    drop: &'a GlobSet,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Section {
    Blob,
    Commit,
    Tag,
    Other,
}

/// Transform a `git fast-export` stream into a cleaned `git fast-import` stream.
fn transform(mut input: impl BufRead, mut output: impl Write, rules: &Rules) -> Result<Stats> {
    let mut stats = Stats::default();
    let mut section = Section::Other;
    let mut line = Vec::new();

    loop {
        line.clear();
        if input.read_until(b'\n', &mut line)? == 0 {
            break;
        }

        if let Some(rest) = line.strip_prefix(b"data ") {
            let len: usize = std::str::from_utf8(rest)?
                .trim()
                .parse()
                .context("malformed fast-export data length")?;
            let mut data = vec![0; len];
            input.read_exact(&mut data)?;
            let data = match (section, rules.sanitizer) {
                (Section::Blob, Some(s)) => clean_bytes(data, s, &mut stats, true),
                (Section::Commit | Section::Tag, Some(s)) => {
                    clean_bytes(data, s, &mut stats, false)
                }
                _ => data,
            };
            writeln!(output, "data {}", data.len())?;
            output.write_all(&data)?;
            continue;
        }

        if line == b"blob\n" {
            section = Section::Blob;
        } else if line.starts_with(b"commit ") {
            section = Section::Commit;
        } else if line.starts_with(b"tag ") {
            section = Section::Tag;
        } else if line.starts_with(b"reset ") {
            section = Section::Other;
        } else if (section == Section::Commit
            && (line.starts_with(b"author ") || line.starts_with(b"committer ")))
            || (section == Section::Tag && line.starts_with(b"tagger "))
        {
            let body = line.strip_suffix(b"\n").unwrap_or(&line);
            if let Some(mut new) = remap_line(body, rules.authors) {
                new.push(b'\n');
                stats.identities_remapped += 1;
                output.write_all(&new)?;
                continue;
            }
        } else if section == Section::Commit && line.starts_with(b"M ") {
            let text =
                String::from_utf8_lossy(line.strip_suffix(b"\n").unwrap_or(&line)).into_owned();
            if let Some(raw) = text.splitn(4, ' ').nth(3)
                && rules.drop.is_match(unquote(raw))
            {
                stats.paths_dropped += 1;
                continue;
            }
        }
        output.write_all(&line)?;
    }
    output.flush()?;
    Ok(stats)
}

fn clean_bytes(data: Vec<u8>, sanitizer: &Sanitizer, stats: &mut Stats, blob: bool) -> Vec<u8> {
    let Some(text) = workspace::text_from_bytes(data.clone()) else {
        return data;
    };
    let (cleaned, secrets, domains) = sanitizer.clean(None, &text);
    if secrets + domains == 0 {
        return data;
    }
    stats.secrets += secrets;
    stats.domains += domains;
    if blob {
        stats.blobs_cleaned += 1;
    } else {
        stats.messages_cleaned += 1;
    }
    cleaned.into_bytes()
}

/// A secret found in a historical blob
#[derive(Debug, Clone, Serialize)]
pub struct HistoryHit {
    pub path: PathBuf,
    #[serde(flatten)]
    pub finding: Finding,
}

/// Scan every historical blob not in the current `HEAD` tree.
pub fn scan(root: &Path, sanitizer: &Sanitizer, skip: &Skip) -> Result<Vec<HistoryHit>> {
    let head = git::head_blob_ids(root)?;
    let blobs: Vec<git::HistoryBlob> = git::history_blobs(root)?
        .into_iter()
        .filter(|b| !head.contains(&b.oid) && !skip.skips(&b.path))
        .collect();
    let paths: HashMap<String, PathBuf> = blobs
        .iter()
        .map(|b| (b.oid.clone(), b.path.clone()))
        .collect();
    let oids: Vec<String> = blobs.into_iter().map(|b| b.oid).collect();

    let mut hits = Vec::new();
    let mut seen = HashSet::new();
    git::read_blobs(root, &oids, |oid, data| {
        let Some(text) = workspace::text_from_bytes(data) else {
            return;
        };
        let path = paths.get(oid).cloned().unwrap_or_default();
        for finding in sanitizer.scanner.scan_path(Some(&path), &text) {
            // the same secret recurs in every later version of a file
            if seen.insert((path.clone(), finding.fingerprint)) {
                hits.push(HistoryHit {
                    path: path.clone(),
                    finding,
                });
            }
        }
    })?;
    hits.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then(a.finding.line.cmp(&b.finding.line))
    });
    Ok(hits)
}

/// Every path that ever existed in history
fn historical_paths(root: &Path) -> Result<BTreeSet<PathBuf>> {
    Ok(
        git::run(root, &["log", "--all", "--format=", "--name-only"])?
            .lines()
            .filter(|l| !l.is_empty())
            .map(PathBuf::from)
            .collect(),
    )
}

/// Options for the history step
#[derive(Debug, Default)]
pub struct Options {
    pub dry_run: bool,
    pub yes: bool,
    /// Paths removed by earlier steps, scrubbed from every commit too
    pub extra_drops: Vec<PathBuf>,
}

/// Rewrite (or, in dry-run, survey) the repository history.
pub fn run(
    root: &Path,
    config: &Config,
    config_path: Option<&Path>,
    sanitizer: &Sanitizer,
    opts: &Options,
) -> Result<StepReport> {
    let mut report = StepReport::default();
    if !git::is_repo(root) {
        report.note("not a git repository, nothing to rewrite");
        return Ok(report);
    }
    if !git::has_commits(root) {
        report.note("no commits yet, nothing to rewrite");
        return Ok(report);
    }

    let cfg = &config.history;
    let authors = AuthorMap::new(&cfg.author_map);
    let mut drops: Vec<String> = cfg.drop_paths.clone();
    drops.extend(
        opts.extra_drops
            .iter()
            .map(|p| p.to_string_lossy().into_owned()),
    );
    let drop = workspace::glob_set(&drops)?;

    if opts.dry_run {
        return survey(root, config, config_path, sanitizer, &authors, &drop);
    }

    if !git::is_clean(root)? {
        bail!(
            "working tree has uncommitted changes: commit or stash them before rewriting history"
        );
    }
    confirm(opts.yes, cfg.fresh)?;
    let bundle = backup(root)?;
    report.note(format!("backed up all refs to {}", bundle.display()));

    if cfg.fresh {
        fresh(root, config, config_path, sanitizer, &drop, &mut report)?;
    } else {
        let rules = Rules {
            sanitizer: cfg.clean_secrets.then_some(sanitizer),
            authors: &authors,
            drop: &drop,
        };
        let refs_before = git::run(root, &["for-each-ref", "--format=%(objectname) %(refname)"])?;
        let stats = rewrite(root, &rules)?;
        let refs_after = git::run(root, &["for-each-ref", "--format=%(objectname) %(refname)"])?;
        if refs_before == refs_after {
            std::fs::remove_file(&bundle).ok();
            report.notes.clear();
            report.note("history is already clean, nothing to rewrite");
            return Ok(report);
        }
        report.note(format!(
            "rewrote history: {} secrets and {} internal domain references scrubbed from {} file versions and {} messages, {} identities remapped, {} path entries dropped",
            stats.secrets,
            stats.domains,
            stats.blobs_cleaned,
            stats.messages_cleaned,
            stats.identities_remapped,
            stats.paths_dropped
        ));
    }

    let removed = cleanup(root)?;
    if removed > 0 {
        report.note(format!(
            "deleted {removed} refs outside branches and tags (remote-tracking refs, stash)"
        ));
    }
    report.warn(format!(
        "the backup bundle still holds the original history: delete {} once the new history checks out",
        bundle.display()
    ));
    report.warn("publish to a new remote; never force-push rewritten history over the private one");
    Ok(report)
}

fn survey(
    root: &Path,
    config: &Config,
    config_path: Option<&Path>,
    sanitizer: &Sanitizer,
    authors: &AuthorMap,
    drop: &GlobSet,
) -> Result<StepReport> {
    let mut report = StepReport::default();
    let cfg = &config.history;
    let commits = git::run(root, &["rev-list", "--all", "--count"])?;

    if cfg.fresh {
        report.note(format!(
            "would replace {commits} commits with one commit: \"{}\"",
            cfg.fresh_message
        ));
        return Ok(report);
    }

    if cfg.clean_secrets {
        let skip = Skip::new(config, config_path)?;
        let hits = scan(root, sanitizer, &skip)?;
        let files: BTreeSet<&Path> = hits.iter().map(|h| h.path.as_path()).collect();
        if hits.is_empty() {
            report.note("no secrets found in past commits");
        } else {
            report.note(format!(
                "would scrub {} from past versions of {}",
                crate::secrets::plural(hits.len(), "secret"),
                crate::secrets::plural(files.len(), "file")
            ));
            for hit in hits.iter().take(20) {
                report.note(format!(
                    "  {}:{}  {}  {}",
                    hit.path.display(),
                    hit.finding.line,
                    hit.finding.rule,
                    hit.finding.preview
                ));
            }
        }
    }

    if !config.sanitize.internal_domains.is_empty() {
        let mut oids = Vec::new();
        let mut paths = HashMap::new();
        for blob in git::history_blobs(root)? {
            paths.insert(blob.oid.clone(), blob.path);
            oids.push(blob.oid);
        }
        let mut files = BTreeSet::new();
        let mut refs = 0;
        git::read_blobs(root, &oids, |oid, data| {
            if let Some(text) = workspace::text_from_bytes(data) {
                let hits = sanitizer.domain_hits(&text);
                if hits > 0 {
                    refs += hits;
                    files.insert(paths.get(oid).cloned().unwrap_or_default());
                }
            }
        })?;
        if refs > 0 {
            report.note(format!(
                "would replace {} in past versions of {}",
                crate::secrets::plural(refs, "internal domain reference"),
                crate::secrets::plural(files.len(), "file")
            ));
        }
    }

    let dropped: Vec<PathBuf> = historical_paths(root)?
        .into_iter()
        .filter(|p| drop.is_match(p))
        .collect();
    if !dropped.is_empty() {
        report.note(format!(
            "would drop {} from every commit",
            crate::secrets::plural(dropped.len(), "path")
        ));
        for path in dropped.iter().take(20) {
            report.note(format!("  {}", path.display()));
        }
    }

    let mut remapped = HashSet::new();
    for identity in git::identities(root)? {
        if let Some((name, email)) = identity
            .split_once('<')
            .and_then(|(n, e)| authors.remap(n.trim(), e.trim_end_matches('>')))
            && remapped.insert(identity.clone())
        {
            report.note(format!("would remap {identity} to {name} <{email}>"));
        }
    }
    report.note(format!("{commits} commits would be rewritten"));
    Ok(report)
}

fn confirm(yes: bool, fresh: bool) -> Result<()> {
    if yes {
        return Ok(());
    }
    if !std::io::stdin().is_terminal() {
        bail!("rewriting history is destructive: pass --yes to confirm");
    }
    let prompt = if fresh {
        "Replace the entire history with a single commit? A backup bundle is written first"
    } else {
        "Rewrite every commit in this repository? A backup bundle is written first"
    };
    let ok = dialoguer::Confirm::new()
        .with_prompt(prompt)
        .default(false)
        .interact()?;
    if !ok {
        bail!("aborted");
    }
    Ok(())
}

fn backup(root: &Path) -> Result<PathBuf> {
    let git_dir = PathBuf::from(git::run(root, &["rev-parse", "--absolute-git-dir"])?);
    let dir = git_dir.join("can-opener");
    std::fs::create_dir_all(&dir).context("failed to create backup directory")?;
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let bundle = dir.join(format!("backup-{secs}.bundle"));
    git::run(
        root,
        &["bundle", "create", &bundle.to_string_lossy(), "--all"],
    )?;
    Ok(bundle)
}

fn rewrite(root: &Path, rules: &Rules) -> Result<Stats> {
    let mut export = Command::new("git")
        .arg("-C")
        .arg(root)
        .args([
            "fast-export",
            "--branches",
            "--tags",
            "--signed-tags=strip",
            "--tag-of-filtered-object=rewrite",
            "--reencode=yes",
            "--fake-missing-tagger",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .context("failed to run git fast-export")?;
    let mut import = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["fast-import", "--force", "--quiet"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .context("failed to run git fast-import")?;

    let reader = BufReader::new(export.stdout.take().context("no fast-export stdout")?);
    let writer = BufWriter::new(import.stdin.take().context("no fast-import stdin")?);
    let stats = transform(reader, writer, rules)?;

    let exported = export.wait()?;
    let imported = import.wait()?;
    if !exported.success() || !imported.success() {
        bail!(
            "history rewrite failed; restore from the backup bundle with `git fetch <bundle> '+refs/*:refs/*'`"
        );
    }
    Ok(stats)
}

fn fresh(
    root: &Path,
    config: &Config,
    config_path: Option<&Path>,
    sanitizer: &Sanitizer,
    drop: &GlobSet,
    report: &mut StepReport,
) -> Result<()> {
    let Some(branch) = git::current_branch(root) else {
        bail!("HEAD is detached: check out the branch to publish first");
    };

    // the single commit keeps HEAD's tree as-is, so it must already be clean
    let skip = Skip::new(config, config_path)?;
    let tree = git::run(root, &["ls-tree", "-r", "HEAD"])?;
    let mut oids = Vec::new();
    let mut paths = HashMap::new();
    for line in tree.lines() {
        let Some((meta, path)) = line.split_once('\t') else {
            continue;
        };
        let path = PathBuf::from(path);
        if drop.is_match(&path) {
            bail!(
                "{} is still in HEAD: remove it (or run `can-opener open`) before squashing",
                path.display()
            );
        }
        if let Some(oid) = meta.split_whitespace().nth(2)
            && !skip.skips(&path)
        {
            oids.push(oid.to_string());
            paths.insert(oid.to_string(), path);
        }
    }
    let mut dirty = Vec::new();
    git::read_blobs(root, &oids, |oid, data| {
        if let Some(text) = workspace::text_from_bytes(data) {
            let (_, secrets, domains) =
                sanitizer.clean(paths.get(oid).map(PathBuf::as_path), &text);
            if secrets + domains > 0 {
                dirty.push(paths.get(oid).cloned().unwrap_or_default());
            }
        }
    })?;
    if !dirty.is_empty() {
        let list: Vec<String> = dirty.iter().map(|p| p.display().to_string()).collect();
        bail!(
            "HEAD still contains secrets or internal domains in {}: run `can-opener sanitize` and commit first",
            list.join(", ")
        );
    }

    let commit = git::run(
        root,
        &[
            "commit-tree",
            #[allow(clippy::literal_string_with_formatting_args)]
            "HEAD^{tree}",
            "-m",
            &config.history.fresh_message,
        ],
    )?;
    git::run(
        root,
        &["update-ref", &format!("refs/heads/{branch}"), &commit],
    )?;

    let mut deleted = 0;
    for refname in git::run(
        root,
        &[
            "for-each-ref",
            "--format=%(refname)",
            "refs/heads",
            "refs/tags",
        ],
    )?
    .lines()
    {
        if refname != format!("refs/heads/{branch}") {
            git::run(root, &["update-ref", "-d", refname])?;
            deleted += 1;
        }
    }
    report.note(format!("replaced history on {branch} with a single commit"));
    if deleted > 0 {
        report.note(format!("deleted {deleted} other branches and tags"));
    }
    Ok(())
}

/// Drop refs that pin old objects, reset the work tree, and prune.
fn cleanup(root: &Path) -> Result<usize> {
    let mut removed = 0;
    for refname in git::run(root, &["for-each-ref", "--format=%(refname)"])?.lines() {
        if !(refname.starts_with("refs/heads/") || refname.starts_with("refs/tags/")) {
            git::run(root, &["update-ref", "-d", refname])?;
            removed += 1;
        }
    }
    if git::has_commits(root) {
        git::run(root, &["reset", "--hard", "--quiet"])?;
    }
    git::run(root, &["reflog", "expire", "--expire=now", "--all"])?;
    git::run(root, &["gc", "--prune=now", "--quiet"])?;
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::config::SanitizeConfig;

    #[test]
    fn remaps_exact_and_domain() {
        let mut map = BTreeMap::new();
        map.insert("dev@corp.acme.com".into(), "Dev One <dev@acme.dev>".into());
        map.insert("@corp.acme.com".into(), "@acme.dev".into());
        let authors = AuthorMap::new(&map);

        assert_eq!(
            authors.remap("D", "dev@corp.acme.com"),
            Some(("Dev One".into(), "dev@acme.dev".into()))
        );
        assert_eq!(
            authors.remap("Sam", "sam@eu.corp.acme.com"),
            Some(("Sam".into(), "sam@acme.dev".into()))
        );
        assert_eq!(authors.remap("Ann", "ann@gmail.com"), None);
    }

    #[test]
    fn transforms_stream() {
        let blob = format!("key = \"{}\"\n", crate::secrets::fixtures::aws_key());
        let msg = "add config\n";
        let stream = format!(
            "blob\nmark :1\ndata {}\n{blob}\nblob\nmark :2\ndata 3\nhi\n\ncommit refs/heads/main\nmark :3\nauthor Dev <dev@corp.acme.com> 1700000000 +0000\ncommitter Dev <dev@corp.acme.com> 1700000000 +0000\ndata {}\n{msg}M 100644 :1 config.py\nM 100644 :2 \".env\"\n\n",
            blob.len(),
            msg.len()
        );

        let sanitizer = Sanitizer::new(&SanitizeConfig::default()).unwrap();
        let mut map = BTreeMap::new();
        map.insert("@corp.acme.com".to_string(), "@acme.dev".to_string());
        let authors = AuthorMap::new(&map);
        let drop = workspace::glob_set(&[".env".into()]).unwrap();
        let rules = Rules {
            sanitizer: Some(&sanitizer),
            authors: &authors,
            drop: &drop,
        };

        let mut out = Vec::new();
        let stats = transform(stream.as_bytes(), &mut out, &rules).unwrap();
        let out = String::from_utf8(out).unwrap();

        assert_eq!(stats.secrets, 1);
        assert_eq!(stats.identities_remapped, 2);
        assert_eq!(stats.paths_dropped, 1);
        assert!(out.contains("data 17\nkey = \"REDACTED\"\n"));
        assert!(out.contains("author Dev <dev@acme.dev> 1700000000 +0000\n"));
        assert!(!out.contains(".env"));
    }

    #[test]
    fn unquotes_paths() {
        assert_eq!(unquote("\"a b\\\\c\""), "a b\\c");
        assert_eq!(unquote("\"caf\\303\\251\""), "café");
        assert_eq!(unquote("plain"), "plain");
    }
}
