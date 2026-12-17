//! License file and SPDX header injection

use std::{
    fmt::Write as _,
    path::{Path, PathBuf},
};

use anyhow::{Result, bail};
use globset::GlobSet;
use regex::Regex;

use crate::{
    config::Config,
    git,
    project::{self, Project},
    workspace::{self, StepReport, Workspace},
};

/// Supported SPDX identifiers
pub const SUPPORTED: &[&str] = &[
    "Apache-2.0",
    "MIT",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "ISC",
    "MPL-2.0",
    "GPL-3.0-only",
    "GPL-3.0-or-later",
    "LGPL-3.0-only",
    "LGPL-3.0-or-later",
    "AGPL-3.0-only",
    "AGPL-3.0-or-later",
    "Unlicense",
];

const APACHE: &str = include_str!("license/texts/Apache-2.0.txt");
const MPL: &str = include_str!("license/texts/MPL-2.0.txt");
const GPL: &str = include_str!("license/texts/GPL-3.0-only.txt");
const LGPL: &str = include_str!("license/texts/LGPL-3.0-only.txt");
const AGPL: &str = include_str!("license/texts/AGPL-3.0-only.txt");
const UNLICENSE: &str = include_str!("license/texts/Unlicense.txt");

const MIT: &str = r#"MIT License

Copyright (c) {year} {holder}

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
"#;

const ISC: &str = r#"ISC License

Copyright (c) {year} {holder}

Permission to use, copy, modify, and/or distribute this software for any
purpose with or without fee is hereby granted, provided that the above
copyright notice and this permission notice appear in all copies.

THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
"#;

const BSD_HEAD: &str = "Copyright (c) {year}, {holder}

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this
   list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.
";

const BSD_CLAUSE_3: &str = "
3. Neither the name of the copyright holder nor the names of its
   contributors may be used to endorse or promote products derived from
   this software without specific prior written permission.
";

const BSD_TAIL: &str = r#"
THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
"#;

/// Normalize a user-supplied identifier to a supported SPDX id.
pub fn normalize(spdx: &str) -> Option<&'static str> {
    let lower = spdx.trim().to_ascii_lowercase();
    let alias = match lower.as_str() {
        "apache" | "apache2" | "apache 2.0" | "apache-2" => "apache-2.0",
        "gpl-3.0" | "gpl3" | "gplv3" => "gpl-3.0-only",
        "lgpl-3.0" | "lgpl3" => "lgpl-3.0-only",
        "agpl-3.0" | "agpl3" => "agpl-3.0-only",
        "bsd-2" | "bsd2" => "bsd-2-clause",
        "bsd-3" | "bsd3" | "bsd" => "bsd-3-clause",
        "mpl" | "mpl2" => "mpl-2.0",
        other => other,
    };
    SUPPORTED
        .iter()
        .find(|id| id.to_ascii_lowercase() == alias)
        .copied()
}

/// Full license text for `id`
pub fn text(id: &str, holder: &str, year: &str) -> String {
    let template = match id {
        "MIT" => MIT.to_string(),
        "ISC" => ISC.to_string(),
        "BSD-2-Clause" => format!("BSD 2-Clause License\n\n{BSD_HEAD}{BSD_TAIL}"),
        "BSD-3-Clause" => format!("BSD 3-Clause License\n\n{BSD_HEAD}{BSD_CLAUSE_3}{BSD_TAIL}"),
        "MPL-2.0" => MPL.to_string(),
        "GPL-3.0-only" | "GPL-3.0-or-later" => GPL.to_string(),
        "LGPL-3.0-only" | "LGPL-3.0-or-later" => LGPL.to_string(),
        "AGPL-3.0-only" | "AGPL-3.0-or-later" => AGPL.to_string(),
        "Unlicense" => UNLICENSE.to_string(),
        _ => APACHE.to_string(),
    };
    #[allow(clippy::literal_string_with_formatting_args)]
    let mut out = template.replace("{year}", year).replace("{holder}", holder);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

/// Identify the license in a license file by its distinctive wording
pub fn detect(text: &str) -> Option<&'static str> {
    let t = text.to_ascii_lowercase();
    let has = |s: &str| t.contains(s);
    // GNU licenses reference each other, so only trust the title
    let title: String = t.chars().take(300).collect();
    if title.contains("gnu affero general public license") {
        Some("AGPL-3.0-only")
    } else if title.contains("gnu lesser general public license") {
        Some("LGPL-3.0-only")
    } else if title.contains("gnu general public license") && has("version 3") {
        Some("GPL-3.0-only")
    } else if has("apache license") && has("version 2.0") {
        Some("Apache-2.0")
    } else if has("mozilla public license") && has("2.0") {
        Some("MPL-2.0")
    } else if has("permission is hereby granted, free of charge") {
        Some("MIT")
    } else if has("permission to use, copy, modify, and/or distribute") {
        Some("ISC")
    } else if has("this is free and unencumbered software") {
        Some("Unlicense")
    } else if has("redistribution and use in source and binary forms") {
        if has("neither the name") {
            Some("BSD-3-Clause")
        } else {
            Some("BSD-2-Clause")
        }
    } else {
        None
    }
}

/// Existing license files in the workspace root
pub fn license_files(ws: &Workspace) -> Vec<PathBuf> {
    ws.files()
        .into_iter()
        .filter(|p| p.parent() == Some(Path::new("")))
        .filter(|p| {
            let name = p.to_string_lossy().to_ascii_uppercase();
            name.starts_with("LICENSE")
                || name.starts_with("LICENCE")
                || name.starts_with("COPYING")
        })
        .collect()
}

/// Comment syntax for header injection
#[derive(Debug, Clone, Copy)]
enum Comment {
    Line(&'static str),
    Block(&'static str, &'static str, &'static str),
    Wrapped(&'static str, &'static str),
}

fn comment_for(path: &Path) -> Option<Comment> {
    let ext = path.extension()?.to_str()?.to_ascii_lowercase();
    Some(match ext.as_str() {
        "rs" | "js" | "jsx" | "ts" | "tsx" | "mjs" | "cjs" | "mts" | "cts" | "go" | "java"
        | "kt" | "kts" | "scala" | "swift" | "c" | "h" | "cc" | "cpp" | "cxx" | "hpp" | "hh"
        | "cs" | "dart" | "zig" | "proto" | "groovy" | "gradle" | "sol" => Comment::Line("//"),
        "py" | "rb" | "sh" | "bash" | "zsh" | "fish" | "pl" | "pm" | "ex" | "exs" | "nix" | "r"
        | "ps1" | "tf" | "cmake" | "jl" => Comment::Line("#"),
        "lua" | "sql" | "hs" | "elm" => Comment::Line("--"),
        "css" | "scss" | "less" => Comment::Block("/*", " *", " */"),
        "vue" | "svelte" => Comment::Wrapped("<!--", "-->"),
        _ => return None,
    })
}

fn render_header(comment: Comment, lines: &[String]) -> String {
    match comment {
        Comment::Line(prefix) => lines.iter().fold(String::new(), |mut out, l| {
            let _ = writeln!(out, "{prefix} {l}");
            out
        }),
        Comment::Block(open, mid, close) => {
            let mut out = format!("{open}\n");
            for l in lines {
                let _ = writeln!(out, "{mid} {l}");
            }
            out.push_str(close);
            out.push('\n');
            out
        }
        Comment::Wrapped(open, close) => lines.iter().fold(String::new(), |mut out, l| {
            let _ = writeln!(out, "{open} {l} {close}");
            out
        }),
    }
}

/// Insert or update an SPDX header, returning `None` when nothing changes
fn apply_header(path: &Path, text: &str, id: &str, copyright: &str) -> Option<String> {
    let comment = comment_for(path)?;
    if text.trim().is_empty() {
        return None;
    }
    let head: String = text.lines().take(30).collect::<Vec<_>>().join("\n");
    if head.contains("@generated")
        || head.contains("DO NOT EDIT")
        || head.contains("Code generated")
    {
        return None;
    }

    if let Some(existing) = Regex::new(r"SPDX-License-Identifier:\s*([^\s*]+)")
        .ok()?
        .captures(&head)
    {
        let current = existing.get(1)?.as_str();
        if current == id {
            return None;
        }
        return Some(text.replacen(
            &format!("SPDX-License-Identifier: {current}"),
            &format!("SPDX-License-Identifier: {id}"),
            1,
        ));
    }

    let header = render_header(
        comment,
        &[
            format!("SPDX-FileCopyrightText: {copyright}"),
            format!("SPDX-License-Identifier: {id}"),
        ],
    );

    // keep shebangs and encoding lines first (`#![` is a Rust attribute, not a shebang)
    let mut split = 0;
    for line in text.split_inclusive('\n') {
        let is_shebang = split == 0 && line.starts_with("#!") && !line.starts_with("#![");
        let is_encoding = line.starts_with('#') && line.contains("coding") && line.contains(':');
        let is_xml = split == 0 && line.starts_with("<?");
        if is_shebang || is_encoding || is_xml {
            split += line.len();
        } else {
            break;
        }
    }
    let (prefix, body) = text.split_at(split);
    Some(format!("{prefix}{header}\n{body}"))
}

/// Options for the license step
#[derive(Debug, Default)]
pub struct Options {
    pub spdx: Option<String>,
    pub force: bool,
}

/// Resolve the copyright holder from config, manifests, or git.
pub fn holder(ws: &Workspace, config: &Config, project: &Project) -> Option<String> {
    config
        .license
        .holder
        .clone()
        .or_else(|| project.authors.first().map(|a| project::author_name(a)))
        .filter(|h| !h.is_empty())
        .or_else(|| git::config_value(ws.root(), "user.name"))
}

/// Current calendar year (UTC)
pub fn current_year() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let days = i64::try_from(secs / 86_400).unwrap_or(0);
    // civil-from-days (Howard Hinnant)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    year.to_string()
}

/// Write the license file, sync manifest license fields, and inject SPDX headers.
pub fn run(
    ws: &mut Workspace,
    config: &Config,
    project: &Project,
    opts: &Options,
) -> Result<StepReport> {
    let mut report = StepReport::default();
    let requested = opts.spdx.as_deref().unwrap_or(&config.license.spdx);
    let Some(id) = normalize(requested) else {
        bail!(
            "unsupported license `{requested}` (supported: {})",
            SUPPORTED.join(", ")
        );
    };
    let Some(holder) = holder(ws, config, project) else {
        bail!("no copyright holder found: set `holder` under [license] in .can-opener.toml");
    };
    let year = config.license.year.clone().unwrap_or_else(current_year);

    // license file
    let existing = license_files(ws);
    let matching = existing.iter().find(|p| {
        ws.read(p)
            .as_deref()
            .and_then(detect)
            .is_some_and(|d| same_family(d, id))
    });
    if matching.is_some() && !opts.force {
        report.note(format!(
            "{} already contains {id}",
            matching
                .map(|p| p.display().to_string())
                .unwrap_or_default()
        ));
    } else {
        let target = existing
            .first()
            .cloned()
            .unwrap_or_else(|| PathBuf::from("LICENSE"));
        let previous = ws.read(&target).as_deref().and_then(detect);
        ws.write(&target, text(id, &holder, &year));
        match previous {
            Some(prev) => report.note(format!("replaced {prev} with {id} in {}", target.display())),
            None => report.note(format!("wrote {id} to {}", target.display())),
        }
    }

    sync_manifests(ws, id, &mut report);

    if config.license.headers {
        let exclude: GlobSet = workspace::glob_set(&config.license.header_exclude)?;
        let copyright = format!("{year} {holder}");
        let mut added = 0usize;
        for path in ws.files() {
            if exclude.is_match(&path) || is_vendored(&path) {
                continue;
            }
            let name = path.to_string_lossy();
            if name.contains(".min.") {
                continue;
            }
            let Some(text) = ws.read(&path) else { continue };
            if let Some(updated) = apply_header(&path, &text, id, &copyright) {
                ws.write(path, updated);
                added += 1;
            }
        }
        if added > 0 {
            report.note(format!("added or updated SPDX headers in {added} files"));
        }
    }

    Ok(report)
}

/// Whether a detected license matches the target, ignoring `-only`/`-or-later`
fn same_family(detected: &str, target: &str) -> bool {
    let base = |s: &str| {
        s.trim_end_matches("-only")
            .trim_end_matches("-or-later")
            .to_string()
    };
    base(detected) == base(target)
}

pub fn is_vendored(path: &Path) -> bool {
    path.components().any(|c| {
        matches!(
            c.as_os_str().to_str(),
            Some("vendor" | "third_party" | "third-party" | "external" | "node_modules")
        )
    })
}

/// Point `license` fields in Cargo.toml and package.json at `id`
fn sync_manifests(ws: &mut Workspace, id: &str, report: &mut StepReport) {
    let rules = [
        (
            "Cargo.toml",
            r#"(?m)^(license\s*=\s*)"[^"]*""#,
            format!("${{1}}\"{id}\""),
        ),
        (
            "package.json",
            r#"(?m)^(\s*"license"\s*:\s*)"[^"]*""#,
            format!("${{1}}\"{id}\""),
        ),
        (
            "pyproject.toml",
            r#"(?m)^(license\s*=\s*)"[^"]*""#,
            format!("${{1}}\"{id}\""),
        ),
    ];
    for (file, pattern, replacement) in rules {
        let path = Path::new(file);
        let Some(text) = ws.read(path) else { continue };
        let Ok(re) = Regex::new(pattern) else {
            continue;
        };
        let updated = re.replacen(&text, 1, replacement.as_str()).into_owned();
        if updated != text {
            ws.write(path, updated);
            report.note(format!("set license to {id} in {file}"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_aliases() {
        assert_eq!(normalize("mit"), Some("MIT"));
        assert_eq!(normalize("GPL-3.0"), Some("GPL-3.0-only"));
        assert_eq!(normalize("apache-2.0"), Some("Apache-2.0"));
        assert_eq!(normalize("WTFPL"), None);
    }

    #[test]
    fn detects_every_supported_text() {
        for id in SUPPORTED {
            let detected = detect(&text(id, "Acme", "2026")).unwrap();
            assert!(same_family(detected, id), "{id} detected as {detected}");
        }
    }

    #[test]
    fn header_respects_shebang_and_rust_attributes() {
        let out = apply_header(
            Path::new("run.sh"),
            "#!/bin/sh\necho hi\n",
            "MIT",
            "2026 Acme",
        )
        .unwrap();
        assert_eq!(
            out,
            "#!/bin/sh\n# SPDX-FileCopyrightText: 2026 Acme\n# SPDX-License-Identifier: MIT\n\necho hi\n"
        );

        let out = apply_header(
            Path::new("lib.rs"),
            "#![forbid(unsafe_code)]\n",
            "MIT",
            "2026 Acme",
        )
        .unwrap();
        assert!(out.starts_with("// SPDX-FileCopyrightText"));
    }

    #[test]
    fn header_is_idempotent_and_updates_ids() {
        let once = apply_header(Path::new("a.ts"), "export {}\n", "MIT", "2026 Acme").unwrap();
        assert!(apply_header(Path::new("a.ts"), &once, "MIT", "2026 Acme").is_none());
        let switched = apply_header(Path::new("a.ts"), &once, "Apache-2.0", "2026 Acme").unwrap();
        assert!(switched.contains("SPDX-License-Identifier: Apache-2.0"));
        assert!(!switched.contains("MIT"));
    }

    #[test]
    fn css_uses_block_comments() {
        let out = apply_header(Path::new("a.css"), "a{}\n", "MIT", "2026 Acme").unwrap();
        assert!(out.starts_with("/*\n * SPDX-FileCopyrightText: 2026 Acme\n"));
    }

    #[test]
    fn year_is_plausible() {
        let year: u32 = current_year().parse().unwrap();
        assert!((2024..3000).contains(&year));
    }
}
