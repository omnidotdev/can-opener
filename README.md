<div align="center">
  <img src="/assets/logo.png" width="100" />

  <h1 align="center">can-opener</h1>

[Website](https://can-opener.omni.dev) | [Docs](https://docs.omni.dev/products/can-opener) | [Feedback](https://backfeed.omni.dev/workspaces/omni/projects/can-opener) | [Discord](https://discord.gg/omnidotdev) | [X](https://x.com/omnidotdev) | [Threads](https://www.threads.com/@omnidotdev)

</div>

**can-opener** turns a closed-source project into a FOSS-ready repository in one command. It finds and redacts secrets (in files and across git history), strips proprietary code, adds a license with SPDX headers, writes community health files, scaffolds CI, and scores how ready the project is to publish.

## Installation

| Platform | Channel | Command / Link |
| --- | --- | --- |
| All | [GitHub Releases](https://github.com/omnidotdev/can-opener/releases) | Download from releases page |
| All | [crates.io](https://crates.io/crates/can-opener) | `cargo install can-opener` |
| macOS / Linux | [Homebrew](https://github.com/omnidotdev/homebrew-tap/blob/master/Formula/can-opener.rb) | `brew install omnidotdev/tap/can-opener` |
| Arch Linux | [AUR](https://aur.archlinux.org/packages/omnidotdev-can-opener) / [AUR (bin)](https://aur.archlinux.org/packages/omnidotdev-can-opener-bin) | `paru -S omnidotdev-can-opener` or `paru -S omnidotdev-can-opener-bin` |

`git` must be on your `PATH` for history scanning and rewriting.

### Build from source

```bash
git clone https://github.com/omnidotdev/can-opener
cd can-opener
cargo build --release
# Binary will be at target/release/can-opener
```

## Quick Start

```sh
can-opener check                               # score readiness, list findings (exits 1 below the minimum)
can-opener init                                # write .can-opener.toml with detected defaults
can-opener open --dry-run                      # preview every change as a unified diff
can-opener open --output ../my-project-public  # produce a clean copy, history included
```

Work on a copy with `--output` so the private repository is never modified. Publish the result to a new remote.

## Commands

| Command | What it does |
| --- | --- |
| `check` | Scores readiness from 0 to 100: secrets in files and past commits, committed env files, license, SPDX headers, community files, README, CI, proprietary markers, internal domains. `--json` for machines, `--min-score` to gate CI |
| `open` | Runs `redact`, `sanitize`, `license`, `community`, `readme`, `ci`, commits the result, then runs `history`. `--skip history,readme` to leave steps out |
| `redact` | Removes files with a `@proprietary` comment, strips `@proprietary-start` / `@proprietary-end` blocks, and deletes `exclude_dirs` |
| `sanitize` | Replaces detected secrets with `REDACTED`, turns `.env` / `.env.local` into `.env.example`, removes private key files, and rewrites internal domains |
| `license` | Writes the license file (13 SPDX licenses), syncs `Cargo.toml` / `package.json` / `pyproject.toml`, and adds or updates SPDX headers |
| `community` | Adds `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md` (Contributor Covenant 2.1), `SECURITY.md`, and issue and pull request templates |
| `readme` | Scaffolds a README from `Cargo.toml`, `package.json`, `pyproject.toml`, or `go.mod` |
| `ci` | Adds a GitHub Actions workflow for each detected stack (Rust, Node, Python, Go) plus a readiness gate that runs `can-opener check` |
| `history` | Rewrites every commit to scrub secrets and internal domains, remap author emails, and drop removed paths, or squashes to one fresh commit. Writes a backup bundle first |
| `init` | Creates `.can-opener.toml` interactively (`--yes` accepts detected defaults) |

Every command that changes files accepts `--dry-run`. Global flags: `-C <dir>`, `--config <path>`, `--quiet`, `--no-color`.

## Configuration

```toml
[license]
spdx = "Apache-2.0"
holder = "Acme Corp"
headers = true

[sanitize]
internal_domains = ["corp.acme.com"]
patterns = ["ACME_[A-Z0-9]{32}"]

[redact]
markers = ["@proprietary"]
exclude_dirs = ["internal/"]

[community]
contact = "oss@acme.dev"

[history]
fresh = false
author_map = { "@corp.acme.com" = "@acme.dev" }

[check]
min_score = 80
```

Add `can-opener:ignore` to a line to silence a known false positive. A config that lists internal domains or identities is kept on disk but left out of the published tree.

## Development

### Prerequisites

- [Rust](https://rustup.rs) 1.85+
- [Bun](https://bun.sh) 1.0+

### Commands

```sh
cargo build          # Build
cargo run -- --help  # Run
cargo test           # Test
cargo clippy         # Lint
```

### Version Syncing

This project uses a dual-package setup (Rust crate + npm package) with automated version synchronization:

- **Source of truth**: `package.json` holds the canonical version, and is used for Changesets
- **Sync script**: `scripts/syncVersion.ts` propagates the version to `Cargo.toml`
- **Changesets**: Manages version bumps and changelog generation

The sync script runs automatically during the release process via the `version` npm script:

```sh
bun run version  # syncs `package.json` version to `Cargo.toml`
```

### CI/CD

| Workflow | Trigger | Purpose |
|----------|---------|---------|
| `test.yml` | Push/PR to `master` | Runs fmt, clippy, and tests |
| `sync.yml` | PR to `master` | Validates version sync, fmt, clippy, test, build |
| `release.yml` | Push to `master` | Creates releases via Changesets, builds multi-platform binaries |

### Release Process

1. Create a changeset: `bun changeset`
2. Push to `master`
3. Changesets action creates a "Version Packages" PR
4. Merge the PR to trigger a release with binaries for:
   - `x86_64-unknown-linux-gnu`
   - `aarch64-unknown-linux-gnu`
   - `x86_64-apple-darwin`
   - `aarch64-apple-darwin`
5. The same release publishes to crates.io, Homebrew, and the AUR

## Ecosystem

- **[Omni CLI](https://github.com/omnidotdev/cli)**: Agentic CLI for the Omni ecosystem
- **[Omni Terminal](https://github.com/omnidotdev/terminal)**: GPU-accelerated terminal emulator built to run everywhere

## License

The code in this repository is licensed under Apache 2.0, &copy; [Omni LLC](https://omni.dev). See [LICENSE.md](LICENSE.md) for more information.
