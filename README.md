<div align="center">
  <img src="https://catalog-assets.fractalusercontent.com/logos/can-opener/ca6ca770ac51/mark-512.png" width="100" alt="Can Opener" />

  <h1 align="center">Can Opener</h1>

[Website](https://canopener.omni.dev) | [Docs](https://docs.omni.dev/products/can-opener) | [Feedback](https://backfeed.omni.dev/workspaces/omni/projects/can-opener) | [Discord](https://discord.gg/omnidotdev) | [X](https://x.com/omnidotdev) | [Threads](https://www.threads.com/@omnidotdev)

</div>

**Can Opener** is a command-line tool that rebuilds a tool you use (a source repo, a logged-out web app, or any software you can describe with screenshots and notes) as an independent open source reimplementation under the license you choose, through a clean-room process that ends in a provenance report you can check.

## Installation

| Platform | Channel | Command / Link |
| --- | --- | --- |
| All | [GitHub Releases](https://github.com/omnidotdev/can-opener/releases) | Download from releases page |
| All | [crates.io](https://crates.io/crates/can-opener) | `cargo install can-opener` |
| macOS / Linux | [Homebrew](https://github.com/omnidotdev/homebrew-tap/blob/master/Formula/can-opener.rb) | `brew install omnidotdev/tap/can-opener` |
| Arch Linux | [AUR](https://aur.archlinux.org/packages/omnidotdev-can-opener) | `paru -S omnidotdev-can-opener` (or `omnidotdev-can-opener-bin` for the prebuilt binary) |

On macOS, install with Homebrew or Cargo. The binaries are not signed with Apple, so macOS blocks one downloaded from the releases page in a browser.

### Build from source

Building from source requires Rust 1.88+ and a C compiler (for `aws-lc-sys`).

```bash
git clone https://github.com/omnidotdev/can-opener
cd can-opener
cargo build --release
# Binary will be at target/release/can
```

## Usage

Can Opener rebuilds a tool (a source repo, a logged-out web app, or a folder of material about any other software) as an independent open source reimplementation: scout, study, filter, build, verify, audit. Every stage writes to `.can-opener/runs/<run>/` and can be resumed. The installed command is `can`.

Before the first run, read and accept the terms (`can terms`, then `can terms --accept`). Builds and verification need Docker, and web targets need Chromium (or set `CHROME`). `can doctor` checks all of it and says what is missing.

```sh
can terms --accept
export SYNAPSE_API_KEY=...          # an Omni Synapse key, or: ANTHROPIC_API_KEY

can open https://github.com/acme/widget --name gizmo
can open app.example.com --name gizmo --license MIT --stack rust --toggle no-telemetry,self-host
can open ./acme-draw-material --original-name "Acme Draw" --name gizmo
```

`https://` is optional for a web app. Some sites close themselves to automated tools. For those, the same command makes a `<domain>-material` folder and tells you what to put in it (your own screenshots and notes); run the command again and it rebuilds from that. For apps that are mostly behind a login, use a folder of material as below.

### Use it with an agent

Any coding agent that can run shell commands can drive Can Opener. Save the built-in instructions where your agent reads its skills, then ask it for a rebuild:

```sh
mkdir -p .claude/skills/can-opener && can guide > .claude/skills/can-opener/SKILL.md
# or, for agents that read AGENTS.md
can guide >> AGENTS.md
```

The instructions tell the agent to leave spending, the terms, attestations, the review, and the sign-off to you. `can status --json` reports progress for agents and scripts.

### Any other software

For a desktop app, a mobile app, or anything else without a repo or a public web version, make a folder of what shows how it works: screenshots (PNG, JPEG, GIF or WebP, up to 3 MB each), help pages and release notes as text, your own notes on how each feature behaves, and sample exports. Pass the folder as the target with `--original-name`, which is kept out of the rebuild. The rebuild can only be as complete as the material. Text inside images cannot be checked for copying automatically, so a run with images always stops for you to review the spec. PDFs and videos are not read.

| Command | What it does |
| --- | --- |
| `open <TARGET> --name <NAME>` | Run every stage. `--license` (default Apache-2.0), `--stack mirror\|typescript\|rust\|python\|go\|"<description>"`, `--toggle no-telemetry,offline,self-host,none` (default: all three; `none` turns them all off), `--sample-export <FILE>`, `--stop-after <STAGE>`, `--sign-off <NAME>` |
| `resume [RUN_ID]` | Continue the latest (or given) run from its next stage |
| `status [RUN_ID] [--json]` | Stages done, stack, parity, audit result, sign-off, and token use |
| `scout <TARGET>` | License and open alternatives only |
| `spec <TARGET> --name <NAME>` | Write the clean spec only (stops after filter) |
| `review [RUN_ID]` | Show the items Filter left for review and approve them |
| `audit [RUN_ID]` | Re-run the audit for a run |
| `sign-off [RUN_ID] [--name <NAME>]` | Sign the provenance report |
| `doctor` | Check the setup (terms, model key, Docker, browser) |
| `guide` | Print instructions for a coding agent |
| `terms [--accept]` | Show the terms, or accept them |

The name is required and must differ from the original's names. Run files go under the current directory; use `--out <DIR>` to put `.can-opener/` elsewhere.

Model flags: `--provider synapse|anthropic|openai-compatible` (default: `synapse` when `SYNAPSE_API_KEY` is set, otherwise `anthropic`), `--base-url <URL>` (defaults to the provider's address, required for `openai-compatible`; no username, password, or query string), `--model <ID>` (default `claude-opus-5-5`), `--no-fallbacks`. Credentials are read from the environment only: `SYNAPSE_API_KEY`, `ANTHROPIC_API_KEY` (or `ANTHROPIC_AUTH_TOKEN`), or `OPENAI_API_KEY`. Cost figures in the output are rough estimates.

### Paying for models

A rebuild makes many long model requests, and you pay for them through whichever provider you choose:

- **Your own provider key** (`ANTHROPIC_API_KEY`): your provider bills you directly.
- **[Synapse](https://synapse.omni.dev)** (`SYNAPSE_API_KEY`): create a key at [synapse.omni.dev/dashboard/keys](https://synapse.omni.dev/dashboard/keys). A key can route the provider keys you save in Synapse, or, with Synapse Pro or Team, draw from your workspace's prepaid Synapse credits, which you buy in advance; requests stop when the credits run out. Synapse Free caps request size below what a rebuild needs, so use Pro or Team for Can Opener.
- **A local model server** (`--provider openai-compatible`): no per-request cost.

`can status` shows a run's token use so far.

### Gates

- Terms: every command except `terms` needs accepted terms. In a terminal the first run shows them and asks; elsewhere run `can terms --accept`.
- Attestations: before Study you confirm the standard attestation by typing `yes`. A resumed run asks again for any attestation missing from its record, and a run whose Scout report is missing or unreadable stops, because the target's license is then unknown. For a target with no detected license, the Scout alternatives are shown before the attestation. Without a terminal, pass `--attest` (the text is printed first). Open source targets also need `--attest-open-source`, after Scout shows the existing project, forks, and alternatives.
- Review: when Filter leaves items in `REVIEW.md`, a terminal run shows them and asks for your name. Without a terminal the run stops with exit code 4; run `can review <run>`, then `can resume <run>`. `--yes-review` skips this only for targets whose license was detected as closed, never for open source, unknown-license, web, or folder targets.
- Sign-off: after the audit passes you type your name (or pass `--sign-off <NAME>`). Without a name the run stops with exit code 4; run `can sign-off <run> --name <NAME>`, then `can resume <run>`.
- `--yes` accepts the defaults for the license, toggle (all three on), and stack pickers. It never skips the terms, the attestations, the review, or the sign-off.

Press Ctrl-C to stop; the run stays resumable with `can resume <run>`. The sandbox containers and network of the run are removed on a best-effort basis, and a second Ctrl-C exits at once.

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Success |
| 1 | Error |
| 2 | Command line usage error |
| 3 | Audit failed |
| 4 | Paused for human input (review or sign-off) |
| 130 | Stopped with Ctrl-C |

A standalone audit of two arbitrary trees is not part of v1; `audit` re-runs the audit for an existing run.

## Development

### Prerequisites

- [Rust](https://rustup.rs) 1.88+
- A C compiler (e.g. `gcc` or `clang`), needed to build the TLS backend (`aws-lc-sys`)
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

1. Add a changeset in the same PR as the change: `bun changeset`
2. Merge the PR to `master`; the Changesets action opens a "Version Packages" PR
3. Merge the version PR; the release workflow tags the release and publishes automatically, with binaries for:
   - `x86_64-unknown-linux-gnu`
   - `aarch64-unknown-linux-gnu`
   - `x86_64-apple-darwin`
   - `aarch64-apple-darwin`

## Ecosystem

- **[Omni CLI](https://github.com/omnidotdev/cli)**: Agentic CLI for the Omni ecosystem
- **[Omni Terminal](https://github.com/omnidotdev/terminal)**: GPU-accelerated terminal emulator built to run everywhere

## License

The code in this repository is licensed under Apache 2.0, &copy; [Omni LLC](https://omni.dev). See [LICENSE.md](LICENSE.md) for more information.
