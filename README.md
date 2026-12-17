<div align="center">
  <img src="/assets/logo.png" width="100" />

  <h1 align="center">can-opener</h1>

[Website](https://can-opener.omni.dev) | [Docs](https://docs.omni.dev/armory/can-opener) | [Feedback](https://backfeed.omni.dev/workspaces/omni/projects/can-opener) | [Discord](https://discord.gg/omnidotdev) | [X](https://x.com/omnidotdev) | [Threads](https://www.threads.com/@omnidotdev)

</div>

**can-opener** is a command-line tool that converts closed-source projects into FOSS-ready repositories. Pop the lid on closed source.

## Installation

| Platform | Channel | Command / Link |
| --- | --- | --- |
| All | [GitHub Releases](https://github.com/omnidotdev/can-opener/releases) | Download from releases page |
| All | [crates.io](https://crates.io/crates/can-opener) | `cargo install can-opener` |
| macOS / Linux | [Homebrew](https://github.com/omnidotdev/homebrew-tap/blob/master/Formula/can-opener.rb) | `brew install omnidotdev/tap/can-opener` |
| Arch Linux | [AUR](https://aur.archlinux.org/packages/omnidotdev-can-opener) / [AUR (bin)](https://aur.archlinux.org/packages/omnidotdev-can-opener-bin) | `paru -S omnidotdev-can-opener` or `paru -S omnidotdev-can-opener-bin` |

### Build from source

Building from source requires Rust 1.88+ and a C compiler (for `aws-lc-sys`).

```bash
git clone https://github.com/omnidotdev/can-opener
cd can-opener
cargo build --release
# Binary will be at target/release/can-opener
```

## Quick Start

```sh
can-opener --help
```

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

1. Create a changeset: `bun changeset`
2. Push to `master`
3. Changesets action creates a "Version Packages" PR
4. Merge the PR to trigger a release with binaries for:
   - `x86_64-unknown-linux-gnu`
   - `aarch64-unknown-linux-gnu`
   - `x86_64-apple-darwin`
   - `aarch64-apple-darwin`
5. **Manually** publish to crates.io: `cargo publish --workspace` (publishes `can-opener-core` before `can-opener`)

## Ecosystem

- **[Omni CLI](https://github.com/omnidotdev/cli)**: Agentic CLI for the Omni ecosystem
- **[Omni Terminal](https://github.com/omnidotdev/terminal)**: GPU-accelerated terminal emulator built to run everywhere

## License

The code in this repository is licensed under Apache 2.0, &copy; [Omni LLC](https://omni.dev). See [LICENSE.md](LICENSE.md) for more information.
