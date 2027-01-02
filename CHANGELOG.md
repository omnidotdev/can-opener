# @omnidotdev/can-opener

## 0.4.0

### Minor Changes

- [#36](https://github.com/omnidotdev/can-opener/pull/36) [`a07074f`](https://github.com/omnidotdev/can-opener/commit/a07074f6eb72e97005b921bef5104cde048e4190) Thanks [@coopbri](https://github.com/coopbri)! - Coding agents can run Can Opener for you: `can guide` prints instructions to save as an agent skill, and `can status --json` reports progress. `can doctor` checks that everything a rebuild needs is set up.

## 0.3.0

### Minor Changes

- [#34](https://github.com/omnidotdev/can-opener/pull/34) [`626ae6c`](https://github.com/omnidotdev/can-opener/commit/626ae6ca6bc3ed01d1238e1ad5337ff52d072127) Thanks [@coopbri](https://github.com/coopbri)! - Web apps can be given without `https://`, as in `can open app.example.com --name gizmo`.

- [#34](https://github.com/omnidotdev/can-opener/pull/34) [`626ae6c`](https://github.com/omnidotdev/can-opener/commit/626ae6ca6bc3ed01d1238e1ad5337ff52d072127) Thanks [@coopbri](https://github.com/coopbri)! - Sites that block automated tools can now be rebuilt too: `can open` makes a folder for your own screenshots and notes, and running the same command again rebuilds from them. No model request is made until the folder has something in it.

## 0.2.1

### Patch Changes

- [#32](https://github.com/omnidotdev/can-opener/pull/32) [`9d63c3c`](https://github.com/omnidotdev/can-opener/commit/9d63c3c8796ee2254c9b3047a9394a34cd047ed3) Thanks [@coopbri](https://github.com/coopbri)! - Piping output into a command that stops reading early, such as `can terms | head`, no longer crashes.

- [#32](https://github.com/omnidotdev/can-opener/pull/32) [`9d63c3c`](https://github.com/omnidotdev/can-opener/commit/9d63c3c8796ee2254c9b3047a9394a34cd047ed3) Thanks [@coopbri](https://github.com/coopbri)! - The prebuilt Linux binary now runs on older distributions, including Ubuntu 20.04, Debian 10, and RHEL 8 or newer. Before, it needed a release as recent as Ubuntu 24.04.

- [#32](https://github.com/omnidotdev/can-opener/pull/32) [`9d63c3c`](https://github.com/omnidotdev/can-opener/commit/9d63c3c8796ee2254c9b3047a9394a34cd047ed3) Thanks [@coopbri](https://github.com/coopbri)! - Can Opener's package listings now use its new tagline, "Open source anything".

## 0.2.0

### Minor Changes

- [#29](https://github.com/omnidotdev/can-opener/pull/29) [`307dfd7`](https://github.com/omnidotdev/can-opener/commit/307dfd77a166fd8575bf2b09f6f53c073a3e67e6) Thanks [@coopbri](https://github.com/coopbri)! - `can open` now accepts a folder of material (screenshots, help pages, notes, exports) as the target, with `--original-name`, so you can rebuild desktop, mobile and other software that has no public source or web version.

- [#23](https://github.com/omnidotdev/can-opener/pull/23) [`6eaad7c`](https://github.com/omnidotdev/can-opener/commit/6eaad7ce7de3514a30494c05b59172e27902ac29) Thanks [@coopbri](https://github.com/coopbri)! - Rebuild a source repo or a logged-out web app as an independent open source reimplementation, with a spec, parity tests, a data importer, and a provenance report you sign.

### Patch Changes

- [#27](https://github.com/omnidotdev/can-opener/pull/27) [`0c9fea3`](https://github.com/omnidotdev/can-opener/commit/0c9fea3b636b8cac42e71951e67f763d21f71ba9) Thanks [@coopbri](https://github.com/coopbri)! - The final Can Opener Terms of Use are shown on first run, with the full text at https://omni.dev/legal/can-opener.

- [#26](https://github.com/omnidotdev/can-opener/pull/26) [`6423f99`](https://github.com/omnidotdev/can-opener/commit/6423f9902b899d64d4e90c6a3a3f190f73c6ab04) Thanks [@coopbri](https://github.com/coopbri)! - Running `can` alone now shows the help, a missing Synapse key is reported before a run starts with a link to create one, and cost estimates use current model prices.

- [#28](https://github.com/omnidotdev/can-opener/pull/28) [`cef80f8`](https://github.com/omnidotdev/can-opener/commit/cef80f8d763a63d0a414a450bacdf2a4c2700bd8) Thanks [@coopbri](https://github.com/coopbri)! - When Synapse refuses a request because the workspace is out of credits or the key is not recognized, the error now says where to add credits or create a key.
