---
name: can-opener
description: Rebuild a closed or open source app as new, independent open source code with the `can` command line tool. Use when someone wants an open source version of an app, a site, or a repository, or wants the same tool under a different license.
---

# Using Can Opener

`can` studies what an app does, writes a clean description of it, and builds new code from that description alone. You run the commands; the person you work for makes the decisions listed below.

## Ask the person first

Never do these on your own, even when a flag would let you:

- **Spend money.** `can open`, `can spec` and `can resume` make many paid model requests. Say so, and get a yes before each run. `can doctor`, `can scout`, `can status` and `can guide` make none
- **Accept the terms** (`can terms --accept`). Show them with `can terms`
- **Confirm an attestation** (`--attest`, `--attest-open-source`). The person states they have the right to study the target
- **Approve the review** (`can review --name`) or **sign the report** (`--sign-off`, `can sign-off`). Use only the name of a person who read it

## Steps

1. `can doctor` lists what is missing: terms, model key, Docker, a browser
2. `can scout <TARGET>` shows the license and open alternatives for free. If a good one exists, say so before going on
3. Choose a name that does not contain the original's name
4. After a yes, start the run. Without a terminal, flags replace the prompts:

   ```sh
   can open <TARGET> --name <NAME> --yes --attest
   ```

   Add `--attest-open-source` when scout says the target is already open source. A run can take hours, so start it in the background
5. `can status --json` shows progress and, in `next_command`, what to run next
6. The new code is in the `build` folder that `can status --json` reports. Never edit it using the original's code, or the clean separation is lost

## Targets

| Target | Example |
| --- | --- |
| Source repository | `can open https://github.com/acme/widget --name gizmo` |
| Public web app | `can open app.example.com --name gizmo` |
| Anything else | `can open ./material --original-name "Acme Draw" --name gizmo` |

A material folder holds screenshots (PNG, JPEG, GIF or WebP, up to 3 MB each) and text notes on how each feature behaves.

When a site blocks automated tools, the first `can open` creates a `<domain>-material` folder and stops. The person fills it from their own use of the site. Do not browse the site for them: it asked automated tools to stay out. Run the same command again when the folder is ready.

## Exit codes

| Code | Meaning | What to do |
| --- | --- | --- |
| `0` | Done, or stopped where asked | Continue |
| `1` | Error | Read the message |
| `2` | Wrong flags | Check `can <command> --help` |
| `3` | The audit found a problem | Show the person `audit/REPORT.md` |
| `4` | A person has to act | Show them the message, then wait |
| `130` | Stopped | `can resume` when they want to go on |

Useful flags: `--license MIT`, `--stack rust`, `--stop-after filter` (stops before the build), `--out <DIR>`. Model keys come from the environment only (`ANTHROPIC_API_KEY`, `SYNAPSE_API_KEY` or `OPENAI_API_KEY`). Never ask for a key in chat or print one.

Full documentation: https://docs.omni.dev/products/can-opener
