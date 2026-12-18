/**
 * @file Sync version from `package.json` to the Cargo workspace, useful in CI.
 * Writes `version` under `[workspace.package]` and the internal crate version
 * requirements under `[workspace.dependencies]` in the root `Cargo.toml`.
 * Run with `bun scripts/syncVersion.ts`
 */

const pkg = await Bun.file("package.json").json();
const version: string = pkg.version;

const cargo = await Bun.file("Cargo.toml").text();

/**
 * Internal workspace crates whose version requirement tracks the workspace version.
 */
const INTERNAL_CRATES = ["can-opener-core"];

/**
 * Apply `transform` to the body of a TOML table (from its header up to the
 * next header).
 */
const updateTable = (
  toml: string,
  table: string,
  transform: (body: string) => string,
): string => {
  const header = `[${table}]`;
  const start = toml.indexOf(header);

  if (start === -1) throw new Error(`Missing ${header} in Cargo.toml`);

  const bodyStart = start + header.length;
  const nextHeader = toml.slice(bodyStart).search(/^\[/m);
  const bodyEnd = nextHeader === -1 ? toml.length : bodyStart + nextHeader;

  return (
    toml.slice(0, bodyStart) +
    transform(toml.slice(bodyStart, bodyEnd)) +
    toml.slice(bodyEnd)
  );
};

/**
 * Replace the first match of `pattern` in `text`, throwing when nothing
 * matches so a missing line fails loudly instead of syncing nothing. Match
 * presence is checked rather than a before/after diff, since an already
 * synced file (as in the `sync.yml` PR check) legitimately yields no change.
 */
const replaceOrThrow = (
  text: string,
  pattern: RegExp,
  replacement: string,
  label: string,
): string => {
  if (!pattern.test(text)) {
    throw new Error(`Could not find ${label} in Cargo.toml`);
  }

  return text.replace(pattern, replacement);
};

let updatedCargo = updateTable(cargo, "workspace.package", (body) =>
  replaceOrThrow(
    body,
    /^version\s*=\s*"[^"]*"/m,
    `version = "${version}"`,
    "`version` under [workspace.package]",
  ),
);

updatedCargo = updateTable(updatedCargo, "workspace.dependencies", (body) =>
  INTERNAL_CRATES.reduce(
    (acc, name) =>
      replaceOrThrow(
        acc,
        new RegExp(
          `^(${name}\\s*=\\s*\\{[^}\\n]*\\bversion\\s*=\\s*)"[^"]*"`,
          "m",
        ),
        `$1"${version}"`,
        `a \`version\` for ${name} under [workspace.dependencies]`,
      ),
    body,
  ),
);

await Bun.write("Cargo.toml", updatedCargo);

process.stdout.write(`Synced version ${version} to Cargo.toml\n`);

export {};
