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

let updatedCargo = updateTable(cargo, "workspace.package", (body) =>
  body.replace(/^version\s*=\s*"[^"]*"/m, `version = "${version}"`),
);

updatedCargo = updateTable(updatedCargo, "workspace.dependencies", (body) =>
  INTERNAL_CRATES.reduce(
    (acc, name) =>
      acc.replace(
        new RegExp(
          `^(${name}\\s*=\\s*\\{[^}\\n]*\\bversion\\s*=\\s*)"[^"]*"`,
          "m",
        ),
        `$1"${version}"`,
      ),
    body,
  ),
);

await Bun.write("Cargo.toml", updatedCargo);

process.stdout.write(`Synced version ${version} to Cargo.toml\n`);

export {};
