"use strict";

// Regression test for deploy/mariadb/backup.sh (DR backup). CI run 34167045452 failed the
// "Verify backup + restore (DR)" step because the GitHub runner ships the MySQL 8 dump
// client, which probes information_schema.COLUMN_STATISTICS — a table MariaDB does not
// have — and aborts with exit 2. The script must pass --column-statistics=0 to a client
// that supports it, must NOT pass it to the MariaDB client (which rejects the option),
// and must never publish a .gz when the dump fails.
//
// The dump client is replaced by a stub on PATH that behaves like each real client for
// exactly that behaviour, so this runs without a database. The real-DB round trip is
// still proven by the store-integration workflow's DR step.

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");

const BACKUP_SH = path.join(__dirname, "..", "..", "deploy", "mariadb", "backup.sh");

// flavor: "mysql8"  — advertises --column-statistics; without =0 it fails like the CI log.
//         "mariadb" — does not know the option; rejects it like the real client does.
//         "broken"  — always fails with the COLUMN_STATISTICS error (fail-closed check).
const STUB = `#!/bin/sh
if [ "$1" = "--help" ]; then
  echo "Usage: mysqldump [OPTIONS] database [tables]"
  if [ "$STUB_FLAVOR" = "mysql8" ]; then
    echo "  --column-statistics Add an ANALYZE TABLE statement to regenerate histogram statistics."
  fi
  exit 0
fi
printf '%s\\n' "$@" > "$STUB_ARGS_FILE"
case " $* " in *" --column-statistics=0 "*) COLSTATS_OFF=1 ;; *) COLSTATS_OFF=0 ;; esac
if [ "$STUB_FLAVOR" = "mariadb" ] && [ "$COLSTATS_OFF" = 1 ]; then
  echo "mysqldump: unknown variable 'column-statistics=0'" >&2; exit 7
fi
if [ "$STUB_FLAVOR" = "broken" ] || { [ "$STUB_FLAVOR" = "mysql8" ] && [ "$COLSTATS_OFF" = 0 ]; }; then
  echo "mysqldump: Couldn't execute 'SELECT COLUMN_NAME, ...': Unknown table 'COLUMN_STATISTICS' in information_schema (1109)" >&2
  exit 2
fi
echo "-- stub dump"
echo "CREATE DATABASE IF NOT EXISTS attacksimpro;"
`;

function runBackup(flavor) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "asp-backup-test-"));
  const bin = path.join(root, "bin");
  const out = path.join(root, "backups");
  const argsFile = path.join(root, "args");
  fs.mkdirSync(bin);
  fs.writeFileSync(path.join(bin, "mysqldump"), STUB, { mode: 0o755 });
  const r = spawnSync("sh", [BACKUP_SH], {
    encoding: "utf8",
    env: {
      PATH: bin + path.delimiter + process.env.PATH,
      STUB_FLAVOR: flavor,
      STUB_ARGS_FILE: argsFile,
      MARIADB_HOST: "127.0.0.1",
      MARIADB_USER: "root",
      MARIADB_PASSWORD: "test-only-not-a-secret",
      MARIADB_DATABASE: "attacksimpro",
      ASP_BACKUP_DIR: out,
    },
  });
  const args = fs.existsSync(argsFile) ? fs.readFileSync(argsFile, "utf8").trim().split("\n") : [];
  const files = fs.existsSync(out) ? fs.readdirSync(out) : [];
  fs.rmSync(root, { recursive: true, force: true });
  return { status: r.status, stderr: r.stderr, args, files };
}

test("backup.sh with the MySQL 8 client (CI runner) disables column statistics and publishes a dump", () => {
  const r = runBackup("mysql8");
  assert.equal(r.status, 0, r.stderr);
  assert.ok(r.args.includes("--column-statistics=0"), "expected --column-statistics=0, got: " + r.args.join(" "));
  assert.ok(r.args.includes("--single-transaction"));
  assert.ok(r.args.includes("attacksimpro"));
  const gz = r.files.filter((f) => /^asp-attacksimpro-\d{8}T\d{6}Z\.sql\.gz$/.test(f));
  assert.equal(gz.length, 1, "files: " + r.files.join(","));
  assert.equal(r.files.filter((f) => f.startsWith(".")).length, 0, "temp .sql must be cleaned up");
});

test("backup.sh with the MariaDB client (NAS host) does not pass the unsupported flag", () => {
  const r = runBackup("mariadb");
  assert.equal(r.status, 0, r.stderr);
  assert.ok(!r.args.some((a) => a.startsWith("--column-statistics")), "args: " + r.args.join(" "));
  assert.equal(r.files.filter((f) => f.endsWith(".sql.gz")).length, 1);
});

test("backup.sh fails closed: a failed dump exits non-zero and publishes no .gz", () => {
  // A client that errors the way run 34167045452 did, regardless of flags. backup.sh must
  // surface the failure rather than publish an empty or partial dump.
  const r = runBackup("broken");
  assert.notEqual(r.status, 0);
  assert.match(r.stderr, /COLUMN_STATISTICS/);
  assert.equal(r.files.filter((f) => f.endsWith(".sql.gz")).length, 0, "files: " + r.files.join(","));
});
