"""Regression test: deploy/mariadb/backup.sh picks a dump client that works against MariaDB.

CI run 34167045452 failed the DR step because a MySQL 8 ``mysqldump`` probes
information_schema.COLUMN_STATISTICS, which MariaDB does not have (error 1109), so no dump
was written. This drives the real script under ``sh`` with a PATH holding only stub dump
clients plus the base utilities the script needs, so no real database client on the host
can leak in.

Runs under both ``python3 -m pytest`` and ``make engine-test`` (unittest discovery).
"""

from __future__ import annotations

import gzip
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
BACKUP_SH = REPO / "deploy" / "mariadb" / "backup.sh"

# Utilities backup.sh shells out to (everything else it uses is a sh builtin).
BASE_TOOLS = ("sh", "date", "mkdir", "gzip", "rm", "ls", "tail", "wc", "grep", "cat")

PASSWORD = "s3cr3t-do-not-print"
FLAG = "--column-statistics=0"

HELP_MYSQL8 = """mysqldump  Ver 8.0.36 for Linux on x86_64 (MySQL Community Server - GPL)
  --column-statistics Add an ANALYZE TABLE statement to regenerate histogram
                      statistics.
  --single-transaction
"""
HELP_NO_COLSTATS = """mysqldump  Ver 10.19 Distrib 10.11.6-MariaDB, for debian-linux-gnu (x86_64)
  --single-transaction
"""


class BackupClientSelectionTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        tmp = Path(self._tmp.name)
        self.bin = tmp / "bin"
        self.bin.mkdir()
        self.backups = tmp / "backups"
        self.log = tmp / "calls.log"
        self.sh = shutil.which("sh")
        self.assertIsNotNone(self.sh, "sh not found")
        for tool in BASE_TOOLS:
            real = shutil.which(tool)
            self.assertIsNotNone(real, f"{tool} not found on PATH")
            os.symlink(real, self.bin / tool)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def stub(self, name: str, help_text: str = "") -> None:
        """A fake dump client: logs each call's argv, prints help_text for --help,
        and otherwise refuses to run if handed the flag a MariaDB client rejects
        (only when it does not advertise the flag) before writing a tiny dump."""
        rejects_flag = "column-statistics" not in help_text
        body = f"""#!{self.sh}
printf '%s\\n' "CALL ${{0##*/}}" "$@" >> "$STUB_LOG"
for a in "$@"; do
  case "$a" in
    --help) cat <<'EOF'
{help_text}EOF
      exit 0 ;;
    --column-statistics*) if [ {int(rejects_flag)} = 1 ]; then
        echo "${{0##*/}}: unknown variable '$a'" >&2; exit 2
      fi ;;
  esac
done
echo "-- fake dump from ${{0##*/}}"
echo "CREATE DATABASE IF NOT EXISTS attacksimpro;"
"""
        path = self.bin / name
        path.write_text(body)
        path.chmod(0o755)

    def run_backup(self) -> subprocess.CompletedProcess:
        env = {
            "PATH": str(self.bin),
            "STUB_LOG": str(self.log),
            "MARIADB_HOST": "127.0.0.1",
            "MARIADB_PORT": "3306",
            "MARIADB_USER": "asp",
            "MARIADB_PASSWORD": PASSWORD,
            "MARIADB_DATABASE": "attacksimpro",
            "ASP_BACKUP_DIR": str(self.backups),
        }
        return subprocess.run(
            [self.sh, str(BACKUP_SH)], env=env, capture_output=True, text=True, timeout=30
        )

    def calls(self) -> list[tuple[str, list[str]]]:
        out: list[tuple[str, list[str]]] = []
        if not self.log.exists():
            return out
        for line in self.log.read_text().splitlines():
            if line.startswith("CALL "):
                out.append((line[5:], []))
            else:
                out[-1][1].append(line)
        return out

    def dump_calls(self) -> list[tuple[str, list[str]]]:
        return [(n, a) for n, a in self.calls() if "--help" not in a]

    def assert_one_good_dump(self, result: subprocess.CompletedProcess) -> None:
        self.assertEqual(result.returncode, 0, result.stderr)
        dumps = sorted(self.backups.glob("asp-attacksimpro-*.sql.gz"))
        self.assertEqual(len(dumps), 1, list(self.backups.iterdir()))
        self.assertGreater(dumps[0].stat().st_size, 0)
        self.assertIn("CREATE DATABASE", gzip.decompress(dumps[0].read_bytes()).decode())
        # No stray temp file left behind, and the password is never echoed.
        self.assertEqual(list(self.backups.glob(".asp-*")), [])
        self.assertNotIn(PASSWORD, result.stdout + result.stderr)

    def test_prefers_mariadb_dump_when_present(self) -> None:
        self.stub("mariadb-dump", HELP_NO_COLSTATS)
        self.stub("mysqldump", HELP_MYSQL8)
        result = self.run_backup()
        self.assert_one_good_dump(result)
        names = [n for n, _ in self.calls()]
        self.assertNotIn("mysqldump", names, "mysqldump must not run when mariadb-dump exists")
        (name, args), = self.dump_calls()
        self.assertEqual(name, "mariadb-dump")
        self.assertNotIn(FLAG, args)
        self.assertIn("--databases", args)

    def test_mysql8_mysqldump_gets_column_statistics_disabled(self) -> None:
        self.stub("mysqldump", HELP_MYSQL8)
        result = self.run_backup()
        self.assert_one_good_dump(result)
        (name, args), = self.dump_calls()
        self.assertEqual(name, "mysqldump")
        self.assertIn(FLAG, args)

    def test_mysqldump_without_the_flag_is_not_given_it(self) -> None:
        self.stub("mysqldump", HELP_NO_COLSTATS)
        result = self.run_backup()
        self.assert_one_good_dump(result)
        (name, args), = self.dump_calls()
        self.assertEqual(name, "mysqldump")
        self.assertNotIn(FLAG, args)

    def test_failing_dump_exits_nonzero_and_publishes_nothing(self) -> None:
        bad = self.bin / "mariadb-dump"
        bad.write_text(f"#!{self.sh}\necho 'dump failed' >&2\nexit 2\n")
        bad.chmod(0o755)
        result = self.run_backup()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(list(self.backups.glob("*.sql.gz")), [])


if __name__ == "__main__":
    unittest.main()
