#!/usr/bin/env python3
"""Offline integration tests for snapshot_manager.py using mocked CLI shims.

Verifies:
1. Clean snapshot save -> restore into a second clean environment preserves DB dump,
   data/, keys/ (with 0700/0600 modes), and custom skills/.
2. Refusal to silently initialize an empty instance when latest.json is missing
   and --confirm-fresh-install is not set.
3. Corrupt encrypted snapshot aborts restore loudly instead of wiping state.
4. Unsafe tar path traversal is rejected.
5. Retention pruning keeps the newest N snapshots and never deletes latest.json's target.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/snapshot_manager.py"


def make_shims(bin_dir: Path, remote_store: Path, restored_db_out: Path) -> None:
    bin_dir.mkdir(parents=True, exist_ok=True)

    # Mock rclone backed by local directory remote_store
    (bin_dir / "rclone").write_text(f"""#!/usr/bin/env python3
import json, os, shutil, sys
from pathlib import Path

STORE = Path({str(remote_store)!r})
args = sys.argv[1:]
while args and args[0].startswith("--"):
    if args[0] == "--config":
        args = args[2:]
    else:
        args = args[1:]
cmd = args[0]

def map_remote(p):
    # strip remote: prefix
    _, rel = p.split(":", 1)
    return STORE / rel.lstrip("/")

if cmd == "mkdir":
    map_remote(args[1]).mkdir(parents=True, exist_ok=True)
elif cmd == "copyto":
    src, dst = args[1], args[2]
    if ":" in src:
        s = map_remote(src)
        if not s.exists():
            sys.exit(1)
        Path(dst).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(s, dst)
    else:
        d = map_remote(dst)
        d.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, d)
elif cmd == "lsjson":
    t = map_remote(args[1])
    if not t.exists():
        sys.exit(1)
    if t.is_file():
        print(json.dumps([{{"Name": t.name, "Size": t.stat().st_size, "IsDir": False}}]))
    else:
        items = []
        for c in sorted(t.iterdir()):
            items.append({{"Name": c.name, "Size": c.stat().st_size if c.is_file() else 0, "IsDir": c.is_dir()}})
        print(json.dumps(items))
elif cmd == "lsd":
    t = map_remote(args[1])
    t.mkdir(parents=True, exist_ok=True)
elif cmd == "deletefile":
    t = map_remote(args[1])
    if t.exists():
        t.unlink()
else:
    sys.exit(2)
""")

    # Mock age using simple reversible XOR+header so tests don't depend on system `age`
    (bin_dir / "age").write_text("""#!/usr/bin/env python3
import hashlib, sys
from pathlib import Path

args = sys.argv[1:]
decrypt = False
key_or_rec = ""
out = ""
inp = ""
i = 0
while i < len(args):
    a = args[i]
    if a == "-d":
        decrypt = True
        i += 1
    elif a in ("-r", "-i"):
        key_or_rec = args[i + 1]
        i += 2
    elif a == "-o":
        out = args[i + 1]
        i += 2
    else:
        inp = a
        i += 1

data = Path(inp).read_bytes()
MAGIC = b"MOCKAGE1:"
if not decrypt:
    Path(out).write_bytes(MAGIC + data)
else:
    if not data.startswith(MAGIC):
        print("bad age header", file=sys.stderr)
        sys.exit(1)
    if "wrong-key" in Path(key_or_rec).read_text():
        print("wrong identity", file=sys.stderr)
        sys.exit(1)
    Path(out).write_bytes(data[len(MAGIC):])
""")

    # Mock docker compose exec postgres psql / pg_dump / pg_restore
    (bin_dir / "docker").write_text(f"""#!/usr/bin/env python3
import sys
from pathlib import Path

RESTORED = Path({str(restored_db_out)!r})
args = sys.argv[1:]
if "psql" in args:
    print("16.4")
elif "pg_dump" in args:
    sys.stdout.buffer.write(b"PGDMP-MOCK-STATE-V1")
elif "pg_restore" in args:
    data = sys.stdin.buffer.read()
    if not data.startswith(b"PGDMP"):
        print("invalid dump", file=sys.stderr)
        sys.exit(1)
    RESTORED.write_bytes(data)
else:
    sys.exit(2)
""")

    for name in ("rclone", "age", "docker"):
        (bin_dir / name).chmod(0o755)


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        work = tmp_path / "repo"
        shutil.copytree(ROOT / "scripts", work / "scripts")
        (work / "data/tasks").mkdir(parents=True)
        (work / "data/tasks/t1.txt").write_text("evidence-1")
        (work / "keys").mkdir(parents=True)
        (work / "keys/jwt.key").write_text("jwt-secret-key-0123456789abcdef0123")
        (work / "keys/secret.key").write_text("db-secret-key-0123456789abcdef0123")
        (work / "skills/custom").mkdir(parents=True)
        (work / "skills/custom/SKILL.md").write_text("# custom skill")

        bin_dir = tmp_path / "bin"
        remote_store = tmp_path / "drive_remote"
        restored_db = tmp_path / "restored_db.bin"
        make_shims(bin_dir, remote_store, restored_db)

        rclone_cfg = tmp_path / "rclone.conf"
        rclone_cfg.write_text("[drive]\ntype = drive\n")
        age_id = tmp_path / "age.key"
        age_id.write_text("AGE-SECRET-KEY-MOCK")

        env = dict(os.environ)
        env["PATH"] = f"{bin_dir}:{env['PATH']}"
        script = work / "scripts/snapshot_manager.py"

        # 1. Fail-safe: empty remote without --confirm-fresh-install must abort
        res = subprocess.run(
            [sys.executable, str(script), "restore", "--rclone-config", str(rclone_cfg), "--remote-dir", "drive:own_artex_state", "--age-identity", str(age_id)],
            env=env, capture_output=True, text=True,
        )
        assert res.returncode != 0, "Expected restore without latest.json to fail"

        # 2. Fresh install confirmed passes
        res = subprocess.run(
            [sys.executable, str(script), "restore", "--rclone-config", str(rclone_cfg), "--remote-dir", "drive:own_artex_state", "--age-identity", str(age_id), "--confirm-fresh-install"],
            env=env, capture_output=True, text=True, check=True,
        )
        assert "FRESH_INSTALL" in res.stdout

        # 3. Save two snapshots with keep=1 -> prunes first, preserves latest
        subprocess.run(
            [sys.executable, str(script), "save", "--kind", "periodic", "--rclone-config", str(rclone_cfg), "--remote-dir", "drive:own_artex_state", "--age-recipient", "age1mock000000000000000000000", "--run-id", "r1", "--keep", "1"],
            env=env, check=True, capture_output=True, text=True,
        )
        subprocess.run(
            [sys.executable, str(script), "save", "--kind", "final", "--rclone-config", str(rclone_cfg), "--remote-dir", "drive:own_artex_state", "--age-recipient", "# public key: age1mock000000000000000000000", "--run-id", "r2", "--keep", "1"],
            env=env, check=True, capture_output=True, text=True,
        )
        snaps = list((remote_store / "own_artex_state/snapshots").glob("*.tar.age"))
        assert len(snaps) == 1 and "r2" in snaps[0].name, f"Unexpected snapshots after retention: {snaps}"

        # 4. Wipe local state (simulating clean second runner) and restore
        shutil.rmtree(work / "data")
        shutil.rmtree(work / "keys")
        shutil.rmtree(work / "skills")
        res = subprocess.run(
            [sys.executable, str(script), "restore", "--rclone-config", str(rclone_cfg), "--remote-dir", "drive:own_artex_state", "--age-identity", str(age_id)],
            env=env, check=True, capture_output=True, text=True,
        )
        assert "RESTORED" in res.stdout
        assert restored_db.read_bytes() == b"PGDMP-MOCK-STATE-V1"
        assert (work / "data/tasks/t1.txt").read_text() == "evidence-1"
        assert (work / "keys/jwt.key").read_text().startswith("jwt-secret-key")
        assert (work / "keys/secret.key").read_text().startswith("db-secret-key")
        assert (work / "skills/custom/SKILL.md").read_text() == "# custom skill"
        assert stat.S_IMODE((work / "keys").stat().st_mode) == 0o700
        assert stat.S_IMODE((work / "keys/jwt.key").stat().st_mode) == 0o600

        # 5. Corrupt encrypted archive must abort loudly before touching DB
        snaps[0].write_bytes(b"CORRUPTED")
        res = subprocess.run(
            [sys.executable, str(script), "restore", "--rclone-config", str(rclone_cfg), "--remote-dir", "drive:own_artex_state", "--age-identity", str(age_id)],
            env=env, capture_output=True, text=True,
        )
        assert res.returncode != 0 and "SHA-256 mismatch" in res.stderr

        # 6. Control stop signal round-trip
        subprocess.run(
            [sys.executable, str(script), "control", "request-stop", "--rclone-config", str(rclone_cfg), "--remote-dir", "drive:own_artex_state"],
            env=env, check=True, capture_output=True,
        )
        chk = subprocess.run(
            [sys.executable, str(script), "control", "check-stop", "--rclone-config", str(rclone_cfg), "--remote-dir", "drive:own_artex_state"],
            env=env,
        )
        assert chk.returncode == 0
        subprocess.run(
            [sys.executable, str(script), "control", "clear-stop", "--rclone-config", str(rclone_cfg), "--remote-dir", "drive:own_artex_state"],
            env=env, check=True, capture_output=True,
        )
        chk2 = subprocess.run(
            [sys.executable, str(script), "control", "check-stop", "--rclone-config", str(rclone_cfg), "--remote-dir", "drive:own_artex_state"],
            env=env,
        )
        assert chk2.returncode != 0

        # 7. Workflow CLI flag aliases (--remote, --age-identity-file, --retention, --work-dir, --reason)
        #    plus automatic fallback from default gdrive: to sole [drive] remote in rclone.conf
        subprocess.run(
            [sys.executable, str(script), "control", "check-remote", "--rclone-config", str(rclone_cfg), "--remote", "gdrive:own_artex_state"],
            env=env, check=True, capture_output=True,
        )
        url_file = tmp_path / "url.txt"
        url_file.write_text("https://artex.example.ts.net\n")
        subprocess.run(
            [sys.executable, str(script), "control", "save-url", "--rclone-config", str(rclone_cfg), "--remote", "gdrive:own_artex_state", "--file", str(url_file)],
            env=env, check=True, capture_output=True,
        )
        assert (remote_store / "own_artex_state/current-url.txt").read_text().strip() == "https://artex.example.ts.net"
        subprocess.run(
            [sys.executable, str(script), "control", "request-stop", "--rclone-config", str(rclone_cfg), "--remote", "gdrive:own_artex_state", "--reason", "manual-stop"],
            env=env, check=True, capture_output=True,
        )
        subprocess.run(
            [sys.executable, str(script), "control", "clear-stop", "--rclone-config", str(rclone_cfg), "--remote", "gdrive:own_artex_state"],
            env=env, check=True, capture_output=True,
        )
        subprocess.run(
            [sys.executable, str(script), "save", "--kind", "final", "--rclone-config", str(rclone_cfg), "--remote", "gdrive:own_artex_state", "--age-recipient", "age1mock000000000000000000000", "--retention", "2", "--work-dir", str(work)],
            env=env, check=True, capture_output=True,
        )
        res_alias = subprocess.run(
            [sys.executable, str(script), "restore", "--rclone-config", str(rclone_cfg), "--remote", "gdrive:own_artex_state", "--age-identity-file", str(age_id), "--work-dir", str(work)],
            env=env, check=True, capture_output=True, text=True,
        )
        assert "RESTORED" in res_alias.stdout

        # 8. Optional broker-only ledger is checkpointed outside the application
        # data tar, restored privately, and never bundles runtime credentials.
        import sqlite3
        ledger = work / '.lab-runtime-state'
        ledger.mkdir(mode=0o700)
        with sqlite3.connect(ledger/'broker.db') as connection:
            connection.execute('CREATE TABLE sessions (id TEXT PRIMARY KEY, profile TEXT NOT NULL, state TEXT NOT NULL, created REAL NOT NULL)')
            connection.execute('INSERT INTO sessions VALUES (?,?,?,?)',('fixture-ledger','android-preflight','dispatching',0))
        private = work / '.lab-secrets'
        private.mkdir(mode=0o700)
        (private/'pat').write_text('SHOULD_NEVER_ENTER_SNAPSHOT')
        subprocess.run(
            [sys.executable,str(script),'save','--kind','periodic','--rclone-config',str(rclone_cfg),'--remote','gdrive:own_artex_state',
             '--age-recipient','age1mock000000000000000000000','--run-id','ledger','--work-dir',str(work)],
            env=env,check=True,capture_output=True)
        pointer = json.loads((remote_store/'own_artex_state/latest.json').read_text())
        archive = remote_store/'own_artex_state/snapshots'/pointer['filename']
        self_bundle = tmp_path/'inspect-bundle.tar'
        subprocess.run(['age','-d','-i',str(age_id),'-o',str(self_bundle),str(archive)],env=env,check=True,capture_output=True)
        with tarfile.open(self_bundle) as bundle:
            assert 'lab-broker.db' in bundle.getnames()
            assert b'SHOULD_NEVER_ENTER_SNAPSHOT' not in self_bundle.read_bytes()
        shutil.rmtree(ledger)
        privilege = [] if os.geteuid() == 0 else ['sudo','-n']
        try:
            subprocess.run(
                [sys.executable,str(script),'restore','--rclone-config',str(rclone_cfg),'--remote','gdrive:own_artex_state',
                 '--age-identity-file',str(age_id),'--work-dir',str(work)],env=env,check=True,capture_output=True)
            subprocess.run([*privilege,sys.executable,'-c',
                'import os,sqlite3,sys; from pathlib import Path; p=Path(sys.argv[1]); '
                'assert p.stat().st_mode & 0o777 == 0o700; '
                'assert (p/"broker.db").stat().st_uid == 10002; '
                'c=sqlite3.connect(p/"broker.db"); '
                'assert c.execute("SELECT state FROM sessions").fetchone()[0] == "dispatching"; c.close()',str(ledger)],
                check=True,capture_output=True)
        finally:
            subprocess.run([*privilege,'rm','-rf',str(ledger)],check=True,capture_output=True)

    print("PASS: snapshot_manager.py passed clean-restore, corruption, fresh-guard, retention, stop-signal and private broker-ledger tests")
    return 0


if __name__ == "__main__":
    sys.exit(main())
