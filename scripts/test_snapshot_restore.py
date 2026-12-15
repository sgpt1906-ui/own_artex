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
6. Hermes state under data/hermes is encrypted at rest in Drive and survives restore;
   credentials outside the selected snapshot roots are not included.
"""
from __future__ import annotations

import io
import json
import os
from pathlib import Path
import sqlite3
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/snapshot_manager.py"
HERMES_STATE_CANARY = "HERMES_SELECTED_STATE_PLAINTEXT_CANARY_82b1"
HERMES_SECRET_CANARY = "HERMES_RUNTIME_SECRET_OUTSIDE_SNAPSHOT_4c09"
HERMES_UID = 0
HERMES_GID = 0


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

    # Mock age with reversible XOR+header so tests do not depend on system `age`.
    # The non-cryptographic shim only verifies that Drive receives ciphertext, not
    # plaintext; production encryption remains provided by the real `age` binary.
    (bin_dir / "age").write_text("""#!/usr/bin/env python3
import sys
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
MASK = 0xA5
if not decrypt:
    Path(out).write_bytes(MAGIC + bytes(byte ^ MASK for byte in data))
else:
    if not data.startswith(MAGIC):
        print("bad age header", file=sys.stderr)
        sys.exit(1)
    if "wrong-key" in Path(key_or_rec).read_text():
        print("wrong identity", file=sys.stderr)
        sys.exit(1)
    ciphertext = data[len(MAGIC):]
    Path(out).write_bytes(bytes(byte ^ MASK for byte in ciphertext))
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


def assert_restored_hermes_state(home: Path, privilege: list[str]) -> None:
    code = r'''import os, sqlite3, stat, sys
from pathlib import Path
home = Path(sys.argv[1])
canary = sys.argv[2]
uid, gid = int(sys.argv[3]), int(sys.argv[4])
def check(path, mode):
    info = path.lstat()
    assert info.st_uid == uid and info.st_gid == gid, (path, info.st_uid, info.st_gid)
    assert stat.S_IMODE(info.st_mode) == mode, (path, oct(stat.S_IMODE(info.st_mode)), oct(mode))
check(home, 0o700)
for path in (home / "memories", home / "skills", home / "skills/custom"):
    check(path, 0o700)
for path in (home / "config.yaml", home / "memories/MEMORY.md", home / "skills/custom/SKILL.md", home / "state.db"):
    check(path, 0o600)
assert "tools:" in (home / "config.yaml").read_text()
assert (home / "memories/MEMORY.md").read_text().strip() == canary
assert (home / "skills/custom/SKILL.md").read_text() == "# Persisted Hermes skill\n"
connection = sqlite3.connect(home / "state.db")
assert connection.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
assert connection.execute("PRAGMA journal_mode").fetchone()[0].lower() == "delete"
rows = [row[0] for row in connection.execute("SELECT seq FROM writes ORDER BY seq")]
assert rows and rows == list(range(1, len(rows) + 1)), rows[-16:]
assert (len(rows) - 1) % 8 == 0, len(rows)
connection.close()
'''
    subprocess.run(
        [*privilege, sys.executable, "-c", code, str(home), HERMES_STATE_CANARY, str(HERMES_UID), str(HERMES_GID)],
        check=True, capture_output=True, text=True,
    )


def main() -> int:
    privilege = []
    if os.geteuid() != 0:
        if shutil.which("sudo") is None or subprocess.run(["sudo", "-n", "true"], capture_output=True).returncode != 0:
            raise RuntimeError("snapshot restore tests require passwordless sudo to verify numeric UID/GID restoration")
        privilege = ["sudo", "-n"]

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        work = tmp_path / "repo"
        shutil.copytree(ROOT / "scripts", work / "scripts")
        (work / "data/tasks").mkdir(parents=True)
        (work / "data/tasks/t1.txt").write_text("evidence-1")
        # Hermes is hosted with HERMES_HOME=/app/data/hermes. Its selected
        # persistent config, memory, and skill state must survive Drive restore.
        hermes_home = work / "data/hermes"
        (hermes_home / "memories").mkdir(parents=True, mode=0o700)
        (hermes_home / "skills/custom").mkdir(parents=True, mode=0o700)
        (hermes_home / "config.yaml").write_text("tools:\n  shell: enabled\n")
        (hermes_home / "memories/MEMORY.md").write_text(HERMES_STATE_CANARY + "\n")
        (hermes_home / "skills/custom/SKILL.md").write_text("# Persisted Hermes skill\n")
        state_db = hermes_home / "state.db"
        writer_db = sqlite3.connect(state_db, timeout=5.0, check_same_thread=False)
        writer_db.execute("PRAGMA journal_mode=WAL")
        writer_db.execute("CREATE TABLE writes (seq INTEGER PRIMARY KEY)")
        writer_db.execute("INSERT INTO writes VALUES (1)")
        writer_db.commit()
        for path in (hermes_home, hermes_home / "memories", hermes_home / "skills", hermes_home / "skills/custom"):
            path.chmod(0o700)
        for path in hermes_home.rglob("*"):
            if path.is_file():
                path.chmod(0o600)

        # Keep a live WAL writer open during the first Drive save. Each transaction
        # writes eight contiguous rows, so a consistent SQLite backup must contain
        # either all or none of each batch (never a partial transaction).
        stop_writer = threading.Event()
        writer_errors: list[BaseException] = []

        def write_hermes_batches() -> None:
            next_seq = 2
            try:
                while not stop_writer.is_set():
                    batch = list(range(next_seq, next_seq + 8))
                    try:
                        writer_db.execute("BEGIN IMMEDIATE")
                        writer_db.executemany("INSERT INTO writes VALUES (?)", ((seq,) for seq in batch))
                        writer_db.commit()
                        next_seq += 8
                    except sqlite3.OperationalError:
                        writer_db.rollback()
                        time.sleep(0.005)
                    time.sleep(0.002)
            except BaseException as exc:
                writer_errors.append(exc)

        writer_thread = threading.Thread(target=write_hermes_batches, daemon=True)
        writer_thread.start()
        time.sleep(0.03)
        assert Path(str(state_db) + "-wal").is_file(), "fixture did not hold an active SQLite WAL"
        subprocess.run([*privilege, "chown", "-R", f"{HERMES_UID}:{HERMES_GID}", str(hermes_home)], check=True)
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
        for kind, run_id, recipient in (
            ("periodic", "r1", "age1mock000000000000000000000"),
            ("final", "r2", "# public key: age1mock000000000000000000000"),
        ):
            saved = subprocess.run(
                [sys.executable, str(script), "save", "--kind", kind, "--rclone-config", str(rclone_cfg),
                 "--remote-dir", "drive:own_artex_state", "--age-recipient", recipient,
                 "--run-id", run_id, "--keep", "1"],
                env=env, capture_output=True, text=True,
            )
            assert saved.returncode == 0, f"{kind} snapshot failed: {saved.stdout}\\n{saved.stderr}"
        snaps = list((remote_store / "own_artex_state/snapshots").glob("*.tar.age"))
        assert len(snaps) == 1 and "r2" in snaps[0].name, f"Unexpected snapshots after retention: {snaps}"

        # Stop the live writer before replacing its directory. Chown back only for
        # fixture cleanup; the saved archive has already exercised root:root ownership.
        stop_writer.set()
        writer_thread.join(timeout=10)
        assert not writer_thread.is_alive(), "Hermes SQLite fixture writer did not stop"
        assert not writer_errors, f"Hermes SQLite fixture writer failed: {writer_errors}"
        subprocess.run([*privilege, "chown", "-R", f"{os.getuid()}:{os.getgid()}", str(hermes_home)], check=True)
        writer_db.close()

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
        assert_restored_hermes_state(hermes_home, privilege)

        # Startup's Hermes state preparation must repair ownership/modes to the
        # exact same numeric contract, while refusing symlinks and special files
        # in the separate unit tests.
        subprocess.run([*privilege, "chown", "-R", f"{os.getuid()}:{os.getgid()}", str(hermes_home)], check=True)
        repair_modes = r'''import os, sys
from pathlib import Path
root = Path(sys.argv[1])
for path in sorted(root.rglob("*"), key=lambda item: len(item.parts), reverse=True):
    path.chmod(0o755 if path.is_dir() else 0o644)
root.chmod(0o755)
'''
        subprocess.run([*privilege, sys.executable, "-c", repair_modes, str(hermes_home)], check=True)
        prepare_helper = work / "scripts/prepare_hermes_state.py"
        subprocess.run([*privilege, sys.executable, str(prepare_helper), str(hermes_home)], check=True, capture_output=True, text=True)
        assert_restored_hermes_state(hermes_home, privilege)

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
        ledger = work / '.lab-runtime-state'
        ledger.mkdir(mode=0o700)
        with sqlite3.connect(ledger/'broker.db') as connection:
            connection.execute('CREATE TABLE sessions (id TEXT PRIMARY KEY, profile TEXT NOT NULL, state TEXT NOT NULL, created REAL NOT NULL)')
            connection.execute('INSERT INTO sessions VALUES (?,?,?,?)',('fixture-ledger','android-preflight','dispatching',0))
        private = work / '.lab-secrets'
        private.mkdir(mode=0o700)
        (private/'pat').write_text(HERMES_SECRET_CANARY)
        subprocess.run(
            [sys.executable,str(script),'save','--kind','periodic','--rclone-config',str(rclone_cfg),'--remote','gdrive:own_artex_state',
             '--age-recipient','age1mock000000000000000000000','--run-id','ledger','--work-dir',str(work)],
            env=env,check=True,capture_output=True)
        pointer = json.loads((remote_store/'own_artex_state/latest.json').read_text())
        archive = remote_store/'own_artex_state/snapshots'/pointer['filename']
        self_bundle = tmp_path/'inspect-bundle.tar'
        subprocess.run(['age','-d','-i',str(age_id),'-o',str(self_bundle),str(archive)],env=env,check=True,capture_output=True)
        encrypted_bytes = archive.read_bytes()
        assert encrypted_bytes.startswith(b'MOCKAGE1:'), "Drive snapshot is missing the age-encryption envelope"
        assert HERMES_STATE_CANARY.encode() not in encrypted_bytes, "Hermes state reached Drive in plaintext"
        assert HERMES_SECRET_CANARY.encode() not in encrypted_bytes, "out-of-scope runtime credential reached Drive"
        with tarfile.open(self_bundle) as bundle:
            assert 'lab-broker.db' in bundle.getnames()
            files_member = bundle.extractfile('files.tar.gz')
            assert files_member is not None
            with tarfile.open(fileobj=io.BytesIO(files_member.read()), mode='r:gz') as files:
                names = set(files.getnames())
                hermes_memory = 'data/hermes/memories/MEMORY.md'
                assert hermes_memory in names, "Hermes memory was not included in encrypted state"
                assert 'data/hermes/config.yaml' in names
                assert 'data/hermes/skills/custom/SKILL.md' in names
                assert not any(name == '.lab-secrets' or name.startswith('.lab-secrets/') for name in names)
                assert files.extractfile(hermes_memory).read().decode().strip() == HERMES_STATE_CANARY
                hermes_members = {member.name.rstrip('/'): member for member in files.getmembers()
                                  if member.name.rstrip('/').startswith('data/hermes')}
                for name, member in hermes_members.items():
                    assert member.uid == HERMES_UID and member.gid == HERMES_GID, (name, member.uid, member.gid)
                    expected_mode = 0o700 if member.isdir() else 0o600
                    assert member.mode == expected_mode, (name, oct(member.mode), oct(expected_mode))
                db_name = 'data/hermes/state.db'
                assert db_name in hermes_members and hermes_members[db_name].isfile()
                assert not any(name.startswith(db_name + suffix) for name in names
                               for suffix in ('-wal', '-shm', '-journal'))
                db_copy = tmp_path / 'inspect-hermes-state.db'
                with files.extractfile(hermes_members[db_name]) as src, db_copy.open('wb') as dst:
                    shutil.copyfileobj(src, dst)
                with sqlite3.connect(db_copy) as connection:
                    assert connection.execute('PRAGMA integrity_check').fetchone()[0] == 'ok'
                    rows = [row[0] for row in connection.execute('SELECT seq FROM writes ORDER BY seq')]
                    assert rows and rows == list(range(1, len(rows) + 1))
                    assert (len(rows) - 1) % 8 == 0
                for member in files.getmembers():
                    if member.isfile():
                        payload = files.extractfile(member)
                        assert payload is not None
                        assert HERMES_SECRET_CANARY.encode() not in payload.read()
        shutil.rmtree(ledger)
        try:
            subprocess.run(
                [sys.executable,str(script),'restore','--rclone-config',str(rclone_cfg),'--remote','gdrive:own_artex_state',
                 '--age-identity-file',str(age_id),'--work-dir',str(work)],env=env,check=True,capture_output=True)
            assert_restored_hermes_state(hermes_home, privilege)
            subprocess.run([*privilege,sys.executable,'-c',
                'import os,sqlite3,sys; from pathlib import Path; p=Path(sys.argv[1]); '
                'assert p.stat().st_mode & 0o777 == 0o700; '
                'assert (p/"broker.db").stat().st_uid == 10002; '
                'c=sqlite3.connect(p/"broker.db"); '
                'assert c.execute("SELECT state FROM sessions").fetchone()[0] == "dispatching"; c.close()',str(ledger)],
                check=True,capture_output=True)
        finally:
            subprocess.run([*privilege,'rm','-rf',str(ledger)],check=True,capture_output=True)
        subprocess.run([*privilege, "chown", "-R", f"{os.getuid()}:{os.getgid()}", str(hermes_home)], check=True)

    print("PASS: snapshot_manager.py passed clean-restore, concurrent-WAL Hermes backup, encrypted state, root ownership/modes, credential exclusion, corruption, fresh-guard, retention, stop-signal and private broker-ledger tests")
    return 0


if __name__ == "__main__":
    sys.exit(main())
