#!/usr/bin/env python3
"""Task-local capability inventory and reproducible tool acquisition.

Run through the task's existing Bash/execution boundary, never as a privileged
server daemon. No network on catalog/inventory/plan. Install is explicit and
uses only the immutable local plan. No scans or post-install smoke tests.
"""
import argparse
import contextlib
import fcntl
import hashlib
import itertools
import json
import os
from pathlib import Path
import re
import shutil
import ssl
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.parse
import urllib.request
import uuid
import zipfile

SCHEMA = 1
MAX_DOWNLOAD = 256 * 1024 * 1024
MAX_LOG = 4 * 1024 * 1024
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,95}\Z")
VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+-]{0,95}\Z")
IDENTITY = re.compile(r"[0-9a-f]{32}\Z")
CATALOG = Path(__file__).with_name("artex-tool-catalog.json")
if not CATALOG.is_file():
    CATALOG = Path(__file__).resolve().parents[2] / "server" / "capabilities" / "catalog.json"


class AcquisitionError(Exception):
    pass


def digest(path):
    if path.stat().st_size > MAX_DOWNLOAD:
        raise AcquisitionError("executable hashing size budget exceeded")
    value = hashlib.sha256()
    with path.open("rb") as source:
        for part in iter(lambda: source.read(1024 * 1024), b""):
            value.update(part)
    return value.hexdigest()


def bounded_zip_directory(path):
    # Bound the central-directory object allocation before ZipFile loads it.
    # ZIP64/multi-disk/oversized directories need operator provisioning instead.
    with path.open("rb") as source:
        source.seek(max(0, path.stat().st_size - 65557))
        tail = source.read(65557)
    offset = tail.rfind(b"PK\x05\x06")
    if offset < 0 or len(tail) - offset < 22:
        raise AcquisitionError("bounded standard ZIP directory required")
    _, disk, directory_disk, disk_entries, entries, directory_size, directory_offset, comment = struct.unpack(
        "<4s4H2IH", tail[offset:offset + 22])
    if (disk or directory_disk or entries != disk_entries or entries > 4096
            or directory_size > 2 * 1024 * 1024 or directory_offset == 0xffffffff
            or offset + 22 + comment != len(tail)):
        raise AcquisitionError("ZIP directory exceeds supported archive budget")


def private_json(path, limit=32768):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(source.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_nlink != 1 or info.st_mode & 0o077):
            raise AcquisitionError("private task-owned registry file required")
        raw = source.read(limit + 1)
    if len(raw) > limit:
        raise AcquisitionError("registry record size budget exceeded")
    return raw, json.loads(raw)


def emit(value):
    print(json.dumps(value, sort_keys=True, indent=2))


def atomic_json(path, value):
    # One task-local namespace; no global registry or server configuration.
    fd, temporary = tempfile.mkstemp(prefix=".write-", dir=path.parent)
    try:
        with os.fdopen(fd, "w") as output:
            json.dump(value, output, sort_keys=True, indent=2)
            output.write("\n")
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
        parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def confined(root, path):
    path = Path(path)
    if not path.is_absolute():
        path = root / path
    if any(p.is_symlink() for p in (path, *path.parents)):
        raise AcquisitionError("symlink paths are not accepted")
    path = path.resolve()
    if not path.is_relative_to(root):
        raise AcquisitionError("path must remain inside the task workspace")
    return path


class Toolbox:
    def __init__(self, workspace):
        if os.geteuid() == 0:
            raise AcquisitionError("run acquisition as the task executor, never as root/control-plane identity")
        raw = Path(workspace).absolute()
        if any(p.is_symlink() for p in (raw, *raw.parents)) or not raw.is_dir():
            raise AcquisitionError("existing non-symlink task workspace required")
        self.workspace = raw.resolve()
        self.root = confined(self.workspace, self.workspace / ".artex-tools")
        self.root.mkdir(mode=0o700, exist_ok=True)
        if self.root.stat().st_uid != os.getuid() or self.root.stat().st_mode & 0o077:
            raise AcquisitionError("tool registry must be private and owned by task executor")
        for name in ("plans", "operations", "installs", "logs", "home", "cache"):
            directory = confined(self.workspace, self.root / name)
            directory.mkdir(mode=0o700, exist_ok=True)
            info = directory.stat()
            if info.st_uid != os.getuid() or info.st_mode & 0o077:
                raise AcquisitionError("task-owned private acquisition directories required")

    def file(self, group, identity):
        if not IDENTITY.fullmatch(identity):
            raise AcquisitionError("fixed acquisition identity required")
        return confined(self.workspace, self.root / group / (identity + ".json"))

    @contextlib.contextmanager
    def lock(self):
        path = self.root / ".lock"
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1 or info.st_mode & 0o077:
                raise AcquisitionError("private task lock required")
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)

    def inventory(self):
        data = json.loads(CATALOG.read_text())
        tools = []
        for entry in data["tools"]:
            observed = [{"name": name, "path": shutil.which(name)} for name in entry.get("executables", [])]
            tools.append({**entry, "observed_executables": observed,
                          "availability": "present-not-executed" if observed and all(x["path"] for x in observed) else "not-established"})
        installs = []
        receipt_paths = list(itertools.islice((self.root / "operations").glob("*.json"), 257))
        unreadable = 0
        for path in sorted(receipt_paths[:256]):
            if path.is_symlink():
                continue
            try:
                _, item = private_json(path)
                if not isinstance(item, dict):
                    raise AcquisitionError("object receipt required")
            except (OSError, ValueError, AcquisitionError):
                unreadable += 1
                continue
            installs.append({key: item.get(key) for key in ("id", "state", "backend", "package", "version", "updated")})
        return {"schema": SCHEMA, "tools": tools, "acquisitions": installs,
                "more_acquisitions": len(receipt_paths) > 256, "unreadable_receipts": unreadable,
                "runtimes": {name: shutil.which(name) for name in ("python3", "node", "npm", "go", "git")},
                "network_checked": False, "tools_executed": False, "mcp_inventory": "use SearchExtraTools in the agent session"}

    def plan(self, args, persist=True):
        known = next((entry for entry in json.loads(CATALOG.read_text())["tools"] if entry["id"] == args.tool), None)
        if args.backend is None and known:
            args.backend = known.get("backend")
            args.package = args.package or known.get("package")
            args.binary = args.binary or known.get("executables")
        if args.backend not in ("python", "npm", "go", "release"):
            raise AcquisitionError("select an explicit supported backend, or use the catalog's provisioned/remote alternative")
        if args.allow_build and args.backend != "python":
            raise AcquisitionError("source-build opt-in applies only to the Python backend")
        if args.allow_scripts and args.backend != "npm":
            raise AcquisitionError("lifecycle-script opt-in applies only to the npm backend")
        if not NAME.fullmatch(args.tool) or not VERSION.fullmatch(args.version):
            raise AcquisitionError("tool name and an exact version are required; latest/ranges are not accepted")
        if args.version.lower() in ("latest", "main", "master", "head", "stable"):
            raise AcquisitionError("select an immutable release version")
        if type(args.budget_seconds) is not int or not 30 <= args.budget_seconds <= 600:
            raise AcquisitionError("acquisition budget must be between 30 and 600 seconds")
        binaries = args.binary or (["python"] if args.backend == "python" else [])
        if not binaries or len(binaries) > 16 or any(not NAME.fullmatch(name) for name in binaries):
            raise AcquisitionError("one to sixteen simple executable names required")
        package = args.package or args.tool
        source = args.source or ""
        if args.backend == "python":
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", package):
                raise AcquisitionError("PyPI distribution name required; no URLs or requirement expressions")
            hosts = ["pypi.org", "files.pythonhosted.org"]
            source = "https://pypi.org/project/" + package + "/" + args.version + "/"
        elif args.backend == "npm":
            if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?", args.version):
                raise AcquisitionError("npm requires an exact semantic version, not a mutable tag")
            if not re.fullmatch(r"(?:@[a-z0-9_.-]+/)?[a-z0-9][a-z0-9_.-]{0,127}", package):
                raise AcquisitionError("npm registry package name required")
            hosts = ["registry.npmjs.org"]
            source = "https://registry.npmjs.org/" + package
        elif args.backend == "go":
            if not re.fullmatch(r"(?:v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+incompatible)?|[0-9a-f]{40})", args.version):
                raise AcquisitionError("Go requires a semantic release, pseudo-version or full commit, not a branch")
            if not re.fullmatch(r"github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+", package) or ".." in package:
                raise AcquisitionError("explicit github.com Go module command path required")
            hosts = ["proxy.golang.org", "sum.golang.org", "github.com"]
            source = "https://" + package
        else:
            parsed = urllib.parse.urlsplit(source)
            if (parsed.scheme != "https" or parsed.hostname != "github.com" or parsed.port
                    or parsed.username or parsed.password or parsed.query or parsed.fragment
                    or not re.fullmatch(r"/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/releases/download/[^/]+/[^/]+", parsed.path)):
                raise AcquisitionError("fixed official GitHub HTTPS release asset URL required")
            if urllib.parse.unquote(parsed.path.split("/")[5]) != args.version:
                raise AcquisitionError("release asset tag must match the declared exact version")
            if not re.fullmatch(r"[0-9a-f]{64}", args.sha256 or ""):
                raise AcquisitionError("publisher release SHA-256 is required")
            if len(binaries) != 1:
                raise AcquisitionError("one selected executable per release asset plan")
            if args.member and (Path(args.member).is_absolute() or ".." in Path(args.member).parts):
                raise AcquisitionError("safe archive member path required")
            hosts = ["github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com"]
        item = {"schema": SCHEMA, "id": uuid.uuid4().hex, "tool": args.tool,
                "backend": args.backend, "package": package, "version": args.version,
                "binaries": list(dict.fromkeys(binaries)), "source": source,
                "sha256": args.sha256 or "", "member": args.member or "",
                "allow_build": args.allow_build, "allow_scripts": args.allow_scripts,
                "budget_seconds": args.budget_seconds,
                "network_hosts": hosts, "created": int(time.time()),
                "workspace": str(self.workspace), "requires_task_network_authorization": True,
                "provenance_note": "registry metadata/dependency hashes are not independent publisher authentication"}
        if persist:
            with self.lock():
                atomic_json(self.file("plans", item["id"]), item)
        return item

    def clean_env(self, install):
        # Never inherit API keys, cloud auth, git helpers, agent config or HOME.
        env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": str(self.root / "home"),
               "LANG": "C.UTF-8", "TMPDIR": str(install), "PYTHONDONTWRITEBYTECODE": "1",
               "PIP_DISABLE_PIP_VERSION_CHECK": "1", "PIP_NO_INPUT": "1", "PIP_CONFIG_FILE": os.devnull,
               "PIP_CACHE_DIR": str(self.root / "cache"), "npm_config_cache": str(self.root / "cache" / "npm"),
               "npm_config_userconfig": os.devnull, "npm_config_globalconfig": str(self.root / "home" / "no-global-npmrc"),
               "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0", "GOTOOLCHAIN": "local",
               "GOPROXY": "https://proxy.golang.org", "GOSUMDB": "sum.golang.org",
               "GOCACHE": str(self.root / "cache" / "go-build"), "GOPATH": str(self.root / "cache" / "go")}
        # Preserve only task egress. The literal artex-pace pair is a public
        # recording-proxy pacing marker, not an authentication credential.
        for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "all_proxy", "no_proxy"):
            value = os.environ.get(name)
            if value:
                if name.lower() != "no_proxy":
                    parsed = urllib.parse.urlsplit(value)
                    marker = parsed.username == "artex-pace" and parsed.password == "artex-pace"
                    if (parsed.username or parsed.password) and not marker:
                        raise AcquisitionError("authenticated proxy requires separately provisioned execution support")
                    if parsed.scheme not in ("http", "https", "socks5", "socks5h") or not parsed.hostname:
                        raise AcquisitionError("supported explicit task proxy URL required")
                env[name] = value
        # Non-secret cancellation attribution must survive the credential strip.
        # The server's local task kill switch also uses this marker if an
        # installer descendant changes cwd or is reparented after its parent exits.
        task_id = os.environ.get("ARTEX_EXEC_TASK", "")
        if task_id:
            if not re.fullmatch(r"[0-9]{1,20}", task_id):
                raise AcquisitionError("bounded numeric task cancellation identity required")
            env["ARTEX_EXEC_TASK"] = task_id
        # Copy public certificates only, never keys or arbitrary trust/config
        # directories. Keep TLS verification on for every installer backend.
        ca_path = os.environ.get("SSL_CERT_FILE") or os.environ.get("REQUESTS_CA_BUNDLE")
        if ca_path:
            with open(ca_path, "rb") as source:
                public_ca = source.read(2 * 1024 * 1024 + 1)
            if (len(public_ca) > 2 * 1024 * 1024 or b"PRIVATE KEY" in public_ca
                    or b"-----BEGIN CERTIFICATE-----" not in public_ca):
                raise AcquisitionError("bounded public certificate bundle required for task proxy")
            certificate = install / "task-public-ca.pem"
            with certificate.open("xb") as output:
                output.write(public_ca)
            ssl.create_default_context(cafile=str(certificate))
            for name in ("SSL_CERT_FILE", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE", "GIT_SSL_CAINFO", "NODE_EXTRA_CA_CERTS"):
                env[name] = str(certificate)
            env["npm_config_cafile"] = str(certificate)
        env["NODE_USE_ENV_PROXY"] = "1"
        return env

    def command(self, argv, install, log, env):
        # No shell, no lifecycle scan/version checks; package installation only.
        if time.monotonic() >= self.deadline:
            raise AcquisitionError("acquisition time budget exhausted before installer command")
        with log.open("ab") as output:
            child = subprocess.Popen(argv, cwd=install, env=env, stdin=subprocess.DEVNULL,
                                     stdout=output, stderr=output)
            # Inherit the task shell's process group: do not detach from its
            # pause/kill switch. Direct installer timeout is not subtree cleanup
            # attestation; the execution backend owns task-wide termination.
            deadline = self.deadline
            try:
                while child.poll() is None:
                    if time.monotonic() > deadline or log.stat().st_size > MAX_LOG:
                        raise AcquisitionError("installation time/output budget exceeded")
                    time.sleep(0.2)
                if time.monotonic() > deadline:
                    raise AcquisitionError("acquisition time budget exceeded")
                if log.stat().st_size > MAX_LOG:
                    raise AcquisitionError("installation output budget exceeded")
                if child.returncode:
                    raise AcquisitionError("installer failed; inspect the private task-local log")
            finally:
                if child.poll() is None:
                    child.terminate()
                    try:
                        child.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        child.wait()

    def release(self, plan, install, env):
        asset = install / "download.asset"
        request = urllib.request.Request(plan["source"], headers={"User-Agent": "ARTEX-task-tool-acquisition/1"})
        class ReleaseRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                target = urllib.parse.urlsplit(newurl)
                if (target.scheme != "https" or target.hostname not in plan["network_hosts"]
                        or target.username or target.password or target.port not in (None, 443)):
                    raise AcquisitionError("release redirect left declared source hosts")
                return super().redirect_request(req, fp, code, msg, headers, newurl)
        proxies = {}
        for scheme in ("http", "https"):
            value = env.get(scheme + "_proxy") or env.get(scheme.upper() + "_PROXY")
            if value:
                proxies[scheme] = value
        if not proxies.get("https") and (env.get("ALL_PROXY") or env.get("all_proxy")):
            raise AcquisitionError("release downloads require an explicit supported HTTPS_PROXY; refusing implicit direct fallback")
        if any(urllib.parse.urlsplit(value).scheme not in ("http", "https") for value in proxies.values()):
            raise AcquisitionError("release transport requires an HTTP(S) task proxy; provision a compatible egress path")
        context = ssl.create_default_context(cafile=env.get("SSL_CERT_FILE"))
        client = urllib.request.build_opener(urllib.request.ProxyHandler(proxies),
                    urllib.request.HTTPSHandler(context=context), ReleaseRedirect())
        deadline = self.deadline
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise AcquisitionError("acquisition time budget exhausted before download")
        with client.open(request, timeout=min(60, remaining)) as response, asset.open("xb") as output:
            final = urllib.parse.urlsplit(response.geturl())
            if final.scheme != "https" or final.hostname not in plan["network_hosts"]:
                raise AcquisitionError("release redirect left declared source hosts")
            total = 0
            while True:
                part = response.read(1024 * 1024)
                if not part:
                    break
                total += len(part)
                if time.monotonic() > deadline:
                    raise AcquisitionError("release download time budget exceeded")
                if total > MAX_DOWNLOAD:
                    raise AcquisitionError("release asset size budget exceeded")
                output.write(part)
        if digest(asset) != plan["sha256"]:
            raise AcquisitionError("release SHA-256 mismatch; executable was not installed")
        binary = install / "bin" / plan["binaries"][0]
        member = plan["member"]
        if member:
            if zipfile.is_zipfile(asset):
                bounded_zip_directory(asset)
                with zipfile.ZipFile(asset) as archive:
                    info = archive.getinfo(member)
                    if info.is_dir() or info.file_size > MAX_DOWNLOAD or stat.S_ISLNK(info.external_attr >> 16):
                        raise AcquisitionError("archive member must be a bounded regular executable")
                    with archive.open(info) as source, binary.open("xb") as target:
                        self.copy_member(source, target)
            else:
                # Streaming avoids retaining every TAR header in memory.
                # Bound skipped data as well as the selected executable.
                found = False
                total_size = 0
                header_count = 0
                header_bytes = 0
                class BoundedTarInfo(tarfile.TarInfo):
                    @classmethod
                    def frombuf(cls, buf, encoding, errors):
                        nonlocal header_count, header_bytes
                        info = super().frombuf(buf, encoding, errors)
                        header_count += 1
                        header_bytes += info.size
                        extended = info.type in (tarfile.XHDTYPE, tarfile.XGLTYPE,
                                                 tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK)
                        if (header_count > 4096 or info.size < 0 or header_bytes > 2 * MAX_DOWNLOAD
                                or (extended and info.size > 2 * 1024 * 1024)
                                or time.monotonic() > deadline):
                            raise AcquisitionError("TAR header/extension budget exceeded")
                        return info
                with tarfile.open(asset, "r|*", tarinfo=BoundedTarInfo) as archive:
                    for count, info in enumerate(archive, start=1):
                        total_size += info.size
                        if count > 4096 or info.size < 0 or total_size > 2 * MAX_DOWNLOAD:
                            raise AcquisitionError("TAR directory/data exceeds supported archive budget")
                        if time.monotonic() > self.deadline:
                            raise AcquisitionError("archive traversal time budget exceeded")
                        if info.name != member:
                            continue
                        if not info.isfile() or info.size > MAX_DOWNLOAD:
                            raise AcquisitionError("archive member must be a bounded regular executable")
                        with archive.extractfile(info) as source, binary.open("xb") as target:
                            self.copy_member(source, target)
                        found = True
                        break
                if not found:
                    raise AcquisitionError("declared archive member was not found")
        else:
            os.replace(asset, binary)
        binary.chmod(0o700)

    def copy_member(self, source, target):
        total = 0
        while True:
            part = source.read(1024 * 1024)
            if not part:
                return
            total += len(part)
            if time.monotonic() > self.deadline:
                raise AcquisitionError("archive extraction time budget exceeded")
            if total > MAX_DOWNLOAD:
                raise AcquisitionError("archive output size budget exceeded")
            target.write(part)

    def status(self, identity):
        _, record = private_json(self.file("operations", identity))
        if (record.get("id") != identity or record.get("schema") != SCHEMA
                or record.get("workspace") != str(self.workspace)):
            raise AcquisitionError("operation receipt identity mismatch")
        if record.get("state") == "installed-not-executed":
            observations = []
            for item in record.get("executables", []):
                candidate = Path(item["path"])
                if not candidate.is_absolute() or not candidate.is_relative_to(self.root / "installs" / identity):
                    raise AcquisitionError("receipt executable path left its installation directory")
                # This checks file integrity only, not behavior or connectivity.
                exists = candidate.is_file()
                observations.append({"name": item["name"], "present": exists,
                    "digest_matches": exists and digest(candidate) == item["sha256"]})
            record["file_observations"] = observations
            record["functional_readiness_verified"] = False
        return record

    def install(self, identity, allow_network):
        if not allow_network:
            raise AcquisitionError("explicit --allow-network required within the task's authorized network policy")
        with self.lock():
            path = self.file("plans", identity)
            raw, plan = private_json(path)
            if plan.get("id") != identity or plan.get("workspace") != str(self.workspace) or plan.get("schema") != SCHEMA:
                raise AcquisitionError("plan identity/workspace mismatch")
            # Revalidate local plans before using any values as installer input.
            if type(plan.get("allow_build")) is not bool or type(plan.get("allow_scripts")) is not bool:
                raise AcquisitionError("explicit plan policy flags required")
            from types import SimpleNamespace
            rebuilt = self.plan(SimpleNamespace(tool=plan["tool"], backend=plan["backend"],
                package=plan["package"], version=plan["version"], binary=plan["binaries"],
                source=plan["source"], sha256=plan["sha256"], member=plan["member"],
                allow_build=plan["allow_build"], allow_scripts=plan["allow_scripts"],
                budget_seconds=plan["budget_seconds"]), persist=False)
            rebuilt.update(id=identity, created=plan["created"])
            if rebuilt != plan:
                raise AcquisitionError("saved plan differs from its declared acquisition contract")
            operation = self.file("operations", identity)
            if operation.exists():
                _, previous = private_json(operation)
                if previous.get("plan_sha256") != hashlib.sha256(raw).hexdigest():
                    raise AcquisitionError("immutable plan changed after acquisition began")
                return {**previous, "replayed": False, "note": "existing operation returned; started/failed operations are never automatically rerun"}
            install = confined(self.workspace, self.root / "installs" / identity)
            if shutil.disk_usage(self.root).free < 512 * 1024 * 1024:
                raise AcquisitionError("insufficient task storage headroom for acquisition")
            install.mkdir(mode=0o700)
            (install / "bin").mkdir(mode=0o700)
            record = {"schema": SCHEMA, "id": identity, "state": "started", "backend": plan["backend"],
                      "package": plan["package"], "version": plan["version"],
                      "plan_sha256": hashlib.sha256(raw).hexdigest(), "updated": int(time.time()),
                      "workspace": str(self.workspace), "executor_uid": os.getuid(),
                      "platform": sys.platform, "machine": os.uname().machine,
                      "executed_after_install": False, "automatic_retry": False,
                      "budget_seconds": plan["budget_seconds"]}
            # Durable intent precedes package manager execution/network mutation.
            atomic_json(operation, record)
            log = self.root / "logs" / (identity + ".log")
            try:
                self.deadline = time.monotonic() + plan["budget_seconds"]
                env = self.clean_env(install)
                if plan["backend"] == "python":
                    python = shutil.which("python3")
                    if not python:
                        raise AcquisitionError("Python runtime unavailable; provision an execution backend")
                    self.command([python, "-m", "venv", "--copies", str(install / "venv")], install, log, env)
                    pip = [str(install / "venv" / "bin" / "python"), "-m", "pip", "--isolated", "install",
                           "--no-input", "--disable-pip-version-check", "--index-url", "https://pypi.org/simple",
                           "--report", str(install / "python-install-report.json")]
                    if env.get("SSL_CERT_FILE"):
                        pip += ["--cert", env["SSL_CERT_FILE"]]
                    if not plan["allow_build"]:
                        pip += ["--only-binary=:all:"]
                    self.command(pip + [plan["package"] + "==" + plan["version"]], install, log, env)
                    binary_root = install / "venv" / "bin"
                elif plan["backend"] == "npm":
                    npm = shutil.which("npm")
                    if not npm:
                        raise AcquisitionError("npm unavailable; provision an execution backend")
                    command = [npm, "install", "--prefix", str(install / "npm"), "--no-audit", "--no-fund",
                               "--registry=https://registry.npmjs.org"]
                    if not plan["allow_scripts"]:
                        command += ["--ignore-scripts"]
                    self.command(command + [plan["package"] + "@" + plan["version"]], install, log, env)
                    binary_root = install / "npm" / "node_modules" / ".bin"
                elif plan["backend"] == "go":
                    go = shutil.which("go")
                    if not go:
                        raise AcquisitionError("Go unavailable; use a pinned release binary or provision Go")
                    env["GOBIN"] = str(install / "bin")
                    self.command([go, "install", plan["package"] + "@" + plan["version"]], install, log, env)
                    binary_root = install / "bin"
                else:
                    self.release(plan, install, env)
                    binary_root = install / "bin"
                executables = []
                for name in plan["binaries"]:
                    candidate = binary_root / name
                    resolved = candidate.resolve()
                    # Venv Python commonly points at the system interpreter.
                    venv_python = plan["backend"] == "python" and name in ("python", "python3")
                    if not (resolved.is_relative_to(install) or venv_python) or not candidate.is_file() or not os.access(candidate, os.X_OK):
                        raise AcquisitionError("declared executable unavailable after installation")
                    executables.append({"name": name, "path": str(candidate), "sha256": digest(candidate)})
                if time.monotonic() > self.deadline:
                    raise AcquisitionError("acquisition budget exhausted during executable recording")
                provenance = []
                for name in ("python-install-report.json", "npm/package-lock.json"):
                    artifact = install / name
                    if artifact.is_file() and not artifact.is_symlink():
                        provenance.append({"path": str(artifact), "sha256": digest(artifact)})
                record.update(state="installed-not-executed", executables=executables, source=plan["source"],
                              provenance_files=provenance,
                              functional_readiness_verified=False,
                              dependency_graph_fully_locked=False)
            except Exception as exc:
                record.update(state="failed-or-incomplete", error_category=type(exc).__name__,
                              reason=str(exc) if isinstance(exc, AcquisitionError) else "installer/internal operation failed; inspect private task-local logs",
                              note="no automatic retry; inspect task-local logs and files before creating a new plan")
                raise
            finally:
                record["updated"] = int(time.time())
                atomic_json(operation, record)
            return record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", default=os.getcwd())
    commands = parser.add_subparsers(dest="command", required=True)
    catalog = commands.add_parser("catalog")
    catalog.add_argument("--query", default="")
    catalog.add_argument("--limit", type=int, choices=range(1, 65), default=8)
    commands.add_parser("inventory")
    plan = commands.add_parser("plan")
    plan.add_argument("--tool", required=True)
    plan.add_argument("--backend", choices=("python", "npm", "go", "release"))
    plan.add_argument("--package")
    plan.add_argument("--version", required=True)
    plan.add_argument("--binary", action="append")
    plan.add_argument("--source")
    plan.add_argument("--sha256")
    plan.add_argument("--member")
    plan.add_argument("--budget-seconds", type=int, default=600,
                      help="total acquisition wall-clock budget (30..600); select within task time remaining")
    plan.add_argument("--allow-build", action="store_true")
    plan.add_argument("--allow-scripts", action="store_true")
    install = commands.add_parser("install")
    install.add_argument("id")
    install.add_argument("--allow-network", action="store_true")
    status = commands.add_parser("status")
    status.add_argument("id")
    args = parser.parse_args()
    os.umask(0o077)
    if args.command == "catalog":
        data = json.loads(CATALOG.read_text())
        query = args.query.strip().lower()
        matches = [entry for entry in data["tools"] if not query or query in json.dumps(entry).lower()]
        emit({"schema": SCHEMA, "tools": matches[:args.limit], "more_matches": len(matches) > args.limit,
              "catalog_is_not_an_allowlist": True, "functional_readiness_verified": False})
        return
    toolbox = Toolbox(args.workspace)
    if args.command == "inventory":
        emit(toolbox.inventory())
    elif args.command == "plan":
        emit(toolbox.plan(args))
    elif args.command == "install":
        emit(toolbox.install(args.id, args.allow_network))
    else:
        emit(toolbox.status(args.id))


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        # Do not publish package-manager stderr or request URLs/credentials.
        emit({"ok": False, "category": type(exc).__name__,
              "message": str(exc) if isinstance(exc, AcquisitionError) else "acquisition unavailable; inspect task-local state", "automatic_retry": False})
        raise SystemExit(1)
