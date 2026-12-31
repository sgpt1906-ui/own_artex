#!/usr/bin/env python3
"""Free rotating egress (Tor) manager for the ephemeral session runner.

Host-side helper (run by the session workflow / watch loop, never from inside
the snapshots) that gives target-bound container traffic a fresh public exit
IP about every 20 seconds, for free and with no credentials:

  setup    write a torrc (SOCKS on loopback+docker gateway, transparent
           TransPort/DNSPort, control port on loopback) and start tor
  apply    install transparent NAT redirect rules for the compose bridges:
           container TCP (and external DNS) goes into Tor, while private
           ranges, the Tailscale sidecar source, arena-bridge container
           sources, and account-service IPs
           (LLM providers, GitHub, Drive, HackerOne, package registries,
           arena.ai + Google/reCAPTCHA assets)
           stay direct on the stable runner IP
  rotate   loop forever: SIGNAL NEWNYM every --interval seconds (new exit
           for new connections), refresh bypass IPs/rules, record exit IP
  status   print bootstrap phase + last recorded exit IP

Deliberate non-goals: account-authenticated traffic (LLM APIs, HackerOne,
Drive/GitHub, Tailscale) is NOT rotated — a new IP per minute on logged-in
services looks like account theft and breaks streaming/long-lived
connections. Pace those clients under their caps instead (e.g. the Numes
rate settings power-up applies when enabled). UDP/ICMP cannot traverse Tor;
transparent mode covers TCP + external DNS only. Protocol/ops doc:
docs/TOR_EGRESS.md.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

CHAIN = "ARTEX_TOR_EGRESS"
PRIVATE_DESTS = [
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
    "224.0.0.0/4", "240.0.0.0/4",
]
# Account/client services that must keep the stable direct runner IP.
BYPASS_DOMAINS = [
    "api.numes.ai", "numes.ai",
    "api.openai.com", "api.anthropic.com", "generativelanguage.googleapis.com",
    "openrouter.ai", "api.deepseek.com", "api.x.ai", "api.mistral.ai",
    "api.github.com", "github.com", "codeload.github.com",
    "ghcr.io", "pkg-containers.githubusercontent.com",
    "storage.googleapis.com", "www.googleapis.com", "oauth2.googleapis.com",
    "drive.google.com", "docs.google.com",
    "api.hackerone.com", "hackerone.com",
    "hooks.slack.com",
    "pypi.org", "files.pythonhosted.org", "registry.npmjs.org",
    "proxy.golang.org", "go.dev", "deb.debian.org",
    "archive.ubuntu.com", "security.ubuntu.com", "ports.ubuntu.com",
    "login.tailscale.com", "controlplane.tailscale.com", "derp.tailscale.com",
    # Arena browser bridge (logged-in account service): Tor exits trigger
    # reCAPTCHA Enterprise security-check blocks and generation errors,
    # so the bridge egresses on the stable runner IP (see
    # ARENA_BRIDGE_MARKER below for the source-based bypass).
    "arena.ai", "www.google.com", "www.gstatic.com",
    "fonts.googleapis.com", "fonts.gstatic.com",
]
COMPOSE_NET_SUFFIXES = ("_artex_backend", "_runner-net", "_egress-net", "_artex_front")
# Containers whose name contains this marker (the Arena browser bridge,
# incl. fleet bridges arena-bridge-2..5) keep direct egress for ALL
# destinations: their logged-in browser traffic must not rotate through
# Tor exit IPs (account-theft heuristics, captcha/security blocks) and
# arena.ai sits behind a rotating-IP CDN, so IP-based bypass is fragile
# while the source-based RETURN is exact.
ARENA_BRIDGE_MARKER = "arena-bridge"


def _stop_system_tor() -> None:
    """Best-effort stop of the distro tor service.

    `apt-get install tor` auto-starts a system tor daemon binding
    127.0.0.1:9050, which makes our own tor exit immediately on
    startup ("bound to 127.0.0.1:9050: Address already in use") —
    observed live on Dec 28, where setup failed silently (fail-open)
    until the service was stopped by hand via Arena Control.
    """
    for cmd in (["systemctl", "stop", "tor"], ["service", "tor", "stop"]):
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            if res.returncode == 0:
                return
        except Exception:
            continue


def _has_user(name: str) -> bool:
    try:
        import pwd
        pwd.getpwnam(name)
        return True
    except Exception:
        return False


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def torrc_text(gateway_ip: str = "172.28.0.1", user: str = "") -> str:
    user_line = f"User {user}\n" if user else ""
    return (
        user_line +
        "SocksPort 127.0.0.1:9050\n"
        f"SocksPort {gateway_ip}:9050\n"
        "TransPort 0.0.0.0:9040\n"
        "DNSPort 0.0.0.0:5353\n"
        "ControlPort 127.0.0.1:9051\n"
        "CookieAuthentication 0\n"
        "DataDirectory /var/lib/tor\n"
        "Log notice file /var/log/tor/tor-egress.log\n"
        "AutomapHostsOnResolve 1\n"
        "ExitRelay 0\n"
    )


def resolve_bypass(domains) -> list[str]:
    ips = set()
    for domain in domains:
        try:
            _host, _aliases, addrs = socket.gethostbyname_ex(domain)
        except Exception:
            continue
        for addr in addrs:
            if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", addr or ""):
                ips.add(addr)
    return sorted(ips)


def build_nat_restore(bridges, bypass_ips, exclude_sources) -> str:
    """bridges: iterable of docker bridge interface names (br-…)."""
    lines = ["*nat", f":{CHAIN} - [0:0]"]
    for src in exclude_sources:
        lines.append(f"-A {CHAIN} -s {src}/32 -j RETURN")
    for iface in bridges:
        for dest in PRIVATE_DESTS:
            lines.append(f"-A {CHAIN} -i {iface} -d {dest} -j RETURN")
        for ip in bypass_ips:
            lines.append(f"-A {CHAIN} -i {iface} -d {ip}/32 -j RETURN")
        lines.append(f"-A {CHAIN} -i {iface} -p udp --dport 53 -j REDIRECT --to-ports 5353")
        lines.append(f"-A {CHAIN} -i {iface} -p tcp -j REDIRECT --to-ports 9040")
    lines.append("COMMIT")
    return "\n".join(lines) + "\n"


def apply_nat(restore_text: str):
    subprocess.run(["iptables", "-t", "nat", "-N", CHAIN],
                   capture_output=True, text=True, timeout=30)
    subprocess.run(["iptables", "-t", "nat", "-F", CHAIN],
                   capture_output=True, text=True, timeout=30)
    check = subprocess.run(["iptables", "-t", "nat", "-C", "PREROUTING", "-j", CHAIN],
                           capture_output=True, text=True, timeout=30)
    if check.returncode != 0:
        subprocess.run(["iptables", "-t", "nat", "-I", "PREROUTING", "1", "-j", CHAIN],
                       check=True, capture_output=True, text=True, timeout=30)
    subprocess.run(["iptables-restore", "--noflush"], input=restore_text,
                   capture_output=True, text=True, check=True, timeout=60)


def discover_bridges(compose_file: str):
    """Return (bridge_ifaces, exclude_source_ips) for compose networks.

    Exclude sources are containers that must never egress via Tor: the
    Tailscale sidecar and any arena-bridge container.
    """
    def run(*args, timeout=30):
        return subprocess.run(list(args), capture_output=True, text=True, timeout=timeout)

    nets = {}
    res = run("docker", "network", "ls", "--format", "{{.ID}} {{.Name}}")
    for line in (res.stdout or "").splitlines():
        parts = line.split(None, 1)
        if len(parts) == 2:
            nets[parts[0]] = parts[1].strip()
    bridges = []
    exclude_sources = []
    res = run("docker", "ps", "-q")
    for cid in (res.stdout or "").split():
        res = run("docker", "inspect", "-f",
                  "{{.Name}} {{range $k,$v := .NetworkSettings.Networks}}{{$k}}={{$v.IPAddress}} {{end}}", cid)
        fields = (res.stdout or "").split()
        if not fields:
            continue
        cname = fields[0].lstrip("/")
        for field in fields[1:]:
            if "=" not in field:
                continue
            net_name, ip = field.split("=", 1)
            if not any(net_name.endswith(sfx) for sfx in COMPOSE_NET_SUFFIXES):
                continue
            if ip and (cname.endswith("tailscale") or ARENA_BRIDGE_MARKER in cname):
                exclude_sources.append(ip)
    for nid, nname in nets.items():
        if not any(nname.endswith(sfx) for sfx in COMPOSE_NET_SUFFIXES):
            continue
        iface = f"br-{nid[:12]}"
        if Path(f"/sys/class/net/{iface}").exists():
            bridges.append(iface)
    return sorted(set(bridges)), sorted(set(exclude_sources))


class TorControl:
    def __init__(self, host="127.0.0.1", port=9051, timeout=10):
        self.addr = (host, port)
        self.timeout = timeout
        self.sock = None
        self.fh = None

    def connect(self):
        self.close()
        self.sock = socket.create_connection(self.addr, timeout=self.timeout)
        self.fh = self.sock.makefile("rb")
        self.cmd('AUTHENTICATE ""')
        return self

    def close(self):
        try:
            if self.fh is not None:
                self.fh.close()
        except Exception:
            pass
        try:
            if self.sock is not None:
                self.sock.close()
        except Exception:
            pass
        self.sock = self.fh = None

    def cmd(self, line: str) -> list[str]:
        if self.sock is None:
            self.connect()
        self.sock.sendall((line + "\r\n").encode())
        out = []
        while True:
            raw = self.fh.readline()
            if not raw:
                raise ConnectionError(f"control port closed during {line!r}")
            text = raw.decode("utf-8", "replace").rstrip("\r\n")
            out.append(text)
            if re.match(r"^\d{3} ", text) or text == "250":
                code = int(text[:3])
                if code >= 400:
                    raise RuntimeError(f"control error for {line!r}: {text}")
                return out

    def bootstrap_progress(self) -> int:
        lines = self.cmd("GETINFO status/bootstrap-phase")
        for line in lines:
            m = re.search(r"PROGRESS=(\d+)", line)
            if m:
                return int(m.group(1))
        return -1

    def wait_bootstrap(self, timeout: float) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                if self.bootstrap_progress() >= 100:
                    return True
            except Exception:
                try:
                    self.connect()
                except Exception:
                    pass
            time.sleep(2)
        return False

    def newnym(self):
        return self.cmd("SIGNAL NEWNYM")


def check_exit_ip() -> str:
    try:
        res = subprocess.run(
            ["curl", "-s", "--max-time", "25", "--socks5-hostname", "127.0.0.1:9050",
             "https://check.torproject.org/api/ip"],
            capture_output=True, text=True, timeout=35)
        data = json.loads(res.stdout or "{}")
        return str(data.get("IP") or "")
    except Exception:
        return ""


def write_status(path: Path, doc: dict):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(doc, indent=2) + "\n")
    os.replace(tmp, path)


def read_status(path: Path) -> dict:
    try:
        doc = json.loads(path.read_text())
        return doc if isinstance(doc, dict) else {}
    except Exception:
        return {}


def rotate_once(ctrl: TorControl, status_file: Path, compose_file: str,
                transparent: bool, extra_bypass=()) -> dict:
    ctrl.newnym()
    doc = {"state": "on", "rotated_at": _now(), "ip": check_exit_ip()}
    if transparent:
        bridges, exclude_sources = discover_bridges(compose_file)
        bypass = resolve_bypass([*BYPASS_DOMAINS, *extra_bypass])
        apply_nat(build_nat_restore(bridges, bypass, exclude_sources))
        doc["transparent"] = True
        doc["bridges"] = bridges
        doc["bypass_ips"] = len(bypass)
    write_status(status_file, doc)
    return doc


def main() -> int:
    ap = argparse.ArgumentParser(description="Free rotating egress (Tor) manager")
    ap.add_argument("--gateway-ip", default="172.28.0.1")
    ap.add_argument("--control-host", default="127.0.0.1")
    ap.add_argument("--control-port", type=int, default=9051)
    ap.add_argument("--status-file", default="/tmp/tor-egress-status.json")
    ap.add_argument("--torrc", default="/tmp/tor-egress-torrc")
    ap.add_argument("--compose-file", default="docker-compose.deploy.yml")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_setup = sub.add_parser("setup")
    p_setup.add_argument("--wait-seconds", type=float, default=180)
    p_apply = sub.add_parser("apply")
    p_apply.add_argument("--extra-bypass", default="")
    p_rot = sub.add_parser("rotate")
    p_rot.add_argument("--interval", type=float, default=20)
    p_rot.add_argument("--loops", type=int, default=0, help="0 = forever")
    p_rot.add_argument("--transparent", action="store_true")
    p_rot.add_argument("--extra-bypass", default="")
    sub.add_parser("status")

    args = ap.parse_args()
    status_file = Path(args.status_file)
    ctrl = TorControl(args.control_host, args.control_port)

    if args.cmd == "status":
        print(json.dumps(read_status(status_file), indent=2))
        return 0

    if args.cmd == "setup":
        tor = shutil.which("tor")
        if not tor:
            print("tor binary not found (install package: tor)", file=sys.stderr)
            return 1
        import pwd
        tor_user = "debian-tor" if _has_user("debian-tor") else ""
        # The tor package normally creates these, but make bootstrap robust
        # on minimal runner images: tor drops to `User` after start, so the
        # data dir and log file must be writable by that account up front.
        for directory, logfile in (("/var/lib/tor", None), ("/var/log/tor", "tor-egress.log")):
            try:
                path = Path(directory)
                path.mkdir(parents=True, exist_ok=True)
                if tor_user:
                    pw = pwd.getpwnam(tor_user)
                    os.chown(path, pw.pw_uid, pw.pw_gid)
                    if logfile:
                        target = path / logfile
                        target.touch(exist_ok=True)
                        os.chown(target, pw.pw_uid, pw.pw_gid)
            except Exception:
                pass
        Path(args.torrc).write_text(torrc_text(args.gateway_ip, tor_user))
        os.chmod(args.torrc, 0o644)
        _stop_system_tor()
        time.sleep(1)
        res = subprocess.run([tor, "--defaults-torrc", "/dev/null", "-f", args.torrc,
                              "--runasdaemon", "1"], capture_output=True, text=True, timeout=60)
        if res.returncode != 0:
            print(f"tor failed to start: {(res.stderr or res.stdout or '')[-500:]}", file=sys.stderr)
            return 1
        if not ctrl.wait_bootstrap(args.wait_seconds):
            print("tor did not bootstrap in time; rotation disabled (direct egress continues)",
                  file=sys.stderr)
            write_status(status_file, {"state": "bootstrap_failed", "updated_at": _now()})
            return 1
        write_status(status_file, {"state": "on", "bootstrapped_at": _now(),
                                   "ip": check_exit_ip()})
        print(f"tor bootstrapped; exit ip: {read_status(status_file).get('ip')}")
        return 0

    if args.cmd == "apply":
        extra = [d.strip() for d in (args.extra_bypass or "").split(",") if d.strip()]
        bridges, exclude_sources = discover_bridges(args.compose_file)
        if not bridges:
            print("no compose bridges discovered; transparent redirect not applied", file=sys.stderr)
            return 1
        bypass = resolve_bypass([*BYPASS_DOMAINS, *extra])
        apply_nat(build_nat_restore(bridges, bypass, exclude_sources))
        doc = {**read_status(status_file), "state": "on", "transparent": True,
               "bridges": bridges, "bypass_ips": len(bypass), "updated_at": _now()}
        write_status(status_file, doc)
        print(f"transparent redirect applied on bridges: {bridges}")
        return 0

    if args.cmd == "rotate":
        extra = [d.strip() for d in (args.extra_bypass or "").split(",") if d.strip()]
        loops = 0
        try:
            while True:
                try:
                    doc = rotate_once(ctrl, status_file, args.compose_file,
                                      bool(args.transparent), extra)
                    print(f"[{_now()}] tor exit ip: {doc.get('ip') or 'unknown'}", flush=True)
                except Exception as exc:
                    print(f"tor rotate error: {exc}", file=sys.stderr, flush=True)
                    ctrl.close()
                loops += 1
                if args.loops and loops >= args.loops:
                    break
                time.sleep(max(1.0, args.interval))
        except KeyboardInterrupt:
            pass
        finally:
            ctrl.close()
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
