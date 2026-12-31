import json
import os
import socket
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import importlib.util

_spec = importlib.util.spec_from_file_location("tor_egress", Path(__file__).with_name("tor-egress.py"))
te = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(te)


class FakeTorControlServer(threading.Thread):
    def __init__(self):
        super().__init__(daemon=True)
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(1)
        self.port = self.sock.getsockname()[1]
        self.commands = []

    def run(self):
        try:
            conn, _ = self.sock.accept()
            fh = conn.makefile("rb")
            while True:
                line = fh.readline()
                if not line:
                    break
                cmd = line.decode().strip()
                self.commands.append(cmd)
                if cmd.startswith("AUTHENTICATE"):
                    conn.sendall(b"250 OK\r\n")
                elif cmd.startswith("GETINFO"):
                    conn.sendall(b"250-status/bootstrap-phase=NOTICE PROGRESS=100 COUNT=3\r\n250 OK\r\n")
                elif cmd.startswith("SIGNAL"):
                    conn.sendall(b"250 OK\r\n")
                else:
                    conn.sendall(b"552 Unrecognized command\r\n")
            conn.close()
        except OSError:
            pass

    def stop(self):
        try:
            self.sock.close()
        except OSError:
            pass


class TorrcTest(unittest.TestCase):
    def test_torrc_ports(self):
        text = te.torrc_text("172.28.0.1")
        self.assertIn("SocksPort 127.0.0.1:9050", text)
        self.assertIn("SocksPort 172.28.0.1:9050", text)
        self.assertIn("TransPort 0.0.0.0:9040", text)
        self.assertIn("DNSPort 0.0.0.0:5353", text)
        self.assertIn("ControlPort 127.0.0.1:9051", text)
        self.assertIn("ExitRelay 0", text)


class NatRulesTest(unittest.TestCase):
    def test_restore_contains_redirects_and_returns(self):
        text = te.build_nat_restore(["br-aaaabbbbcccc"], ["203.0.113.7"], ["172.28.0.10"])
        lines = text.splitlines()
        self.assertTrue(text.startswith("*nat\n"))
        self.assertIn("-A ARTEX_TOR_EGRESS -s 172.28.0.10/32 -j RETURN", lines)
        self.assertIn("-A ARTEX_TOR_EGRESS -i br-aaaabbbbcccc -d 203.0.113.7/32 -j RETURN", lines)
        self.assertIn("-A ARTEX_TOR_EGRESS -i br-aaaabbbbcccc -p tcp -j REDIRECT --to-ports 9040", lines)
        self.assertTrue(text.endswith("COMMIT\n"))

    def test_private_returns_precede_redirects(self):
        text = te.build_nat_restore(["br-aaaabbbbcccc"], [], [])
        lines = text.splitlines()
        redirect_idx = next(i for i, l in enumerate(lines) if "REDIRECT --to-ports 9040" in l)
        for dest in te.PRIVATE_DESTS:
            idx = next(i for i, l in enumerate(lines) if f"-d {dest} -j RETURN" in l)
            self.assertLess(idx, redirect_idx)
        dns_idx = next(i for i, l in enumerate(lines) if "--dport 53" in l)
        self.assertLess(dns_idx, redirect_idx)

    def test_resolve_bypass_dedups_and_skips_failures(self):
        fake = {
            "a.example": ("a.example", [], ["203.0.113.1", "203.0.113.2"]),
            "b.example": ("b.example", [], ["203.0.113.2"]),
        }
        def fake_gethost(domain):
            if domain == "bad.example":
                raise socket.gaierror("nope")
            return fake[domain]
        with mock.patch.object(te.socket, "gethostbyname_ex", fake_gethost):
            got = te.resolve_bypass(["a.example", "b.example", "bad.example"])
        self.assertEqual(got, ["203.0.113.1", "203.0.113.2"])


class ArenaBypassTest(unittest.TestCase):
    def test_arena_domains_in_bypass_list(self):
        for dom in ("arena.ai", "www.google.com", "www.gstatic.com"):
            self.assertIn(dom, te.BYPASS_DOMAINS)

    def test_arena_bridge_marker_matches_fleet_containers(self):
        self.assertIn(te.ARENA_BRIDGE_MARKER, "own_artex-arena-bridge-1")
        self.assertIn(te.ARENA_BRIDGE_MARKER, "own_artex-arena-bridge-3")


class ControlProtocolTest(unittest.TestCase):
    def test_bootstrap_and_newnym(self):
        server = FakeTorControlServer()
        server.start()
        self.addCleanup(server.stop)
        ctrl = te.TorControl("127.0.0.1", server.port, timeout=5)
        self.addCleanup(ctrl.close)
        self.assertEqual(ctrl.bootstrap_progress(), 100)
        ctrl.newnym()
        self.assertTrue(any(c.startswith("SIGNAL NEWNYM") for c in server.commands))

    def test_rotate_once_writes_status_without_transparent(self):
        server = FakeTorControlServer()
        server.start()
        self.addCleanup(server.stop)
        ctrl = te.TorControl("127.0.0.1", server.port, timeout=5)
        self.addCleanup(ctrl.close)
        with tempfile.TemporaryDirectory() as tmp:
            status = Path(tmp) / "status.json"
            with mock.patch.object(te, "check_exit_ip", return_value="198.51.100.9"):
                doc = te.rotate_once(ctrl, status, "docker-compose.deploy.yml", False)
            self.assertEqual(doc["ip"], "198.51.100.9")
            self.assertEqual(json.loads(status.read_text())["ip"], "198.51.100.9")



class SystemTorStopTest(unittest.TestCase):
    def test_stops_system_tor_via_systemctl_with_service_fallback(self):
        import subprocess
        from unittest import mock

        calls = []

        def fake_run(cmd, **kw):
            calls.append(list(cmd))
            # systemctl fails (rc=1) -> fallback to `service tor stop`
            return subprocess.CompletedProcess(cmd, 1 if cmd[0] == "systemctl" else 0)

        with mock.patch.object(te.subprocess, "run", fake_run):
            te._stop_system_tor()
        self.assertEqual(calls[0][:3], ["systemctl", "stop", "tor"])
        self.assertEqual(calls[1][:3], ["service", "tor", "stop"])

if __name__ == "__main__":
    unittest.main()
