"""Explicit direct Windows-host stdio adapter, never a VM fallback.

Requires an ordinary-user process on a disposable Windows runner. A sample can
attack the same account/host and falsify evidence: this is NOT containment or
credential-free/tamper-proof execution. No production profile is registered by
importing this module. Infrastructure keys are not passed in agent environment.
"""
import csv
import ctypes
import io
import re
import hashlib
import json
import os
from pathlib import Path
import queue
import secrets
import subprocess
import tempfile
import threading
import time
import uuid

from guest_protocol import decode
from quarantine import opaque
from windows_guest_transport import WindowsGuest, GuestOutcomeAmbiguous, READ_METHODS, WRITE_METHODS, MAX_FRAME


class WindowsHostProcess(WindowsGuest):
    def __init__(self, directory, session_id, *, accept_unisolated_host=False,stop_event=None,startup_diagnostic=None):
        if os.name != 'nt' or accept_unisolated_host is not True:
            raise ValueError('explicit disposable Windows-host execution required')
        if ctypes.windll.shell32.IsUserAnAdmin():
            raise ValueError('ordinary Windows analysis account required; no elevation fallback')
        self.startup_diagnostic=startup_diagnostic
        self.stop_event=stop_event
        if stop_event is not None and stop_event.is_set():raise ValueError('Windows startup cancelled before agent launch')
        self.sid = opaque(session_id)
        self.root = Path(directory)
        if not self.root.is_absolute() or self.root.exists() or any(path.is_symlink() for path in self.root.parents):
            raise ValueError('fresh fixed host-agent directory required')
        from preflight import probe, requirements
        if requirements('windows-preflight', probe(self.root.parent)):
            raise ValueError('actual Windows allocation resource requirements not met')
        source = Path(__file__).with_name('windows_guest_agent.ps1')
        if source.is_symlink() or not source.is_file():
            raise ValueError('fixed agent source required')
        source = source.resolve()
        self.expected_agent = hashlib.sha256(source.read_bytes()).hexdigest()
        self.root.mkdir(mode=0o700)
        system = os.environ.get('SystemRoot', r'C:\Windows')
        # POSIX mode bits alone are not a Windows ACL. Remove inherited access
        # before writing even the local channel token. The same analysis account
        # and administrators can still tamper; this is not host isolation.
        whoami = Path(system) / 'System32' / 'whoami.exe'
        identity_result = subprocess.run([str(whoami), '/user', '/fo', 'csv', '/nh'],
                                         capture_output=True, timeout=10, check=True)
        if len(identity_result.stdout) > 8192:
            raise ValueError('bounded local identity required')
        rows = list(csv.reader(io.StringIO(identity_result.stdout.decode(errors='strict'))))
        if len(rows) != 1 or len(rows[0]) != 2 or not re.fullmatch(r'S-1-[0-9-]{3,180}', rows[0][1]):
            raise ValueError('canonical local account SID required')
        account_sid = rows[0][1]
        acl = subprocess.run([str(Path(system) / 'System32' / 'icacls.exe'), str(self.root),
                              '/inheritance:r', '/grant:r', '*' + account_sid + ':(OI)(CI)F',
                              '*S-1-5-18:(OI)(CI)F'],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
        if acl.returncode:
            raise ValueError('private Windows agent ACL setup failed')
        self.token = secrets.token_urlsafe(48)
        self.protocol_matched = False
        self.lock = threading.Lock()
        self.frames = queue.Queue(maxsize=2)
        self.closed = threading.Event()
        config = self.root / 'host-agent.json'
        # This local channel token is not a PAT, Drive or controller token. It
        # cannot protect against another program running as this same account.
        config.write_text(json.dumps({'version': 1, 'session_id': self.sid,
                                      'token': self.token, 'agent_sha256': self.expected_agent}))
        system = os.environ.get('SystemRoot', r'C:\Windows')
        executable = Path(system) / 'System32' / 'WindowsPowerShell' / 'v1.0' / 'powershell.exe'
        if not executable.is_file():
            raise ValueError('fixed installed Windows PowerShell required')
        names = ('SystemRoot', 'WINDIR', 'TEMP', 'TMP', 'USERPROFILE', 'LOCALAPPDATA',
                 'APPDATA', 'PATH', 'OS', 'COMSPEC', 'PROCESSOR_ARCHITECTURE')
        environment = {name: os.environ[name] for name in names if name in os.environ}
        # PowerShell needs executable suffix classification even in a stripped
        # environment. Without PATHEXT an explicit .exe may be shell-opened
        # instead of run, leaving LASTEXITCODE unset. Do not inherit user hooks.
        environment['PATHEXT']='.COM;.EXE;.BAT;.CMD'
        self.log = tempfile.TemporaryFile()
        try:
            self.process = subprocess.Popen(
                [str(executable), '-NoLogo', '-NoProfile', '-NonInteractive', '-File', str(source),
                 '-ConfigPath', str(config), '-Transport', 'Stdio', '-RuntimeContext', 'DisposableHost',
                 *(['-DiagnosticStartup'] if startup_diagnostic is not None else [])],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.log,
                env=environment, bufsize=0,
            )
        except Exception:
            self.log.close()
            raise ValueError('host agent startup rejected; no policy or execution-mode fallback') from None

        def read_frames():
            try:
                while not self.closed.is_set():
                    frame = self.process.stdout.readline(MAX_FRAME + 1)
                    if not frame or len(frame) > MAX_FRAME or not frame.endswith(b'\n'):
                        self.frames.put_nowait(None)
                        break
                    self.frames.put_nowait(frame)
            except (OSError, ValueError, queue.Full):
                # A full queue is a protocol violation, not permission to drop
                # a reply and interpret a later frame as another operation.
                self.closed.set()

        threading.Thread(target=read_frames, daemon=True).start()
        try:
            self.hello()
        except Exception:
            self.close()
            raise

    def call(self, method, params, operation_id=None, timeout=60):
        if method not in READ_METHODS | WRITE_METHODS or not isinstance(params, dict):
            raise ValueError('fixed host action required')
        if method in WRITE_METHODS and not self.protocol_matched:
            raise ValueError('host protocol negotiation required')
        identity = opaque(operation_id) if operation_id is not None else str(uuid.uuid4())
        frame = json.dumps({'version': 1, 'id': identity, 'method': method, 'params': params,
                            'token': self.token}, allow_nan=False).encode() + b'\n'
        if len(frame) > MAX_FRAME:
            raise ValueError('bounded host action required')
        sent = False
        response=None;value=None;failure_stage='preflight'
        with self.lock:
            try:
                if (self.stop_event is not None and self.stop_event.is_set()) or self.closed.is_set() or self.process.poll() is not None:
                    raise ValueError('host agent stopped')
                # Pipe writes run in a daemon thread so an unresponsive peer
                # cannot indefinitely block the supervisor before its deadline.
                failure_stage='write-frame'
                written = queue.Queue(maxsize=1)
                def write_frame():
                    try:
                        offset = 0
                        while offset < len(frame):
                            count = self.process.stdin.write(frame[offset:])
                            if not count:
                                raise OSError('host pipe closed')
                            offset += count
                        self.process.stdin.flush()
                        written.put_nowait(True)
                    except (OSError, ValueError):
                        written.put_nowait(False)
                sent = True
                threading.Thread(target=write_frame, daemon=True).start()
                deadline = time.monotonic() + timeout
                if not written.get(timeout=min(timeout, 15)):
                    raise ValueError('host pipe write failed')
                failure_stage='read-frame'
                response = None
                while time.monotonic() < deadline:
                    if (self.stop_event is not None and self.stop_event.is_set()) or self.closed.is_set() or os.fstat(self.log.fileno()).st_size > 16 * 1024**2:
                        raise ValueError('host protocol or stderr capacity')
                    try:
                        response = self.frames.get(timeout=min(1, max(0.01, deadline - time.monotonic())))
                        break
                    except queue.Empty:
                        continue
                if response is None:
                    raise ValueError('host response unavailable')
                failure_stage='decode-frame'
                value = decode(response, MAX_FRAME)
                failure_stage='validate-frame'
                if (not isinstance(value, dict) or value.get('version') != 1
                        or value.get('id') != identity or value.get('ok') is not True
                        or not isinstance(value.get('result'), dict)):
                    raise ValueError('host response rejected or uncorrelated')
                return value['result']
            except Exception:
                self.protocol_matched = False
                if self.startup_diagnostic is not None:
                    try:
                        self.log.seek(0)
                        diagnostic=self.log.read(8192).decode(errors='replace').lower()
                        categories={name:marker in diagnostic for name,marker in (
                            ('execution_policy','pssecurityexception'),('add_type','add-type'),
                            ('acl_setup','set-acl'),('console_encoding','inputencoding'),
                            ('object_construction','new-object'),('access_denied','access is denied'))}
                        stages=[stage for stage in ('assemblies','config','workspace','channel','read-frame','dispatch','response') if 'artex_startup:'+stage in diagnostic]
                        self.startup_diagnostic({'failure_stage':failure_stage,'response_present':response is not None,
                            'response_ok':isinstance(value,dict) and value.get('ok') is True,
                            'response_id_matches':isinstance(value,dict) and value.get('id')==identity,
                            'last_stage':stages[-1] if stages else 'unknown','stderr_present':bool(diagnostic),
                            'process_exited':self.process.poll() is not None,**categories})
                    except Exception:pass
                try:
                    self.close()
                except Exception:
                    pass
                if sent and method in WRITE_METHODS:
                    raise GuestOutcomeAmbiguous('host side effect uncertain; no replay') from None
                raise ValueError('host observation unavailable; no replay or transport fallback') from None

    def hello(self):
        value = self.call('guest.hello', {})
        if (value.get('agent_sha256') != self.expected_agent or value.get('ordinary_user') is not True
                or value.get('network_listener') is not False
                or value.get('execution_context') != 'DisposableHost'
                or value.get('containment_verified') is not False):
            raise ValueError('explicit host context and ordinary-user protocol required')
        self.protocol_matched = True
        return value

    def close(self):
        self.closed.set()
        try:
            if self.process.poll() is None:
                self.process.kill()
                self.process.wait(timeout=10)
        finally:
            for stream in (self.process.stdin, self.process.stdout):
                try:
                    stream.close()
                except (OSError, ValueError):
                    pass
            self.log.close()
            try:
                (self.root / 'host-agent.json').unlink()
            except FileNotFoundError:
                pass
        # Killing the adapter is not proof that sample descendants terminated.
        # The caller must preserve this limitation in the final report.

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
