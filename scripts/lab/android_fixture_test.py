#!/usr/bin/env python3
"""Build and exercise only the repository's harmless offline Android fixture.

No arbitrary APK input. Local screenshots/logs remain in ignored private state.
No Drive/token/tailnet configuration is used by this test.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
import zipfile

PACKAGE = 'ai.artex.lab.fixture'
SOURCE = Path(__file__).parent / 'fixtures/android'
OUTPUT = Path('.lab-state/android-fixture')
PHASE = 'startup'


def command(*args, timeout=120):
    result = subprocess.run([str(arg) for arg in args], capture_output=True, timeout=timeout, check=False)
    if result.returncode:
        raise RuntimeError('fixture command failed: '+Path(str(args[0])).name)
    return result.stdout


def build(source=SOURCE,output=OUTPUT):
    sdk = Path(os.environ['ANDROID_HOME'])
    platforms = sdk / 'platforms/android-35/android.jar'
    tools = sorted((sdk/'build-tools').iterdir(), key=lambda path: [int(p) if p.isdigit() else 0 for p in path.name.split('.')])[-1]
    classes, dex = output/'classes', output/'dex'
    classes.mkdir(parents=True, exist_ok=True)
    dex.mkdir(parents=True, exist_ok=True)
    unsigned, aligned, apk = output/'unsigned.apk', output/'aligned.apk', output/'fixture.apk'
    command('javac', '-source', '8', '-target', '8', '-classpath', platforms, '-d', classes, source/'MainActivity.java')
    command(tools/'d8', '--lib', platforms, '--min-api', '26', '--output', dex, *classes.rglob('*.class'))
    command(tools/'aapt2', 'link', '-I', platforms, '--manifest', source/'AndroidManifest.xml', '-o', unsigned)
    with zipfile.ZipFile(unsigned, 'a') as archive:
        archive.write(dex/'classes.dex', 'classes.dex')
    command(tools/'zipalign', '-f', '4', unsigned, aligned)
    key = output/'fixture.keystore'
    if not key.exists():
        # Public throwaway TEST signing password; never used for real applications.
        command('keytool', '-genkeypair', '-keystore', key, '-storepass', 'android', '-keypass', 'android',
                '-alias', 'fixture', '-keyalg', 'RSA', '-keysize', '2048', '-validity', '2', '-dname', 'CN=Harmless ARTEX fixture')
    command(tools/'apksigner', 'sign', '--ks', key, '--ks-pass', 'pass:android', '--key-pass', 'pass:android',
            '--out', apk, aligned)
    command(tools/'apksigner', 'verify', apk)
    return apk


def emulator_snapshot(action, name):
    # adb emu can return exit code zero for console KO responses. Never treat
    # process exit alone as proof of a successful save/load.
    raw = command('adb', 'emu', 'avd', 'snapshot', action, name, timeout=180)
    lines = [line.strip() for line in raw.splitlines()]
    if any(line.startswith(b'KO') for line in lines) or b'OK' not in lines:
        raise RuntimeError('emulator console did not acknowledge snapshot operation')


def reconnect_after_snapshot():
    # A restored adbd can leave the host server waiting on a stale pre-restore
    # transport. Reset only this dedicated runner's ADB client/server channel;
    # never replay snapshot load or any guest/sample mutation.
    command('adb','kill-server',timeout=30)
    command('adb','start-server',timeout=30)
    command('adb','wait-for-device',timeout=180)


def wait_android_ready(seconds=120):
    # Snapshot restore restarts services asynchronously. Retry READS only, never
    # retry the mutating load operation after an ambiguous timeout.
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            booted = command('adb', 'shell', 'getprop', 'sys.boot_completed', timeout=10).strip() == b'1'
            packages = command('adb', 'shell', 'pm', 'path', 'android', timeout=10)
            if booted and b'package:' in packages:
                return
        except (RuntimeError, subprocess.TimeoutExpired):
            pass
        time.sleep(1)
    raise RuntimeError('Android services did not become ready')


def hierarchy():
    command('adb', 'shell', 'uiautomator', 'dump', '/sdcard/artex-fixture.xml', timeout=30)
    raw = command('adb', 'exec-out', 'cat', '/sdcard/artex-fixture.xml')
    return ET.fromstring(raw)


def wait_for_counter(value, seconds=45):
    deadline = time.monotonic()+seconds
    while time.monotonic() < deadline:
        tree = hierarchy()
        if any(node.get('text') == f'Counter: {value}' for node in tree.iter('node')):
            return tree
        time.sleep(0.25)
    raise RuntimeError('fixture UI predicate timed out')


def main():
    global PHASE
    PHASE='build'
    started = time.monotonic()
    OUTPUT.mkdir(mode=0o700, parents=True, exist_ok=True)
    apk = build()
    command('adb', 'wait-for-device')
    PHASE='adb-root'
    command('adb', 'root')
    command('adb', 'wait-for-device')
    if command('adb', 'shell', 'id', '-u').strip() != b'0':
        raise RuntimeError('selected fixture image is not root-capable')
    command('adb', 'shell', 'input', 'keyevent', '82')
    command('adb', 'logcat', '-c')
    # Same-emulator clean reset proof, not a cross-runner snapshot portability claim.
    PHASE='snapshot-save'
    wait_android_ready()
    emulator_snapshot('save', 'artex-clean-fixture')
    PHASE='install-launch'
    command('adb', 'install', '-r', apk)
    command('adb', 'shell', 'am', 'start', '-W', '-n', PACKAGE+'/.MainActivity')
    PHASE='adb-transfer'
    transfer = b'ARTEX harmless ADB roundtrip\x00'*2048
    local_file = OUTPUT/'transfer.bin'
    local_file.write_bytes(transfer)
    command('adb', 'push', local_file, '/data/local/tmp/artex-fixture.bin')
    received = command('adb', 'exec-out', 'cat', '/data/local/tmp/artex-fixture.bin')
    if hashlib.sha256(received).digest() != hashlib.sha256(transfer).digest():
        raise RuntimeError('ADB transfer integrity failed')
    PHASE='ui-observation'
    tree = wait_for_counter(0)
    button = next(node for node in tree.iter('node') if node.get('text','').lower() == 'advance fixture')
    coords = [int(value) for value in re.findall(r'\d+', button.get('bounds',''))]
    if len(coords) != 4:
        raise RuntimeError('fixture button bounds invalid')
    command('adb', 'shell', 'input', 'tap', (coords[0]+coords[2])//2, (coords[1]+coords[3])//2)
    wait_for_counter(1)
    PHASE='screenshot'
    screenshot = command('adb', 'exec-out', 'screencap', '-p')
    if not screenshot.startswith(b'\x89PNG\r\n\x1a\n'):
        raise RuntimeError('invalid screenshot')
    (OUTPUT/'screen.png').write_bytes(screenshot)
    PHASE='logs'
    logs = command('adb', 'logcat', '-d', '-s', 'ARTEX_FIXTURE:I', '*:S')
    if b'counter=1' not in logs:
        raise RuntimeError('expected fixture event absent')
    (OUTPUT/'events.log').write_bytes(logs)
    command('adb', 'shell', 'am', 'force-stop', PACKAGE)
    PHASE='snapshot-load-ack'
    emulator_snapshot('load', 'artex-clean-fixture')
    PHASE='snapshot-adb-reconnect'
    reconnect_after_snapshot()
    PHASE='snapshot-service-readiness'
    wait_android_ready()
    PHASE='snapshot-package-absence'
    paths = command('adb', 'shell', 'pm', 'list', 'packages', PACKAGE)
    if PACKAGE.encode() in paths:
        raise RuntimeError('snapshot did not reset fixture installation')
    report = {'fixture_only':True, 'install_launch':True, 'ui_interaction':True,
              'log_event':True, 'screenshot_png':True, 'same_job_snapshot_reset':True,
              'adb_root':True, 'adb_transfer_verified':True,
              'elapsed_seconds':round(time.monotonic()-started,2), 'screenshot_bytes':len(screenshot)}
    (OUTPUT/'manifest.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report))


if __name__ == '__main__':
    try:
        main()
    except Exception as exc:
        # Phase/category are fixed program values; never print raw subprocess output.
        print('::error title=Android fixture::Phase '+PHASE+' failed ('+type(exc).__name__+')',file=sys.stderr)
        raise SystemExit('Android harmless fixture failed; private local diagnostics require review') from None
