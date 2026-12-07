#!/usr/bin/env python3
"""Stream Go JSON test output and expose bounded failure identities in checks.

Does not suppress failures or retry tests. Used because raw Actions log delivery
can be inaccessible even when check annotations remain available. Only validated
Go package/test identifiers, not test output or panic contents, enter annotations.
"""
import json
import re
import subprocess
import sys

IDENTIFIER = re.compile(r'[A-Za-z0-9_./-]{1,240}')


def main():
    if len(sys.argv) < 2 or sys.argv[1] != 'test' or '-json' not in sys.argv[2:]:
        raise SystemExit('Expected explicit go test -json invocation')
    failures = set()
    # Go's own suite timeout still governs each package. Do not introduce a
    # wrapper timeout that silently kills a healthy slower race-detector suite.
    with subprocess.Popen(['go', *sys.argv[1:]], stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT) as process:
        try:
            while True:
                raw = process.stdout.readline(1048577)
                if not raw:
                    break
                # Keep streaming ordinary output, including malformed/non-JSON
                # build errors. Never require full-suite buffering.
                try:
                    item = json.loads(raw) if len(raw) <= 1048576 else None
                except (ValueError, UnicodeError):
                    item = None
                if not isinstance(item, dict):
                    sys.stdout.buffer.write(raw)
                    sys.stdout.buffer.flush()
                    continue
                output = item.get('Output')
                if isinstance(output, str):
                    sys.stdout.write(output)
                    sys.stdout.flush()
                if item.get('Action') == 'fail' and len(failures) < 32:
                    package = item.get('Package', '')
                    test = item.get('Test', '')
                    if (isinstance(package, str) and IDENTIFIER.fullmatch(package)
                            and isinstance(test, str) and (not test or IDENTIFIER.fullmatch(test))):
                        failures.add((package, test))
            code = process.wait()
        except BaseException:
            process.kill()
            process.wait()
            raise
    if code:
        for package, test in sorted(failures):
            print('::error title=Go test failure::' + package + (': ' + test if test else ': package failed'))
        if not failures:
            print('::error title=Go test failure::Command failed without a parsed test identity; inspect build or runner logs')
    return code


if __name__ == '__main__':
    raise SystemExit(main())
