"""Trusted, identical install/test/build workload for both evaluation methods.

This file is copied into the operator-provisioned evaluation builder image.
It is not supplied by a submitted repository. Dependencies are installed from
the pre-provisioned wheelhouse without a network. Nothing in /out except the
application wheel is written, so SecureSphere's artifact rules remain intact.
"""
from pathlib import Path
import json
import os
import subprocess
import sys
import time


def main():
    environment = os.environ.copy()
    environment['PYTHONPATH'] = '/work/evaluation-deps' + os.pathsep + str(Path.cwd())
    timings = {}
    commands = [
        ('install', [sys.executable, '-m', 'pip', 'install', '--disable-pip-version-check',
                     '--no-index', '--find-links=/opt/securesphere-evaluation/wheels',
                     '--target=/work/evaluation-deps', '-r', 'requirements.txt']),
        ('test', [sys.executable, '-m', 'unittest', 'discover', '-s', 'tests', '-v']),
        ('build', [sys.executable, '-m', 'build', '--wheel', '--no-isolation', '--outdir', '/out']),
    ]
    for name, arguments in commands:
        started = time.perf_counter()
        result = subprocess.run(arguments, env=environment, stdin=subprocess.DEVNULL, check=False)
        timings[name] = {'duration_seconds': time.perf_counter() - started,
                         'returncode': result.returncode}
        if result.returncode:
            print('SECURESPHERE_EVALUATION_TIMINGS=' + json.dumps(timings, sort_keys=True), flush=True)
            return result.returncode
    print('SECURESPHERE_EVALUATION_TIMINGS=' + json.dumps(timings, sort_keys=True), flush=True)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
