"""Start the SecureSphere local workspace with Python's standard library."""

import argparse
from pathlib import Path
import subprocess
import sys
import webbrowser


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--full", action="store_true", help="Also provision the trusted release and Kubernetes profile.")
    parser.add_argument("--no-browser", action="store_true", help="Print the workspace address without opening a browser.")
    args = parser.parse_args()
    if sys.version_info < (3, 12):
        parser.error("Python 3.12 or later is required.")
    project = Path(__file__).resolve().parent
    launcher = [sys.executable, str(project / "deployment" / "local_stack.py")]
    actions = ([["init"]] if args.full else [])
    actions += [["up"] if args.full else ["up", "--assessment-only"], ["doctor"]]
    for action in actions:
        try:
            result = subprocess.run([*launcher, *action], cwd=project, check=False)
        except (OSError, KeyboardInterrupt):
            print("Startup interrupted. Re-run this command to resume; saved evidence is preserved.", file=sys.stderr)
            return 2
        if result.returncode:
            return result.returncode
    address = "http://127.0.0.1:18000/scan/"
    print(f"\nOpen {address}")
    print("Use the actual SECURESPHERE_API_KEY value from the private .env file to sign in.")
    if not args.no_browser:
        webbrowser.open(address)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
