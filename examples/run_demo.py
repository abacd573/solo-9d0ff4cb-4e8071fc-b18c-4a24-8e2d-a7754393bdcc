"""Developer helper: run the service live and execute the acceptance checks.

``make demo`` starts the service in the background, waits for /healthz, runs
``examples/check_live.py`` (which drives real UDP datagrams through the
simulator) and stops the service again. It is intentionally plain Python so it
works in the same environment as the service; Docker is only the packaging.
"""

from __future__ import annotations

import argparse
import os
import signal
import subprocess
import sys
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def wait_healthy(api: str, timeout: float) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(api + "/healthz", timeout=1) as response:
                if response.status == 200:
                    return True
        except Exception:
            time.sleep(0.1)
    return False


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--api", default="http://127.0.0.1:8678")
    parser.add_argument("--timeout", type=float, default=20.0)
    parser.add_argument("--keep", action="store_true", help="leave the service running")
    args = parser.parse_args(argv)

    env = dict(os.environ)
    env["PYTHONPATH"] = ROOT + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    service = subprocess.Popen(
        [sys.executable, "-u", "-m", "app"],
        cwd=ROOT,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        if not wait_healthy(args.api, args.timeout):
            output = service.stdout.read() if service.stdout else ""
            print("service did not become healthy:\n" + output, file=sys.stderr)
            return 1
        print(f"service healthy at {args.api}")
        checks = subprocess.run(
            [sys.executable, "-u", "examples/check_live.py", "--api", args.api],
            cwd=ROOT,
            env=env,
        )
        return checks.returncode
    finally:
        if args.keep:
            print(f"leaving service running as pid {service.pid}")
        else:
            service.send_signal(signal.SIGTERM)
            try:
                service.wait(timeout=10)
            except subprocess.TimeoutExpired:
                service.kill()


if __name__ == "__main__":
    sys.exit(main())
