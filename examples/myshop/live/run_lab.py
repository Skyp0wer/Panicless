"""One isolated deployment. Start the server on loopback and preserve the test exit code."""

import subprocess
import sys
import time
from urllib.request import urlopen


def main():
    with subprocess.Popen(
        [
            sys.executable,
            "-m",
            "uvicorn",
            "shop:app",
            "--host",
            "127.0.0.1",
            "--port",
            "8000",
            "--no-access-log",
            "--no-proxy-headers",
            "--log-level",
            "warning",
        ],
        stdout=sys.stderr,
    ) as server:
        try:
            for _ in range(100):
                if server.poll() is not None:
                    return 2
                try:
                    with urlopen("http://127.0.0.1:8000/health", timeout=1):
                        break
                except OSError:
                    time.sleep(0.1)
            else:
                return 2
            return subprocess.run([sys.executable, "check_shop.py"], timeout=30).returncode
        finally:
            server.terminate()


if __name__ == "__main__":
    sys.exit(main())
