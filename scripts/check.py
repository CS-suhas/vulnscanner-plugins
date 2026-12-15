"""CI checks: lint, format, types, tests, dependency audit. Usage: python scripts/check.py [--no-audit]"""

import subprocess
import sys

STEPS = [
    ["ruff", "check", "src", "tests", "scripts"],
    ["ruff", "format", "--check", "src", "tests", "scripts"],
    ["mypy", "--strict", "src"],
    ["pytest", "-q"],
    ["pip_audit", "--strict", "--require-hashes", "-r", "requirements.lock"],
]


def main() -> int:
    steps = [s for s in STEPS if not (s[0] == "pip_audit" and "--no-audit" in sys.argv)]
    for step in steps:
        print("::", " ".join(step), flush=True)
        if subprocess.run([sys.executable, "-m", *step], check=False).returncode != 0:
            print("FAILED:", " ".join(step))
            return 1
    print("all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
