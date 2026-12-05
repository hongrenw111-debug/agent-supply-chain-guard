import subprocess
import sys

commands = [
    [sys.executable, "-m", "ruff", "check", "src", "tests", "scripts"],
    [sys.executable, "-m", "mypy", "src"],
    [sys.executable, "-m", "pytest", "-q"],
    [sys.executable, "scripts/check_privacy.py"],
    [sys.executable, "-m", "build"],
]
for command in commands:
    print("+", " ".join(command), flush=True)
    subprocess.run(command, check=True)
