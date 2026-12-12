"""Inspect host capabilities without downloading software or inspecting personal directories."""
import argparse
from importlib import metadata
import os
import platform
import shutil
import subprocess
import sys


def version(package):
    try:
        return metadata.version(package)
    except metadata.PackageNotFoundError:
        return None


def works(argv):
    if not shutil.which(argv[0]):
        return False
    try:
        return subprocess.run(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              timeout=12).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--strict", action="store_true", help="Exit 1 if a host requirement is missing")
    args = parser.parse_args()
    checks = {
        "Python >=3.11": sys.version_info >= (3, 11),
        "Capstone (distribution 5.0.9)": works([sys.executable, "-B", "-c", "from capstone import Cs, CS_ARCH_X86"]),
        "Bash": works(["bash", "--version"]),
        "C compiler": works([os.environ.get("CC") or "cc", "--version"]),
        "JDK": works(["javac", "-version"]) and works(["java", "-version"]),
        "pkg-config + SDL2 + SDL2_ttf": works(["pkg-config", "--exists", "sdl2", "SDL2_ttf"]),
    }
    print("GalPort host:", platform.system(), platform.machine(), platform.python_version())
    for name, ok in checks.items():
        print(f"{'OK' if ok else 'MISSING':8} {name}")
    for name in ("capstone", "unicorn", "lief", "pefile"):
        print(f"version  {name}: {version(name) or 'not installed'}")
    print("Target SDKs, signing and physical devices: NOT_RUN")
    return int(args.strict and not all(checks.values()))


if __name__ == "__main__":
    raise SystemExit(main())
