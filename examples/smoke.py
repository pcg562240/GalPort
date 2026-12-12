"""Build a disposable scaffold from a synthetic marker. No game or network required."""
from pathlib import Path
import argparse
import json
import os
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def run(cwd, *args, expected=0):
    res = subprocess.run(args, cwd=cwd, text=True, stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
    if res.returncode != expected:
        raise SystemExit(f"{args[0]} exited {res.returncode}, expected {expected}:\n{res.stdout[-2400:]}")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--bootstrap", action="store_true", help="Also run the native host checks")
    args = cli.parse_args()
    with tempfile.TemporaryDirectory(prefix="galport-smoke-") as td:
        work = Path(td).resolve()
        original, project = work / "sample input", work / "sample port"
        original.mkdir()
        (original / "marker.txt").write_text("synthetic only\n", encoding="utf-8")
        py = sys.executable
        run(ROOT, py, "-B", "tools/init_port_project.py", "--original-dir", original,
            "--dest", project, "--game-id", "demo_vn", "--project-slug", "demo_engine",
            "--display-title", "GalPort demo", "--exe-name", "Game.exe",
            "--width", "1280", "--height", "720", "--with-pcrecomp")
        manifest = project / "re_out/demo_vn/baseline_manifest.json"
        guard = [py, "-B", "tools/distribution/baseline_guard.py"]
        run(project, *guard, "create", original, "--out", manifest)
        run(project, *guard, "verify", original, "--baseline", manifest, "--strict-release")
        for path in (".gitignore", "docs/GALPORT_LICENSE.md", "docs/GALPORT_THIRD_PARTY.md",
                     "tools/pcrecomp/LICENSE", "tools/pcrecomp/NOTICE"):
            if not (project / path).is_file():
                raise SystemExit(f"Missing {path}")
        for src, dest in (("LICENSE.md", "docs/GALPORT_LICENSE.md"),
                          ("THIRD_PARTY_NOTICES.md", "docs/GALPORT_THIRD_PARTY.md"),
                          ("tools/pcrecomp/LICENSE", "tools/pcrecomp/LICENSE"),
                          ("tools/pcrecomp/NOTICE", "tools/pcrecomp/NOTICE")):
            if (ROOT / src).read_bytes() != (project / dest).read_bytes():
                raise SystemExit(f"Changed license or notice: {dest}")
        if str(ROOT) in (project / "docs/PORTING_CHECKLIST.md").read_text(encoding="utf-8"):
            raise SystemExit("Checklist contains the workstation path")
        print("PASS: portable scaffold, notices and original baseline")
        if args.bootstrap:
            run(project, "bash", "scripts/test_runtime.sh", "--bootstrap", original, manifest, expected=3)
            proof, = (project / "re_out/demo_vn/evidence").glob("*/result.json")
            result = json.loads(proof.read_bytes())
            if result["release_ready"] is not False or result["gate_mode"] != "bootstrap":
                raise SystemExit("Unexpected release claim")
            print("PASS: bootstrap exit 3, release_ready=false")
        run(project, *guard, "verify", original, "--baseline", manifest, "--strict-release")
        print("PASS: input unchanged; game, devices and release qualification: NOT_RUN")


if __name__ == "__main__":
    main()
