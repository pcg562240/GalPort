"""python3 -B -m query.cli PROJECT project_get [JSON_OBJECT]"""

import argparse
import json
import sys
from pathlib import Path

from tools.audit.function_catalog import strict_json

from .core import TOOLS, Problem, Session


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("project", type=Path)
    p.add_argument("tool", choices=TOOLS)
    p.add_argument("arguments", nargs="?", default="{}")
    p.add_argument("--snapshot")
    args = p.parse_args()
    try:
        s = Session(args.project.absolute(), args.snapshot)
        result = s.query(args.tool, strict_json(args.arguments.encode()))
        print(json.dumps(result, ensure_ascii=False, sort_keys=True, allow_nan=False))
        return 0
    except (OSError, RecursionError, ValueError) as e:
        print(
            json.dumps(dict(error=str(e) if isinstance(e, Problem) else "INVALID_INPUT")), file=sys.stderr
        )
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
