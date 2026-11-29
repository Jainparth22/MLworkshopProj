"""Command line: python -m linkcheck <link> [<link> ...]"""
import argparse
import json
import sys

from .model import check
from .urls import InvalidURL


def main(argv=None):
    parser = argparse.ArgumentParser(prog="linkcheck", description="Look for phishing warning signs in links. "
                                     "Links are never visited.")
    parser.add_argument("urls", nargs="+", help="one or more links")
    parser.add_argument("--json", action="store_true", help="print JSON")
    args = parser.parse_args(argv)

    worst = 0
    for raw in args.urls:
        try:
            result = check(raw)
        except InvalidURL as problem:
            print(f"{raw}: {problem}", file=sys.stderr)
            return 2
        if result["verdict"] != "low":
            worst = 1
        if args.json:
            print(json.dumps(result))
            continue
        print(f"{result['label']}: {raw}")
        for warning in result["warnings"]:
            print(f"  - {warning['message']}")
        if not result["well_known_site"]:
            print(f"  model score {result['model_score']:.2f} for site '{result['site']}'")
    return worst  # 0 nothing found, 1 at least one link flagged, 2 bad input


if __name__ == "__main__":
    sys.exit(main())
