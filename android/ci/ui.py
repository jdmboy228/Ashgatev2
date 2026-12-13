#!/usr/bin/env python3
"""Finds a view in a `uiautomator dump` and prints the centre of its bounds.

    ui.py [--max-age SECONDS] DUMP text TEXT   a view whose text (or content-desc) is TEXT
    ui.py [--max-age SECONDS] DUMP id ID       the first view with resource-id ID

Exit codes:
    0  view found, prints "x y"
    1  valid dump parsed, but no matching view
    2  bad arguments, missing/unreadable/stale/corrupt XML
"""
import argparse
import os
import re
import sys
import time
import xml.etree.ElementTree as ET


def parse_args(argv):
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--max-age", type=float, default=None)
    parser.add_argument("dump", nargs="?")
    parser.add_argument("by", nargs="?")
    parser.add_argument("value", nargs="?")
    args = parser.parse_args(argv)
    if not args.dump or args.by not in ("text", "id") or args.value is None:
        print("usage: ui.py [--max-age SECONDS] DUMP {text|id} VALUE", file=sys.stderr)
        sys.exit(2)
    return args


def main(argv=None):
    args = parse_args(sys.argv[1:] if argv is None else argv)

    try:
        st = os.stat(args.dump)
    except OSError as exc:
        print(f"ui.py: cannot stat dump {args.dump}: {exc}", file=sys.stderr)
        sys.exit(2)

    if st.st_size == 0:
        print(f"ui.py: dump {args.dump} is empty", file=sys.stderr)
        sys.exit(2)

    if args.max_age is not None:
        age = time.time() - st.st_mtime
        if age > args.max_age or age < -5.0:
            print(f"ui.py: dump {args.dump} is stale (age={age:.1f}s, max={args.max_age:.1f}s)", file=sys.stderr)
            sys.exit(2)

    try:
        root = ET.parse(args.dump).getroot()
    except (ET.ParseError, OSError) as exc:
        print(f"ui.py: cannot parse XML {args.dump}: {exc}", file=sys.stderr)
        sys.exit(2)

    if root is None:
        print(f"ui.py: empty XML root in {args.dump}", file=sys.stderr)
        sys.exit(2)

    for node in root.iter("node"):
        if args.by == "text":
            hit = args.value in (node.get("text"), node.get("content-desc"))
        else:
            hit = node.get("resource-id") == args.value
        if hit:
            bounds = node.get("bounds") or ""
            coords = re.findall(r"\d+", bounds)
            if len(coords) != 4:
                print(f"ui.py: invalid bounds {bounds!r}", file=sys.stderr)
                sys.exit(2)
            x1, y1, x2, y2 = map(int, coords)
            print((x1 + x2) // 2, (y1 + y2) // 2)
            return
    sys.exit(1)


if __name__ == "__main__":
    main()
