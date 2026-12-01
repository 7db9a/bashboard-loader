#!/usr/bin/env python3
"""The loader's release helper: python3 -I tools/hashes.py [--pin PATH]

Run from anywhere (standard library only). It checks that loader.js and sw.js name the
same VERSION, writes the SRI hashes of loader.js and loader.css into index.html, writes
the table of file hashes into README.md, and prints them. With --pin PATH it also writes
that JSON pin: the bashboard's link/loader.json, which its owners' machines compare the
live site with. tools/ itself is not pinned: nothing in the loader loads it.
"""
import base64
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FILES = ["index.html", "loader.js", "loader.css", "frame.html", "sw.js", "manifest.webmanifest", "icon.svg",
         "test/index.html", "test/test.js"]
URL = "https://loader.bashboard.org"


def read(name):
    return (ROOT / name).read_bytes()


def version(name):
    m = re.search(r'const VERSION = "([^"]+)";', read(name).decode())
    if not m:
        sys.exit(f"{name}: no VERSION")
    return m.group(1)


def main():
    args = sys.argv[1:]
    pin_path = None
    if args[:1] == ["--pin"] and len(args) == 2:
        pin_path = Path(args[1])
    elif args:
        sys.exit(__doc__.strip().splitlines()[0])
    ver = version("loader.js")
    if version("sw.js") != ver:
        sys.exit(f"loader.js says {ver}, sw.js says {version('sw.js')}: bump both")

    html = read("index.html").decode()
    for f in ("loader.js", "loader.css"):
        sri = "sha256-" + base64.b64encode(hashlib.sha256(read(f)).digest()).decode()
        html, n = re.subn(r'("%s" integrity=")[^"]*' % re.escape(f), r"\g<1>" + sri, html)
        if n != 1:
            sys.exit(f"index.html: no integrity attribute for {f}")
    (ROOT / "index.html").write_text(html)

    hashes = {f: hashlib.sha256(read(f)).hexdigest() for f in FILES}
    readme = (ROOT / "README.md").read_text()
    table = "| File | SHA-256 |\n| --- | --- |\n" + "".join(f"| `{f}` | `{h}` |\n" for f, h in hashes.items())
    readme, n = re.subn(r"<!-- hashes -->.*?<!-- /hashes -->", lambda m: "<!-- hashes -->\n" + table + "<!-- /hashes -->",
                        readme, flags=re.S)
    readme, v = re.subn(r"^Version \d+(?:\.\d+)*", "Version " + ver, readme, count=1, flags=re.M)
    if n != 1 or v != 1:
        sys.exit("README.md: no hashes table or Version line")
    (ROOT / "README.md").write_text(readme)

    for f, h in hashes.items():
        print(h, f)
    print("version", ver)
    if pin_path:
        pin_path.write_text(json.dumps({"version": ver, "url": URL, "files": hashes}, indent=2) + "\n")
        print("wrote", pin_path)


if __name__ == "__main__":
    main()
