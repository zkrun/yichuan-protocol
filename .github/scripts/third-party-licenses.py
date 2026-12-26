"""Print the license texts of every crate linked into a release build.

Usage: python3 third-party-licenses.py TARGET... > THIRD-PARTY-LICENSES.txt
Follows normal and build dependencies of ych-cli; dev dependencies are left out.
"""
import html
import json
import pathlib
import re
import subprocess
import sys

platforms = [arg for target in sys.argv[1:] for arg in ("--filter-platform", target)]
meta = json.loads(subprocess.check_output(
    ["cargo", "metadata", "--locked", "--format-version", "1", *platforms]))
packages = {p["id"]: p for p in meta["packages"]}
nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
todo = [p["id"] for p in meta["packages"] if p["name"] == "ych-cli"]
seen = set()
while todo:
    pid = todo.pop()
    if pid in seen:
        continue
    seen.add(pid)
    for dep in nodes[pid]["deps"]:
        if any(k["kind"] in (None, "build") for k in dep["dep_kinds"]):
            todo.append(dep["pkg"])

print("Third-party software in the prebuilt ych binaries.\n")
for pkg in sorted((packages[i] for i in seen), key=lambda p: (p["name"], p["version"])):
    if pkg["source"] is None:  # a crate of this workspace
        continue
    print("=" * 78)
    print(f"{pkg['name']} {pkg['version']}  ({pkg['license'] or 'see below'})  {pkg['repository'] or ''}\n")
    root = pathlib.Path(pkg["manifest_path"]).parent
    for path in sorted(root.iterdir()):
        if path.is_file() and path.name.upper().startswith(("LICENSE", "LICENCE", "COPYING", "COPYRIGHT", "NOTICE", "UNLICENSE")):
            print(f"--- {path.name}\n{path.read_text(encoding='utf-8', errors='replace').rstrip()}\n")

# musl, and the Rust standard library with what is linked into it. The
# toolchain's COPYRIGHT.html is about the compiler, which is not shipped.
sysroot = pathlib.Path(subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip())
for title, path in [
    ("musl", pathlib.Path("/usr/share/doc/musl-dev/copyright")),
    ("Rust standard library", sysroot / "share/doc/rust/COPYRIGHT-library.html"),
]:
    text = path.read_text(encoding="utf-8", errors="replace")
    if path.suffix == ".html":
        text = re.sub(r"<(style|script|head)\b.*?</\1>", "", text, flags=re.S)
        text = html.unescape(re.sub(r"<[^>]+>", "", text))
        text = re.sub(r"\n\s*\n+", "\n\n", text)
    print("=" * 78)
    print(f"{title}\n\n{text.strip()}\n")
