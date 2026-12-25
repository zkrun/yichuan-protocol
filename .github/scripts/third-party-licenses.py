"""Print the license texts of every crate linked into a release build.

Usage: python3 third-party-licenses.py TARGET > THIRD-PARTY-LICENSES.txt
Follows normal and build dependencies of ych-cli; dev dependencies are left out.
"""
import json
import pathlib
import subprocess
import sys

target = sys.argv[1]
meta = json.loads(subprocess.check_output(
    ["cargo", "metadata", "--locked", "--format-version", "1", "--filter-platform", target]))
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

extra = [pathlib.Path("/usr/share/doc/musl-dev/copyright")]
sysroot = pathlib.Path(subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip())
# The standard library and what is linked into it; not the compiler's own list
# (COPYRIGHT.html) nor the copies inside the HTML documentation.
extra += [sysroot / "share/doc/rust" / n for n in ("COPYRIGHT", "LICENSE-MIT", "LICENSE-APACHE", "COPYRIGHT-library.html")]
for path in extra:
    if not path.is_file():
        print(f"missing {path}", file=sys.stderr)
    else:
        print(f"included {path} ({path.stat().st_size} bytes)", file=sys.stderr)
        print("=" * 78)
        print(f"{path}\n\n{path.read_text(encoding='utf-8', errors='replace').rstrip()}\n")
