"""plist_compare.py PLIST_CHECK DIR [COUNT]: random plists, XML and binary, as Python writes them and as Burrow reads
them back."""
import plistlib
import random
import subprocess
import sys
from pathlib import Path

tool, folder, count = sys.argv[1], Path(sys.argv[2]), int(sys.argv[3]) if len(sys.argv) > 3 else 2000
rng = random.Random(1)
letters = "abcXYZ019 .-_&<>\"'éß中文😀\n\t"


def text():
    return "".join(rng.choice(letters) for _ in range(rng.choice([0, 1, 5, 14, 15, 16, 300])))


def value(depth=0):
    kind = rng.randrange(5 if depth > 4 else 7)
    if kind == 0:
        return rng.random() < 0.5
    if kind == 1:
        return rng.choice([1, -1]) * rng.randrange(1 << rng.randrange(1, 63))
    if kind == 2:
        return rng.randbytes(rng.choice([0, 1, 2, 3, 20, 200]))
    if kind == 5:
        return [value(depth + 1) for _ in range(rng.choice([0, 1, 3, 20]))]
    if kind == 6:
        return {text(): value(depth + 1) for _ in range(rng.choice([0, 1, 3, 20]))}
    return text()


folder.mkdir(parents=True, exist_ok=True)
plists = [{"top": value()} if rng.random() < 0.3 else {text(): value() for _ in range(8)} for _ in range(count)]
files = []
for i, p in enumerate(plists):
    for form in plistlib.FMT_XML, plistlib.FMT_BINARY:
        f = folder / f"{i}.{form.name}"
        f.write_bytes(plistlib.dumps(p, fmt=form, sort_keys=False))
        files.append((f, p))
for at in range(0, len(files), 500):
    subprocess.run([tool, "--files", *(str(f) for f, _ in files[at:at + 500])], check=True)
bad = [f.name for f, p in files if plistlib.loads(Path(f"{f}.out").read_bytes() or b"<plist><dict/></plist>") != p]
print(f"plist: {len(files)} random ones, {len(bad)} read wrong", *bad[:10])
sys.exit(bool(bad))
