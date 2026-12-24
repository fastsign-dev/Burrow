"""same_ipa.py CLASSIC.ipa BURROW.ipa: every file must be there with the same bytes, mode and link target, signatures
included. Sign both with the clock frozen (tools/corpus-check/fixtime) and burrow_sign --keep-slack. Run with python3 -I."""
import hashlib
import sys
import zipfile


def load(path):
    out = {}
    with zipfile.ZipFile(path) as z:
        for i in z.infolist():
            h = hashlib.sha256()
            with z.open(i) as f:
                while b := f.read(1 << 20):
                    h.update(b)
            if i.filename in out:
                sys.exit(f"{path}: {i.filename} is there twice")
            out[i.filename] = (h.hexdigest(), oct(i.external_attr >> 16), i.file_size)
    return out


a, b = load(sys.argv[1]), load(sys.argv[2])
bad = [f"only in classic: {n}" for n in a.keys() - b.keys()] + [f"only in burrow: {n}" for n in b.keys() - a.keys()]
bad += [f"differs: {n} {a[n][1:]} {b[n][1:]}{'' if a[n][0] == b[n][0] else ' contents'}" for n in sorted(a.keys() & b.keys()) if a[n] != b[n]]
print(f"{len(a)} entries, " + ("identical" if not bad else f"{len(bad)} DIFFERENT"))
print("\n".join(bad[:15]))
sys.exit(bool(bad))
