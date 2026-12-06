#!/usr/bin/env python3
"""Build the flashable module zip and refresh update.json.

Usage: python3 tools/build_zip.py [--out DIR]
Reads version/versionCode from module.prop. The zip contains the repo root
contents (module files at the archive root) minus dot-files, tools/,
update.json and runtime status.txt. Shell scripts get 0755.
"""
import argparse, hashlib, json, os, zipfile

REPO = "mcjosh-sys/integrity-keybox-guard-vili"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXCLUDE_DIRS = {"tools"}
EXCLUDE_FILES = {"update.json", "status.txt"}


def props():
    out = {}
    with open(os.path.join(ROOT, "module.prop"), encoding="utf-8") as f:
        for line in f:
            if "=" in line:
                k, v = line.rstrip("\n").split("=", 1)
                out[k] = v
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.dirname(ROOT), help="output dir (default: repo parent)")
    a = ap.parse_args()
    p = props()
    version, code = p["version"], int(p["versionCode"])
    name = f"IntegrityKeyboxGuard-{version}.zip"
    path = os.path.join(a.out, name)
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        for root, dirs, files in os.walk(ROOT):
            rel_root = os.path.relpath(root, ROOT)
            dirs[:] = sorted(d for d in dirs if not d.startswith(".")
                             and not (rel_root == "." and d in EXCLUDE_DIRS))
            for fn in sorted(files):
                if fn.startswith(".") or (rel_root == "." and fn in EXCLUDE_FILES):
                    continue
                full = os.path.join(root, fn)
                info = zipfile.ZipInfo(os.path.relpath(full, ROOT))
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = (0o755 if fn.endswith(".sh") or fn == "update-binary" else 0o644) << 16
                with open(full, "rb") as fh:
                    z.writestr(info, fh.read())
    digest = hashlib.sha256(open(path, "rb").read()).hexdigest()
    update = {
        "version": version,
        "versionCode": code,
        "zipUrl": f"https://github.com/{REPO}/releases/download/{version}/{name}",
        "changelog": f"https://raw.githubusercontent.com/{REPO}/main/CHANGELOG.md",
    }
    with open(os.path.join(ROOT, "update.json"), "w", encoding="utf-8") as f:
        json.dump(update, f, indent=2)
        f.write("\n")
    print(f"{path}\nsha256 {digest}\nupdate.json -> {version} ({code})")


if __name__ == "__main__":
    main()
