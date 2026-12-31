#!/usr/bin/env python3
"""Compress web_src/*.html into data/www/*.html.gz for LittleFS.
Works both as a standalone CLI script and as a PlatformIO pre-script.
"""
import gzip
import pathlib


def compress_all(root_dir):
    src_dir = pathlib.Path(root_dir) / "web_src"
    out_dir = pathlib.Path(root_dir) / "data" / "www"
    out_dir.mkdir(parents=True, exist_ok=True)
    for name in ("index.html", "admin.html"):
        src = src_dir / name
        dst = out_dir / (name + ".gz")
        if src.exists():
            raw = src.read_bytes()
            with open(dst, "wb") as f_out:
                with gzip.GzipFile(
                    filename="", mode="wb", compresslevel=9, fileobj=f_out, mtime=0
                ) as gz:
                    gz.write(raw)
            print(f"[WEB] {src.name}: {len(raw)} -> {dst.stat().st_size} bytes ({dst.name})")


# PlatformIO SCons hook
try:
    Import("env")  # type: ignore # noqa: F821
    compress_all(env.subst("$PROJECT_DIR"))  # type: ignore # noqa: F821
except Exception:
    pass

if __name__ == "__main__":
    base = pathlib.Path(__file__).resolve().parent.parent
    compress_all(base)
