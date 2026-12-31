#!/usr/bin/env python3
"""Static consistency verifier for SANTO HOTSPOT v1.0.0."""
import csv
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent

FORBIDDEN = [
    "TASRIF", "CYBER SH", "cybersh-wifi-zone", "masterTg",
    "YiUVUXCLDhM3ODk1", "CSH-", "salahuddin"
]

def check_forbidden():
    issues = []
    for p in ROOT.rglob("*"):
        if p.is_file() and p.suffix in {".h",".cpp",".ino",".html",".js",".mjs",".json",".ini",".yaml",".csv",".py",".md",".sh"}:
            if p.name == "verify_project.py":
                continue
            txt = p.read_text(encoding="utf-8", errors="ignore")
            for tok in FORBIDDEN:
                if tok.lower() in txt.lower():
                    issues.append(f"Forbidden token '{tok}' in {p.relative_to(ROOT)}")
    return issues

def check_includes():
    issues = []
    headers = {p.name for p in (ROOT / "include").glob("*.h")}
    for p in list((ROOT / "include").glob("*.h")) + list((ROOT / "src").glob("*.cpp")):
        txt = p.read_text(encoding="utf-8")
        for m in re.finditer(r'#include\s+"([^"]+)"', txt):
            inc = pathlib.Path(m.group(1)).name
            if inc not in headers:
                issues.append(f"Unresolved local include '{m.group(1)}' in {p.relative_to(ROOT)}")
    return issues

def check_partitions():
    issues = []
    flash_size = 16 * 1024 * 1024
    rows = []
    with open(ROOT / "partitions.csv", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = [c.strip() for c in line.split(",")]
            rows.append((parts[0], parts[1], parts[2], int(parts[3], 16), int(parts[4], 16)))
    prev_end = 0x9000
    for name, ptype, sub, off, sz in rows:
        if off < prev_end:
            issues.append(f"Partition '{name}' overlaps previous (0x{off:X} < 0x{prev_end:X})")
        if ptype == "app" and (off % 0x10000 != 0):
            issues.append(f"App partition '{name}' not 64KB aligned: 0x{off:X}")
        if (off % 0x1000 != 0) or (sz % 0x1000 != 0):
            issues.append(f"Partition '{name}' not 4KB aligned")
        prev_end = off + sz
    if prev_end != flash_size:
        issues.append(f"Partition table ends at 0x{prev_end:X}, expected 0x{flash_size:X}")
    return issues

def check_api_routes():
    issues = []
    http_cpp = (ROOT / "src/http_portal.cpp").read_text(encoding="utf-8")
    backend = set(re.findall(r'server_\.on\("([^"]+)",\s*HTTP_(GET|POST)', http_cpp))
    backend_paths = {p for p, _ in backend}

    fe_calls = []
    for html_name in ("web_src/index.html", "web_src/admin.html"):
        txt = (ROOT / html_name).read_text(encoding="utf-8")
        for m in re.finditer(r"""(?:fetch|api)\(\s*['"](/api/[a-zA-Z0-9_/-]+)(?:\?[^'"]*)?['"](?:\s*,\s*(?:\{[^}]*method\s*:\s*['"](GET|POST)['"]|['"](GET|POST)['"]))?""", txt):
            path = m.group(1)
            method = m.group(2) or m.group(3) or "GET"
            fe_calls.append((html_name, path, method))
    for html_name, path, method in fe_calls:
        if (path, method) not in backend:
            issues.append(f"Frontend mismatch in {html_name}: {method} {path} not registered in http_portal.cpp")
    return issues, len(backend), len(fe_calls)

def check_declarations():
    issues = []
    cpp_all = "\n".join(p.read_text(encoding="utf-8") for p in (ROOT / "src").glob("*.cpp"))
    for h in sorted((ROOT / "include").glob("*.h")):
        txt = h.read_text(encoding="utf-8")
        cls_match = re.search(r"class\s+(\w+)\s*\{", txt)
        if not cls_match:
            continue
        cls = cls_match.group(1)
        # Skip inline bodies ending with { ... }
        for m in re.finditer(r"^\s*(?:static\s+)?(?:[\w:<>&*]+\s+)+(\w+)\s*\([^;]*\)\s*(?:const)?\s*;", txt, re.M):
            fn = m.group(1)
            if fn in {"return", "if", "for"}:
                continue
            pat = rf"{cls}::{fn}\s*\("
            if not re.search(pat, cpp_all):
                issues.append(f"Missing implementation for {cls}::{fn}() declared in {h.name}")
    return issues

def check_json():
    issues = []
    for p in ROOT.rglob("*.json"):
        try:
            json.loads(p.read_text(encoding="utf-8"))
        except Exception as e:
            issues.append(f"Invalid JSON in {p.relative_to(ROOT)}: {e}")
    return issues

def main():
    all_issues = []
    all_issues += check_forbidden()
    all_issues += check_includes()
    all_issues += check_partitions()
    all_issues += check_json()
    all_issues += check_declarations()
    api_issues, n_be, n_fe = check_api_routes()
    all_issues += api_issues

    print(f"Checked backend routes: {n_be}, frontend calls: {n_fe}")
    if all_issues:
        print("FAILED:")
        for i in all_issues:
            print(" -", i)
        sys.exit(1)
    print("ALL STATIC CHECKS PASSED.")

if __name__ == "__main__":
    main()
