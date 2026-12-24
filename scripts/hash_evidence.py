#!/usr/bin/env python3
"""取证打包与 SHA256 完整性校验（相对路径，避免跨主机校验失败）。

用法:
    # 1) 生成相对路径 SHA256SUMS 并打包（在服务器取证目录运行）
    python3 hash_evidence.py pack --src /root/forensics/20261223 --out /root/forensics/20261223/evidence.tar.gz

    # 2) 本地校验（将服务器绝对路径转换为相对路径）
    python3 hash_evidence.py verify --sums 20261223/SHA256SUMS --base .

    # 3) 本地全量哈希清单
    python3 hash_evidence.py inventory --dir . --out SHA256SUMS_ALL.txt
"""
import argparse
import hashlib
import os
import subprocess
import sys
import tarfile


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def normalize_path(path, base):
    """把 /root/forensics/... 之类的绝对路径转换为相对 base 的路径。"""
    if not (os.path.isabs(path) or path.startswith("/")):
        return path
    base_abs = os.path.abspath(base)
    base_posix = base_abs.replace("\\", "/")
    if path.startswith(base_posix + "/"):
        return os.path.relpath(path, base_posix).replace("\\", "/")
    for marker in ("/root/forensics/", "/forensics/"):
        if marker in path:
            return path.split(marker, 1)[1]
    return os.path.basename(path)


def cmd_pack(args):
    src = os.path.abspath(args.src)
    files = []
    for root, dirs, names in os.walk(src):
        for fn in names:
            p = os.path.join(root, fn)
            if os.path.abspath(p) == os.path.abspath(args.out):
                continue
            if os.path.basename(p).startswith("SHA256SUMS"):
                continue
            files.append(p)
    sums_path = os.path.join(src, "SHA256SUMS")
    with open(sums_path, "w", encoding="utf-8", newline="\n") as f:
        for p in sorted(files):
            rel = os.path.relpath(p, src).replace("\\", "/")
            f.write(f"{sha256(p)}  {rel}\n")
    os.chmod(sums_path, 0o600)
    print(f"WROTE {sums_path} ({len(files)} files)")
    with tarfile.open(args.out, "w:gz") as tar:
        for p in sorted(files):
            tar.add(p, arcname=os.path.relpath(p, os.path.dirname(src)))
    os.chmod(args.out, 0o600)
    print(f"ARCHIVE {args.out} sha256={sha256(args.out)} size={os.path.getsize(args.out)}")


def cmd_verify(args):
    base = os.path.abspath(args.base)
    raw = open(args.sums, encoding="utf-8").read().splitlines()
    fixed = []
    for line in raw:
        if not line.strip():
            continue
        digest, path = line.split(None, 1)
        rel = normalize_path(path.strip(), base)
        fixed.append(f"{digest}  {rel}")
    payload = ("\n".join(fixed) + "\n").encode("utf-8")
    proc = subprocess.run(["sha256sum", "-c", "-"], input=payload,
                          capture_output=True, cwd=base)
    print(proc.stdout.decode("utf-8", "replace").strip())
    if proc.stderr.strip():
        print(proc.stderr.decode("utf-8", "replace").strip(), file=sys.stderr)
    return proc.returncode


def cmd_inventory(args):
    base = os.path.abspath(args.dir)
    rows = []
    for root, dirs, names in os.walk(base):
        for fn in names:
            p = os.path.join(root, fn)
            if os.path.basename(p).startswith("SHA256SUMS"):
                continue
            rel = os.path.relpath(p, base).replace("\\", "/")
            rows.append(f"{sha256(p)}  ./{rel}  ({os.path.getsize(p)} bytes)")
    with open(args.out, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(sorted(rows)) + "\n")
    print(f"WROTE {args.out} ({len(rows)} files)")


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="mode", required=True)
    p = sub.add_parser("pack")
    p.add_argument("--src", required=True)
    p.add_argument("--out", required=True)
    p.set_defaults(func=cmd_pack)
    p = sub.add_parser("verify")
    p.add_argument("--sums", required=True)
    p.add_argument("--base", default=".")
    p.set_defaults(func=cmd_verify)
    p = sub.add_parser("inventory")
    p.add_argument("--dir", default=".")
    p.add_argument("--out", default="SHA256SUMS_ALL.txt")
    p.set_defaults(func=cmd_inventory)
    args = ap.parse_args()
    rc = args.func(args)
    sys.exit(rc or 0)


if __name__ == "__main__":
    main()
