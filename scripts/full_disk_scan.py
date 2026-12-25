#!/usr/bin/env python3
"""单次遍历全盘的可疑文件与感染文件扫描（只读）。

先确认真实数据盘挂载点并排除大容量业务盘，避免遍历超时。
用法:
    python3 full_disk_scan.py --exclude /1 /data/mfs --since-days 30 --out /tmp/fullscan.out

检测维度：dpkg 包归属比对、恶意 BuildID、UPX、gconv 后门特征、
CrackMapExec 凭据格式、IP:22 目标清单、异常私钥、ctime 新增、启动项、dpkg -V。
"""
import argparse
import collections
import fcntl
import os
import re
import struct
import subprocess
import sys
import time

DEFAULT_EXCLUDE = (
    "/proc", "/sys", "/dev", "/run", "/snap", "/var/cache",
    "/var/lib/apt", "/var/lib/dpkg", "/usr/share/doc",
)
BAD_BUILDIDS = {"a5bdb209387e06cba305d4d5db76c52b7cb6ea26"}
FS_IOC_GETFLAGS = 0x80086601
FS_IMMUTABLE_FL = 0x00000010
FS_APPEND_FL = 0x00000020
# 合法但通常不在 dpkg -L 清单中的孤儿 ELF 前缀（降噪基线）
LEGIT_ORPHAN_PREFIX = (
    "/usr/lib/modules/", "/boot/grub/", "/usr/lib/firmware/",
    "/usr/lib/systemd/", "/usr/lib/brltty/", "/usr/lib/udev/",
    "/usr/lib/cups/", "/usr/lib/klibc", "/usr/lib/netplan/",
    "/etc/alternatives/", "/usr/share/", "/root/mfs-",
)
GCONV_MARKERS = (b"main.wirte_gconv_module", b"SHELL=/fake/shell")
CME_RE = re.compile(rb"->\s+\S+\s+\S+\s+\S+:\d+\s*\|")
IP22_RE = re.compile(rb"^\d{1,3}(?:\.\d{1,3}){3}:22\s*$", re.M)
PRIVKEY_RE = re.compile(rb"-----BEGIN (?:OPENSSH|RSA|DSA|EC|PRIVATE) PRIVATE KEY-----")


def run(cmd, timeout=60):
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=timeout)
        return p.stdout
    except Exception:
        return b""


def owned_files():
    out = run(["dpkg-query", "-W", "-f=${Package}\n"], timeout=60)
    pkgs = [l.strip() for l in out.decode("utf-8", "replace").splitlines() if l.strip()]
    if not pkgs:
        return set()
    out = run(["dpkg-query", "-L"] + pkgs, timeout=180)
    return set(l.strip() for l in out.decode("utf-8", "replace").splitlines() if l.strip())


def head_bytes(path, size=8192):
    try:
        with open(path, "rb") as f:
            return f.read(size)
    except Exception:
        return b""


def full_bytes(path, limit=4 * 1024 * 1024):
    try:
        if os.path.getsize(path) > limit:
            return b""
        with open(path, "rb") as f:
            return f.read()
    except Exception:
        return b""


def file_flags(path):
    """直读内核文件属性，返回 (immutable, append)；不依赖可能已被替换的 lsattr。"""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
        try:
            flags = struct.unpack("I", fcntl.ioctl(fd, FS_IOC_GETFLAGS, struct.pack("I", 0)))[0]
        finally:
            os.close(fd)
        return bool(flags & FS_IMMUTABLE_FL), bool(flags & FS_APPEND_FL)
    except Exception:
        return False, False


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default="/")
    ap.add_argument("--exclude", nargs="*", default=list(DEFAULT_EXCLUDE))
    ap.add_argument("--since-days", type=int, default=30)
    ap.add_argument("--top-n", type=int, default=100)
    ap.add_argument("--out", default="")
    args = ap.parse_args()

    orig_stdout = sys.stdout
    if args.out:
        sys.stdout = open(args.out, "w", encoding="utf-8")

    try:
        exclusions = tuple(args.exclude)
        cutoff = time.time() - args.since_days * 86400
        print("ROOT:", args.root)
        print("EXCLUDE:", ", ".join(exclusions))
        print("SINCE:", time.strftime("%Y-%m-%d", time.localtime(cutoff)))

        pkg_files = owned_files()
        print("DPKG_OWNED_FILES:", len(pkg_files))
        if len(pkg_files) < 1000:
            print("[WARN] dpkg 包归属清单异常偏小，请检查 dpkg-query 格式串")

        findings = {
            "orphan_elf": [], "bad_buildid": [], "upx": [], "gconv": [],
            "cme": [], "ip22_list": [], "privkey": [], "recent_ctime": [],
        }
        orphan_dirs = collections.Counter()
        odd_orphan = []
        protected_orphan = []
        total = 0
        start = time.time()

        for root, dirs, files in os.walk(args.root, topdown=True, followlinks=False):
            dirs[:] = [d for d in dirs if os.path.join(root, d) not in exclusions]
            for fn in files:
                p = os.path.join(root, fn)
                if p in exclusions:
                    continue
                total += 1
                try:
                    st = os.stat(p)
                except Exception:
                    continue
                if not os.path.isfile(p) or st.st_size > 64 * 1024 * 1024:
                    continue
                head = head_bytes(p)
                is_elf = head[:4] == b"\x7fELF"
                if st.st_ctime >= cutoff:
                    findings["recent_ctime"].append((st.st_ctime, st.st_size, p, "ELF" if is_elf else "-"))
                if is_elf and p not in pkg_files:
                    st_orphan = (st.st_ctime, st.st_size, p)
                    findings["orphan_elf"].append(st_orphan)
                    parts = p.split("/")
                    orphan_dirs["/".join(parts[:4])] += 1
                    imm, app = file_flags(p)
                    if imm or app:
                        protected_orphan.append((st.st_ctime, st.st_size, p,
                                                 "IMMUTABLE" if imm else "-",
                                                 "APPEND" if app else "-"))
                    if not p.startswith(LEGIT_ORPHAN_PREFIX) and p not in (
                        "/usr/bin/ls", "/usr/bin/chattr", "/usr/bin/lsattr",
                        "/usr/bin/passwd", "/usr/sbin/chpasswd", "/usr/sbin/rmmod",
                        "/usr/sbin/debugfs", "/usr/sbin/shutdown",
                        "/usr/sbin/iptables-save", "/usr/sbin/fsck.cramfs",
                        "/usr/sbin/apparmor_parser", "/usr/lib/cpp",
                        "/usr/local/mfs/sbin/mfschunkserver",
                    ):
                        odd_orphan.append(st_orphan)
                if b"BuildID[sha1]=a5bdb209" in head or any(b in head for b in
                                                            [b"a5bdb209387e06cba305d4d5db76c52b7cb6ea26"]):
                    findings["bad_buildid"].append((st.st_ctime, st.st_size, p))
                if b"$Info: This file is packed with the UPX" in head or b"UPX!" in head[:64]:
                    findings["upx"].append((st.st_ctime, st.st_size, p))
                if any(m in head for m in GCONV_MARKERS):
                    findings["gconv"].append((st.st_ctime, st.st_size, p))
                if not is_elf and st.st_size < 512 * 1024:
                    data = full_bytes(p)
                    if CME_RE.search(data):
                        findings["cme"].append((st.st_ctime, st.st_size, p))
                    if data.count(b":22") >= 50 and IP22_RE.search(data):
                        findings["ip22_list"].append((st.st_ctime, st.st_size, p))
                if PRIVKEY_RE.search(head):
                    findings["privkey"].append((st.st_ctime, st.st_size, p))

        print(f"SCANNED_FILES: {total}  ELAPSED: {time.time() - start:.1f}s")
        for key, rows in findings.items():
            print(f"\n===== {key} ({len(rows)}) =====")
            rows.sort(key=lambda x: x[0], reverse=True)
            for r in rows[:args.top_n]:
                ts = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r[0]))
                print(f"  {ts} {r[1]:>10} {r[2]}" + (f" {r[3]}" if len(r) > 3 else ""))

        print("\n===== ORPHAN_ELF_TOP_DIRS =====")
        for k, v in orphan_dirs.most_common(20):
            print(f"  {v:>6} {k}")
        print("\n===== ORPHAN_ELF_UNEXPECTED (%d, top %d) =====" % (len(odd_orphan), args.top_n))
        for r in sorted(odd_orphan, key=lambda x: x[0], reverse=True)[:args.top_n]:
            print("  %s %10d %s" % (time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r[0])), r[1], r[2]))
        print("\n===== PROTECTED_ORPHAN_ELF (%d) =====" % len(protected_orphan))
        for r in sorted(protected_orphan, key=lambda x: x[0], reverse=True)[:args.top_n]:
            print("  %s %10d %s %s %s" % (time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r[0])),
                                          r[1], r[2], r[3], r[4]))

        print("\n===== STARTUP =====")
        for p in ["/etc/rc.local", "/etc/ld.so.preload", "/etc/profile", "/etc/bash.bashrc",
                  "/root/.bashrc", "/root/.profile"]:
            if os.path.exists(p):
                txt = open(p, encoding="utf-8", errors="replace").read().strip()
                print(f"  {p}: {txt[:300]!r}")

        print("\n===== PACKAGE VERIFY =====")
        if os.path.exists("/usr/bin/dpkg"):
            print(run(["dpkg", "-V"], timeout=180).decode("utf-8", "replace"))
        print("\nSCAN_DONE")
    finally:
        if args.out:
            sys.stdout.close()
            sys.stdout = orig_stdout


if __name__ == "__main__":
    main()
