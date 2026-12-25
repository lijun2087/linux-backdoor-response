#!/usr/bin/env python3
"""Linux 后门只读侦察脚本（不修改目标主机任何文件）。

用法（在目标主机以 root 运行）:
    python3 read_only_recon.py [--out /tmp/recon.out] [--since-days 30]

覆盖：主机标识、进程与 deleted exe、外联、监听端口、cron/systemd、
SSH 授权密钥、sudoers、SUID、ld.so.preload、包完整性、immutable 标志、
回环登录、可疑目录 ctime 与文件哈希。
"""
import argparse
import fcntl
import glob
import hashlib
import os
import re
import struct
import subprocess
import sys
import time

FS_IOC_GETFLAGS = 0x80086601
FS_IMMUTABLE_FL = 0x00000010
FS_APPEND_FL = 0x00000020

KEY_FILES = [
    "/usr/bin/passwd", "/usr/sbin/chpasswd", "/usr/sbin/chgpasswd",
    "/bin/ls", "/usr/bin/ls", "/bin/chattr", "/usr/bin/chattr",
    "/bin/lsattr", "/usr/bin/lsattr", "/etc/cron.hourly/0",
    "/etc/ld.so.preload", "/etc/ssh/sshd_config",
    "/etc/fail2ban/jail.local", "/etc/iptables/rules.v4",
]
SUSPICIOUS_DIRS = [
    "/var/tmp", "/tmp/.fontconfig", "/usr/games", "/usr/local/games",
    "/usr/share/terminfo/w", "/var/lib/node", "/root/.ssh",
]
CRON_DIRS = ["/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily",
             "/etc/cron.weekly", "/etc/cron.monthly", "/var/spool/cron/crontabs"]


def run(cmd, timeout=20):
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           text=True, timeout=timeout, errors="replace")
        return p.stdout.strip()
    except Exception as exc:
        return f"[ERR] {exc}"


def section(title):
    print(f"\n===== {title} =====")


def sha256(path, limit=64 * 1024 * 1024):
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            while True:
                b = f.read(1 << 20)
                if not b or f.tell() > limit:
                    break
                h.update(b)
        return h.hexdigest()
    except Exception:
        return "-"


def immutable_flags(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
        flags = struct.unpack("I", fcntl.ioctl(fd, FS_IOC_GETFLAGS, struct.pack("I", 0)))[0]
        os.close(fd)
        marks = []
        if flags & FS_IMMUTABLE_FL:
            marks.append("IMMUTABLE")
        if flags & FS_APPEND_FL:
            marks.append("APPEND")
        return "|".join(marks) if marks else "normal"
    except FileNotFoundError:
        return "absent"
    except Exception as exc:
        return f"err:{type(exc).__name__}"


def scan_processes():
    procs = []
    deleted = []
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        exe = f"/proc/{pid}/exe"
        try:
            target = os.readlink(exe)
        except Exception:
            continue
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                cmd = f.read().replace(b"\x00", b" ").decode("utf-8", "replace").strip()
        except Exception:
            cmd = ""
        procs.append((int(pid), target, cmd[:180]))
        if " (deleted)" in target:
            deleted.append((pid, target))
    return procs, deleted


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="", help="同时写入输出文件（默认仅标准输出）")
    ap.add_argument("--since-days", type=int, default=30)
    args = ap.parse_args()

    orig_stdout = sys.stdout
    if args.out:
        sys.stdout = open(args.out, "w", encoding="utf-8")

    try:
        section("HOST")
        for line in run("hostnamectl").splitlines()[:8]:
            print(line)
        print("uptime:", run("uptime -s"))
        print("date:", time.strftime("%Y-%m-%d %H:%M:%S %Z"))

        section("LISTENING PORTS")
        print(run("ss -tulnp"))

        section("OUTBOUND SYN-SENT")
        print(run("ss -tn state syn-sent") or "(none)")

        section("PROCESSES / DELETED EXE")
        procs, deleted = scan_processes()
        print(f"total_pids={len(procs)} deleted_exe={len(deleted)}")
        for pid, target in deleted:
            print("  DELETED:", pid, target)
        # 高 CPU 或无包归属的可执行文件线索
        for pid, target, cmd in sorted(procs, key=lambda x: x[0]):
            if (" (deleted)" in target or "/tmp/" in target or
                    "/var/tmp/" in target or "/usr/games/" in target or
                    "/usr/local/games/" in target or "/var/lib/node/" in target):
                print(f"  SUSPECT_PID {pid} exe={target} cmd={cmd}")

        section("CRON / SYSTEMD")
        for d in CRON_DIRS:
            if os.path.isdir(d):
                for fn in sorted(os.listdir(d)):
                    p = os.path.join(d, fn)
                    try:
                        st = os.stat(p)
                        print(f"  {p} mode={oct(st.st_mode & 0o7777)} "
                              f"mtime={time.strftime('%Y-%m-%d %H:%M', time.localtime(st.st_mtime))} "
                              f"ctime={time.strftime('%Y-%m-%d %H:%M', time.localtime(st.st_ctime))}")
                    except Exception:
                        pass
        print("--- root crontab ---")
        print(run("crontab -l 2>/dev/null") or "(empty)")
        print("--- custom/recent systemd units ---")
        print(run("systemctl list-unit-files --type=service --state=enabled,generated "
                  "--no-pager --no-legend"))
        print("--- masked services ---")
        print(run("systemctl list-unit-files --state=masked --no-pager --no-legend"))

        section("SSH KEYS / SUDOERS")
        for p in ["/root/.ssh/authorized_keys", "/home/user/.ssh/authorized_keys"]:
            if os.path.exists(p):
                st = os.stat(p)
                lines = [l for l in open(p, encoding="utf-8", errors="replace").read().splitlines()
                         if l.strip() and not l.lstrip().startswith("#")]
                print(f"  {p} size={st.st_size} keys={len(lines)} "
                      f"ctime={time.strftime('%Y-%m-%d %H:%M', time.localtime(st.st_ctime))}")
                for l in lines:
                    print("    ", re.sub(r"\s+", " ", l)[:160])
        if os.path.isdir("/etc/sudoers.d"):
            for fn in sorted(os.listdir("/etc/sudoers.d")):
                p = os.path.join("/etc/sudoers.d", fn)
                try:
                    content = open(p, encoding="utf-8", errors="replace").read().strip()
                    print(f"  {p}: {content[:200]}")
                except Exception:
                    pass
        print("visudo -c:", run("visudo -c"))

        section("PACKAGE INTEGRITY")
        if os.path.exists("/usr/bin/dpkg"):
            print(run("dpkg -V", timeout=180))
        elif os.path.exists("/usr/bin/rpm"):
            print(run("rpm -Va", timeout=180))
        else:
            print("(no dpkg/rpm)")

        section("IMMUTABLE / KEY FILES")
        for p in KEY_FILES:
            if os.path.exists(p):
                st = os.stat(p)
                print(f"  {p} size={st.st_size} mode={oct(st.st_mode & 0o7777)} "
                      f"flags={immutable_flags(p)} sha256={sha256(p)}")

        section("SUID FILES (recent)")
        cutoff = time.time() - args.since_days * 86400
        for d in ["/usr/bin", "/usr/sbin", "/bin", "/sbin", "/etc/cron.hourly", "/tmp", "/var/tmp"]:
            if not os.path.isdir(d):
                continue
            for root, dirs, files in os.walk(d):
                dirs[:] = [x for x in dirs if x not in ("snap", "node_modules")]
                for fn in files:
                    p = os.path.join(root, fn)
                    try:
                        st = os.stat(p)
                        if (st.st_mode & 0o4000) and st.st_ctime >= cutoff:
                            print(f"  {p} mode={oct(st.st_mode & 0o7777)} "
                                  f"ctime={time.strftime('%Y-%m-%d %H:%M', time.localtime(st.st_ctime))}")
                    except Exception:
                        pass

        section("LOG / READONLY EVIDENCE")
        print("ld.so.preload:", open("/etc/ld.so.preload").read().strip()
              if os.path.exists("/etc/ld.so.preload") else "(absent)")
        print("--- rc.local ---")
        print(open("/etc/rc.local", encoding="utf-8", errors="replace").read().strip()
              if os.path.exists("/etc/rc.local") else "(absent)")
        print("--- recent loopback accepted logins ---")
        print(run("grep -h 'Accepted .* from 127\\.0\\.0\\.1' /var/log/auth.log* 2>/dev/null | tail -20") or "(none)")
        print("--- lastb count ---")
        print(run("lastb 2>/dev/null | wc -l"))
        print("--- recent CRON syslog ---")
        print(run("grep -h ' CRON\\[' /var/log/syslog* 2>/dev/null | tail -20") or "(none)")

        section("SUSPICIOUS DIRS (ctime sorted)")
        for d in SUSPICIOUS_DIRS:
            if not os.path.isdir(d):
                continue
            items = []
            for root, dirs, files in os.walk(d):
                for fn in files:
                    p = os.path.join(root, fn)
                    try:
                        st = os.stat(p)
                        if st.st_ctime >= cutoff:
                            items.append((st.st_ctime, st.st_size, p))
                    except Exception:
                        pass
            for ct, sz, p in sorted(items, reverse=True)[:40]:
                print(f"  {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(ct))} "
                      f"{sz:>10} {p} sha256={sha256(p)}")
        print("\nRECON_DONE")
    finally:
        if args.out:
            sys.stdout.close()
            sys.stdout = orig_stdout


if __name__ == "__main__":
    main()
