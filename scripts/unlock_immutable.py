#!/usr/bin/env python3
"""绕过被替换的 chattr/lsattr：通过内核 ioctl 直读并清除
FS_IMMUTABLE_FL 与 FS_APPEND_FL（攻击者可同时设置 ia 双重保护）。

默认 dry-run，仅打印真实标志位；确认后加 --apply 才写入。
用法:
    python3 unlock_immutable.py --paths /etc/cron.hourly/0 /usr/bin/passwd
    python3 unlock_immutable.py --apply --paths /etc/cron.hourly/0
"""
import argparse
import fcntl
import os
import struct
import sys

FS_IOC_GETFLAGS = 0x80086601
FS_IOC_SETFLAGS = 0x40086602
FS_IMMUTABLE_FL = 0x00000010
FS_APPEND_FL = 0x00000020
CLEAR_MASK = FS_IMMUTABLE_FL | FS_APPEND_FL

DEFAULT_PATHS = [
    "/etc/cron.hourly/0", "/usr/bin/passwd", "/usr/sbin/chpasswd",
    "/bin/ls", "/bin/chattr", "/bin/lsattr", "/usr/bin/chattr", "/usr/bin/lsattr",
    "/root/.ssh/authorized_keys", "/etc/sudoers.d",
]


def get_flags(path):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    try:
        return struct.unpack("I", fcntl.ioctl(fd, FS_IOC_GETFLAGS, struct.pack("I", 0)))[0]
    finally:
        os.close(fd)


def set_flags(path, flags):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    try:
        fcntl.ioctl(fd, FS_IOC_SETFLAGS, struct.pack("I", flags))
    finally:
        os.close(fd)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--paths", nargs="*", default=DEFAULT_PATHS)
    ap.add_argument("--apply", action="store_true", help="实际清除 immutable 标志")
    args = ap.parse_args()

    print("MODE:", "APPLY" if args.apply else "DRY-RUN (no changes)")
    for path in args.paths:
        if not os.path.exists(path):
            print(f"  {path}: absent")
            continue
        try:
            flags = get_flags(path)
            immutable = bool(flags & FS_IMMUTABLE_FL)
            append = bool(flags & FS_APPEND_FL)
            print(f"  {path}: flags=0x{flags:08x} immutable={immutable} append={append}")
            if (flags & CLEAR_MASK) and args.apply:
                set_flags(path, flags & ~CLEAR_MASK)
                after = get_flags(path)
                print(f"    UNLOCKED -> flags=0x{after:08x} "
                      f"immutable={bool(after & FS_IMMUTABLE_FL)} append={bool(after & FS_APPEND_FL)}")
        except Exception as exc:
            print(f"  {path}: ERROR {type(exc).__name__}: {exc}")
    print("UNLOCK_DONE")


if __name__ == "__main__":
    main()
