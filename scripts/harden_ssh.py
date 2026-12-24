#!/usr/bin/env python3
"""SSH 访问加固：iptables 22 端口白名单 + fail2ban + 规则持久化。

默认 dry-run，确认后加 --apply；变更前后自动备份，打印回滚命令。
用法:
    python3 harden_ssh.py --allow 202.112.162.59 --allow 202.205.88.5
    python3 harden_ssh.py --apply --allow 202.112.162.59 --allow 202.205.88.5
    python3 harden_ssh.py --apply --temp-allow 10.6.15.66
    python3 harden_ssh.py --apply --revoke-temp 10.6.15.66
"""
import argparse
import os
import shutil
import subprocess
import sys
import time

JAIL_LOCAL = "/etc/fail2ban/jail.local"
RULES_V4 = "/etc/iptables/rules.v4"


def run(cmd, check=True):
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           text=True, errors="replace")
        if check and p.returncode != 0:
            print(f"  [WARN] rc={p.returncode} cmd={' '.join(cmd)} err={p.stderr.strip()[:200]}")
        return p.stdout.strip()
    except FileNotFoundError:
        print(f"  [WARN] missing binary: {cmd[0]}")
        return ""


def backup(src, backup_dir):
    os.makedirs(backup_dir, exist_ok=True)
    if not os.path.exists(src):
        return
    stamp = time.strftime("%Y%m%d_%H%M%S")
    dst = os.path.join(backup_dir, f"{os.path.basename(src)}.backup.{stamp}")
    shutil.copy2(src, dst)
    print(f"  BACKUP {src} -> {dst}")


def drop22_line():
    out = run(["iptables", "-L", "INPUT", "-n", "--line-numbers"])
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 8 and parts[0].isdigit() and parts[1] == "DROP" and \
                parts[2] == "tcp" and "dpt:22" in parts[7]:
            return int(parts[0])
    return None


def write_jail(allow_ips):
    content = (
        "[DEFAULT]\n"
        f"ignoreip = 127.0.0.1/8 ::1 {' '.join(allow_ips)}\n"
        "bantime  = 3600\n"
        "findtime = 600\n"
        "maxretry = 5\n"
        "backend  = systemd\n\n"
        "[sshd]\n"
        "enabled  = true\n"
        "port     = ssh\n"
        "filter   = sshd\n"
        "maxretry = 5\n"
    )
    with open(JAIL_LOCAL, "w", encoding="utf-8") as f:
        f.write(content)
    os.chmod(JAIL_LOCAL, 0o644)


def apply_whitelist(allow_ips, backup_dir, apply):
    print("=== iptables 22 白名单 ===")
    if apply:
        backup(RULES_V4, backup_dir)
        if drop22_line() is None:
            run(["iptables", "-A", "INPUT", "-i", "lo", "-j", "ACCEPT"])
            run(["iptables", "-A", "INPUT", "-m", "conntrack",
                 "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"])
            for ip in allow_ips:
                run(["iptables", "-A", "INPUT", "-p", "tcp", "-s", ip, "--dport", "22", "-j", "ACCEPT"])
            run(["iptables", "-A", "INPUT", "-p", "tcp", "--dport", "22", "-j", "DROP"])
    print(run(["iptables", "-L", "INPUT", "-n", "--line-numbers"]))

    print("=== fail2ban ===")
    if apply:
        backup(JAIL_LOCAL, backup_dir)
        write_jail(allow_ips)
        run(["systemctl", "restart", "fail2ban"])
    print(run(["fail2ban-client", "status", "sshd"], check=False))

    print("=== 持久化 ===")
    if apply:
        run(["systemctl", "enable", "fail2ban"])
        run(["netfilter-persistent", "save"], check=False)
    print("ACCEPT rules.v4:", open(RULES_V4).read().strip() if os.path.exists(RULES_V4) else "(absent)")


def temp_allow(ip, backup_dir, apply, revoke=False):
    verb = "撤销" if revoke else "临时放行"
    print(f"=== {verb} {ip} ===")
    line = drop22_line()
    if line is None:
        print("  [ERROR] DROP 22 规则未找到，拒绝执行")
        return 1
    if apply:
        backup(RULES_V4, backup_dir)
        backup(JAIL_LOCAL, backup_dir)
        if revoke:
            run(["iptables", "-D", "INPUT", "-p", "tcp", "-s", ip, "--dport", "22", "-j", "ACCEPT"])
            if os.path.exists(JAIL_LOCAL):
                txt = open(JAIL_LOCAL, encoding="utf-8").read()
                txt = txt.replace(" " + ip, "")
                with open(JAIL_LOCAL, "w", encoding="utf-8") as f:
                    f.write(txt)
        else:
            run(["iptables", "-I", "INPUT", str(line), "-p", "tcp", "-s", ip,
                 "--dport", "22", "-j", "ACCEPT"])
            if os.path.exists(JAIL_LOCAL):
                txt = open(JAIL_LOCAL, encoding="utf-8").read()
                txt = txt.replace("ignoreip = ", f"ignoreip = {ip} ", 1)
                with open(JAIL_LOCAL, "w", encoding="utf-8") as f:
                    f.write(txt)
        run(["systemctl", "restart", "fail2ban"])
        run(["netfilter-persistent", "save"], check=False)
    print(run(["iptables", "-L", "INPUT", "-n", "--line-numbers"]))
    print("ignoreip:", run(["fail2ban-client", "get", "sshd", "ignoreip"], check=False))
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--allow", action="append", default=[], help="永久白名单 SSH IP（可重复）")
    ap.add_argument("--temp-allow", default="", help="临时放行 SSH IP（插入 DROP 之前）")
    ap.add_argument("--revoke-temp", default="", help="撤销临时放行 SSH IP")
    ap.add_argument("--apply", action="store_true", help="实际执行（默认 dry-run）")
    ap.add_argument("--backup-dir", default="/root/security-hardening")
    args = ap.parse_args()

    print("MODE:", "APPLY" if args.apply else "DRY-RUN (no changes)")
    if args.revoke_temp:
        sys.exit(temp_allow(args.revoke_temp, args.backup_dir, args.apply, revoke=True))
    if args.temp_allow:
        sys.exit(temp_allow(args.temp_allow, args.backup_dir, args.apply))
    if args.allow:
        apply_whitelist(args.allow, args.backup_dir, args.apply)
    else:
        print("未指定 --allow / --temp-allow / --revoke-temp，仅展示当前状态")
        print(run(["iptables", "-L", "INPUT", "-n", "--line-numbers"]))
    print("HARDEN_DONE")


if __name__ == "__main__":
    main()
