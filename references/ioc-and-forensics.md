# IOC 家族特征与取证规范

## 一、本案例已确认的恶意家族特征（脱敏，仅行为与指纹）

### 1. Shellbot 家族隐藏目录载荷库

- 路径：`/usr/games/.mozilla/.mozilla/`（伪装浏览器配置，与 RHEL 7.4 跳板机路径完全相同）。
- 共同 BuildID：`a5bdb209387e06cba305d4d5db76c52b7cb6ea26`，UPX 加壳、静态链接、无 section header。
- 典型文件名：`ar`、`update`、`autorun`、`bashrc`、`ct.`、`h64`、`upda`、`h32`、`run32`、`run64`、`train.py3/python`（10.5 MB Go 静态 ELF 伪装 Python 解释器）、`mig`、`stffix`。
- 典型 cron：`* * * * * (cd /usr/games/.mozilla/.mozilla && PATH=:$PATH ; nohup update >/dev/null 2>&1 &)`；audit 中 `crond` root 会话间隔 60 s。
- `mig`：wtmp/utmp 擦除与伪造工具，生成 `/tmp/mig.sh` 遍历全盘 `grep -v "<IP>"` 清除登录痕迹；含 `/tmp/WTMP.TMP`、`/tmp/UTMP.TMP`、`[0x%d] Removed %d entries of user "%s" from %s`。**影响**：`last` 记录在入侵窗口不可信，须以 `auth.log`、`journalctl`、`audit.log` 与 ctime 交叉印证。

### 2. gconv 后门 implant

- 案例路径 `/usr/share/terminfo/w/busybox.py`：伪装 `.py` 与 terminfo 目录，实为 Go 静态编译 ELF。
- 关键字符串：`main.wirte_gconv_module`、`SHELL=/fake/shell`、`GCONV_PATH=.`、`Command to execute , command will be executed via /bin/sh -c`、`If set instead of executing the command spawn a root shell and bind it to a port`。
- **时间伪装**：mtime 回填至 2022-10-30，ctime 为 12-18 17:16（首次处置后仍被投放/改动）。

### 3. 横向爆破与凭据清单

- 目标清单 `targets.txt`：2,221 行 `IP:22`，全为校内地址，mtime=ctime 落在入侵窗口。
- 成功凭据 `found.lst`：CrackMapExec 格式，形如 `-> <用户名> <口令> <IP>:<端口> | OS: <uname> | CME: <...>`；案例含 13 条、9 台主机、4 个 root。
- 扫描/爆破工具：36 MB stripped ELF，含 socket/connect；同族 UPX ELF 含 `HTTP/1.0`、`SSH-2.f`、`CONNECT`。
- 私钥：`cluster`（OpenSSH 私钥）、`eao`（PEM RSA 私钥），权限 600。

### 4. 独立 P2P 后门套件

- 目录 `/var/lib/node/`，6 文件，与 Shellbot 家族不同：
  - `node.bin`：UPX 4.24 加壳静态 ELF，无 section header，无 dpkg 归属。
  - `cmd.key`（128 B Ed25519 命令私钥）、`cmd.pub`（64 B 公钥）。
  - `peers.dat`：加密/编码对等节点库，本案例更新时间与 `127.0.0.1` 回环爆破末条仅差 6 s。
  - `node.pid` / `watchdog.pid`：旧 PID，重启后均已不存在。
- 判定：持续活跃至首次处置当天、重启后未运行的独立后门，功能完整。

### 5. 系统工具链劫持

- `/usr/bin/passwd`、`/usr/sbin/chpasswd`：UPX 加壳恶意版，窃取密码并在被调用时重建 cron 后门；mtime 与 ctime 需交叉比对。
- `/bin/ls`：篡改版（`dpkg -V` md5 不符）。
- `/bin/chattr`、`/bin/lsattr`：73/282 字节假脚本，隐藏真实文件属性；绕过方式见 `scripts/unlock_immutable.py`。
- **改名保留的干净副本（12-25 复核发现）**：`/usr/bin/e2`（与干净 `/usr/bin/chattr` 同 SHA256 `ca08fc4013496715070d951ab4be99a611ec6bacdd69d99cb8fbba7e4ffd70d2`）与 `/usr/bin/time-date`（与干净 `/usr/bin/lsattr` 同 SHA256 `59fd19af16a448899335406cb5479757f580438075aaaaa580d942fe964f7cf6`），均 14,656 B、ELF PIE、动态链接 `libe2p.so.2`、mtime 回填 2023-10-09、ctime 12-05 16:45:41、无 dpkg 归属；`/usr/bin/e2` 带 `ia`（flags `0x80030`，IMMUTABLE + APPEND）。攻击者保留可用副本以在假工具掩护下操作文件属性，属静态残留，须取证后清除。对应规则 D15。

## 二、取证与证据落地规范

1. **只读取证优先**：可疑主机重装前以 Live 介质只读挂载分区（`ro,norecovery`）采集文本，附哈希清单；`ps`/`ss` 来自 Live 环境，不作目标机运行时判据。
2. **每轮先打包后删除**：对拟清除文件逐个计算 `sha256sum`，生成 `SHA256SUMS`，`tar czf` 打包，权限设 600；删除后复验路径 `GONE`。
3. **校验清单路径必须相对**：`SHA256SUMS` 写入服务器绝对路径会导致本地 `sha256sum -c` 报 `FAILED open or read`。用 `scripts/hash_evidence.py --verify` 自动转换相对路径后再校验。
4. **全量哈希清单**：证据落地后生成 `SHA256SUMS_ALL.txt`，逐项核对文件数与大小。
5. **敏感内容管控**：含明文口令与私钥的归档仅限授权人员访问；报告与论文中只给脱敏主机与账号清单，不载明文。
6. **服务器侧清空**：本地校验通过后，经授权删除服务器 `/root/forensics` 等归档目录，复验 `FORENSICS_GONE`；保留加固备份目录（仅含配置备份与离线 deb）。

## 三、全盘扫描工程要点

- 先 `lsblk` / `df -h` 确认真实数据盘挂载点；不要假设路径（本案例无 `/data/mfs`，MooseFS 数据在 `/1`，160 T ext4）。
- 排除 `/1`、`/proc`、`/sys`、`/dev`、`/run`、`/snap`、`/var/cache`、`/var/lib/apt`、`/var/lib/dpkg`、`/usr/share/doc` 后，系统盘 439 G、143,969 文件单次遍历约 58.7 s。
- 用 `dpkg-query -W -f='${Package}\n'` 获取包列表，再 `dpkg-query -L <所有包>` 汇总包归属文件集合；注意格式串转义，曾有解析错误导致 `owned_files=0` 全盘误标。
- 阴性基线：`dpkg -V` 仅 `??5?????? c /etc/vim/vimrc.tiny` 一项无害 conffile 差异（`c` 为配置差异，非二进制篡改）；系统正常私钥（`/etc/ssh/ssh_host_*`、`ssl-cert-snakeoil.key`、`/var/lib/fwupd/pki/secret.key`）不应误报。
- **非包归属 ELF 降噪基线**：单次全盘可得上万条 `orphan_elf`，绝大多数为合法来源。12-25 实测 14,000 条中内核模块 `/usr/lib/modules` 占 12,958，其余为 GRUB EFI、firmware、systemd、brltty、udev、MooseFS 源码目录等。须按目录归类并重点核查"目录之外的异常项 + 带 immutable/append 属性的非包归属 ELF"（`scripts/full_disk_scan.py` 已输出 `ORPHAN_ELF_TOP_DIRS`、`ORPHAN_ELF_UNEXPECTED`、`PROTECTED_ORPHAN_ELF` 三节）。
- **取证暂存不留服务器**：临时打包目录（如 `/root/forensics_tmp_*`）传回本地并校验哈希后，须删除并复验 `FORENSICS_TMP_GONE`，再执行清除。
- 正常高负载/进程误报排除：`tracker-miner-fs-3`（GNOME 索引）、`update-notifier`、`[watchdogd]` 内核线程、`mfschunkserver` 业务、`octave-cli` 科研计算、`snapd` 对外 `185.125.190.*:443` 连接。
