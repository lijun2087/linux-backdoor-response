---
name: linux-backdoor-response
description: 面向 Linux 主机超级用户失陷、命令劫持与冗余持久化后门的完整发现与处置流程（只读侦察、五层建模、内核层解锁、按拓扑序清除、全盘复核、SSH 加固与取证落地）。This skill should be used when responding to suspected Linux root compromise, backdoor persistence, command hijacking (passwd/chpasswd/ls/chattr replacement), cron/systemd resurrection, SSH backdoor keys, log tampering, or brute-force lateral movement; also when auditing a reinstalled or correlated host for残余后门. 触发词：病毒后门排查、root 失陷、应急响应、木马复活、命令劫持、chattr 无效、SSH 白名单、fail2ban、取证归档。
agent_created: true
---

# Linux 后门分层发现与处置

**代码仓库：** https://github.com/lijun2087/linux-backdoor-response

## 概述

本技能把一次真实 root 级入侵（Ubuntu 22.04 受害主机 + RHEL 7.4 跳板 + Ubuntu 22.04 关联主机）的完整处置固化为可复用流程。核心立场：**不把用户态系统工具输出与文件 mtime 当作可信前提**，以五层冗余持久化模型组织发现，以拓扑序切断重建边，以全盘扫描闭合分母，以只读取证与哈希校验保证证据可追溯。

## 适用范围与触发条件

- 服务器疑似被植入后门、木马反复复活、杀进程后又出现、安全设备持续告警。
- root 失陷、`passwd`/`chpasswd`/`ls`/`chattr`/`lsattr` 被替换或 `dpkg -V` / `rpm -V` 报篡改。
- 认证日志出现 `127.0.0.1` 回环登录、异常 SSH 公钥、免密 sudo、可疑 cron/systemd 单元。
- 爆破溯源、失陷跳板与同网段横向移动排查，或重装后病毒残留核验。
- SSH 来源白名单、fail2ban、离线 deb 安装与规则持久化加固。

## 硬约束（执行前必读）

1. **先只读、后取证、再删除**。每轮清除前必须打包取证并计算 SHA256；任何删除、密码轮换、防火墙变更均需用户明确授权。
2. **取证包不含/不传播明文口令与私钥**。含凭据的归档设权限 600，传至本地受控存储后清空服务器侧归档目录，避免二次泄露。
3. **校验清单使用相对路径**。本地取证包使用相对路径 `SHA256SUMS`；临时打包目录（如 `/root/forensics_tmp_*`）传回本地并校验后须删除并复验，不留服务器侧证据副本。
4. **排除超大业务数据盘后再全盘扫描**。单遍历 439 G 系统盘约 59 s；若误入 160 T MooseFS 数据盘会超时。先查 `lsblk`/`df -h` 确认真实挂载点（不要假设 `/data/mfs` 存在）。
5. **区分"活跃复发"与"静态残留"**。无进程/cron/systemd/脚本引用但被 EDR 扫描告警的目录属静态残留，不能仅凭告警计数判定 $R_W$。
6. **不臆造证据、不补填实验数值**。未覆盖的权限盲区（如普通用户无 sudo）须在报告中明示。

## 工作流总览

```
阶段 0 隔离与授权 → 阶段 1 只读侦察 → 阶段 2 五层建模与重建图
   → 阶段 3 取证打包 → 阶段 4 按拓扑序清除与恢复 → 阶段 5 多轮全盘复核
   → 阶段 6 SSH 加固与证据落地 → 输出报告
```

### 阶段 0：隔离与授权

- 确认主机已从网络层隔离但保持开机、未重启（保留内存态与取证字段）。
- 优先使用系统 `ssh -o BatchMode=yes` 免密通道；Python `paramiko` 加载密钥失败可能是客户端侧问题，不要据此误判主机密钥变化或凭据失效，先用 `ssh -v` 核对 `known_hosts` 主机指纹。
- 明确记录用户授权范围：只读排查 / 取证归档 / 清除指定 IOC / 移除 sudoers / 密码轮换 / 防火墙加固 / 临时放行。

### 阶段 1：只读只读取证侦察

运行 `scripts/read_only_recon.py` 收集运行态与静态基线，重点看五类盲区：

| 盲区 | 表现 | 可信取数方式 |
|---|---|---|
| 来源盲区 | 登录来源为 `127.0.0.1` 或失陷跳板 | 认证日志 + wtmp + auditd 交叉 |
| 属性盲区 | `chattr -i` 看似执行但无效 | 内核 `ioctl(FS_IOC_GETFLAGS)` 直读 |
| 完整性盲区 | 系统工具被替换、输出造假 | `dpkg -V` / `rpm -V` + `.orig` / snap 干净副本 |
| 时间盲区 | mtime 回填至 2022/2025 年 | ctime 排序 + 多源日志印证 |
| 范围盲区 | 载荷藏于 `/usr/local/games`、`/usr/share/terminfo/w`、`/var/lib/node` | 全盘单次遍历 + 包归属比对 |

运行 `scripts/read_only_recon.py` 后，人工核对：进程短名运行的恶意 ELF（按 `/proc/<pid>/exe` 匹配而非命令名）、`deleted exe`、对外 SYN-SENT、root crontab / `cron.hourly/0` / `/var/spool/cron/crontabs`、systemd 单元与 mask 状态、`/root/.ssh/authorized_keys`、`/etc/sudoers.d/`、SUID 文件、`/etc/ld.so.preload`。

**日志交叉印证**：`auth.log` 定登录与来源、`syslog` 定定时任务执行、`wtmp`/`systemd-logind` 定会话、`audit.log` 定高频 cron 节奏、文件 ctime 定植入时刻。若 `last` 不可信，优先排查 `mig` 类 wtmp/utmp 擦除工具。

### 阶段 2：五层建模与重建图

按 `references/detection-rules.md` 将恶意项归入 L1—L5 五层，构造重建图 $G=(M,\mathcal{E})$，找出根层（本案例为 L5 命令劫持：`passwd`/`chpasswd` 被调用时重建 cron 后门）。**处置顺序必须满足拓扑序**：先禁用上游重建源，再删除下游文件；先恢复系统二进制，再轮换凭据。

### 阶段 3：取证打包

运行 `scripts/hash_evidence.py` 打包并生成相对路径 `SHA256SUMS`；含明文凭据的归档设 600。传输到本地后用 `--verify` 校验，再经授权删除服务器侧归档目录。

### 阶段 4：按拓扑序清除与恢复

1. `systemctl stop && mask <恶意服务>` 断自启动。
2. 按 `/proc/<pid>/exe` 终止恶意进程，确认无 deleted exe 与异常外联。
3. 用 `scripts/unlock_immutable.py --apply` 通过内核 `ioctl` 直读并清除 `FS_IMMUTABLE_FL` 与 `FS_APPEND_FL`（攻击者可设 `ia` 双重保护，如 flags `0x80030`），绕过假 `chattr`/`lsattr`。
4. 从 `.orig` 备份、`dpkg -V` 校验或 snap 基础镜像恢复 `passwd`/`chpasswd`/`ls`/`chattr`/`lsattr`，验证 `dpkg -V` 无篡改（注意 `c` 为 conffile 配置差异，不等于二进制被替换）。
5. 删除恶意文件、cron、公钥、sudoers 后，观察是否复活；若复活则回到第 4 步找重建源，勿盲目怀疑 rootkit。
6. 用干净工具轮换受影响凭据并实测登录；轮换后再查回环登录。

### 阶段 5：多轮全盘复核

按 `references/ioc-and-forensics.md` 的 IOC 清单与 `scripts/full_disk_scan.py` 执行系统盘单次遍历。检测维度：dpkg 包归属比对、恶意 BuildID、UPX 壳、gconv 后门字符串、CrackMapExec 凭据格式、`IP:22` 目标清单、异常私钥、12-01 以来 ctime、启动项与 `dpkg -V`。每轮发现先取证后清除，直至阴性项全零。

**固定检查三件套**：ctime 排序 + BuildID/UPX 特征 + 包归属外可执行文件清单。对 `orphan_elf` 须做目录归类降噪（内核模块、firmware、systemd 等合法来源可占上万条），并重点核查"目录之外的异常项"与"带 immutable/append 属性的非包归属 ELF"；把干净的 `chattr`/`lsattr` 改名副本（与关键工具同 SHA256、ctime 落在入侵窗口）纳入 D15，不要因其内容合法而漏检。

### 阶段 6：SSH 加固与证据落地

按 `references/hardening-and-decision.md` 实施 iptables 22 端口来源白名单 + fail2ban + 规则持久化；apt 源不可达时从同网段可信主机取同版本 deb 离线 `dpkg -i`。临时放行须记录撤销命令，运维结束后立即撤销。最后把全部取证落地本地并清空服务器侧归档，输出结构化报告。

## 脚本清单（先 `--dry-run`，授权后 `--apply`）

| 脚本 | 用途 |
|---|---|
| `scripts/read_only_recon.py` | 只读侦察：进程、外联、cron、systemd、密钥、sudoers、包校验、immutable/append、回环登录、ctime 异常 |
| `scripts/unlock_immutable.py` | 内核 `ioctl` 直读/清除 `FS_IMMUTABLE_FL \| FS_APPEND_FL`，绕过假 `chattr` |
| `scripts/full_disk_scan.py` | 排除大业务盘后的系统盘单次遍历、多维 IOC 检测、孤儿 ELF 目录归类与受保护孤儿 ELF 输出 |
| `scripts/hash_evidence.py` | 取证打包、相对路径 SHA256SUMS 生成与本地校验 |
| `scripts/harden_ssh.py` | SSH 白名单、fail2ban、持久化、临时放行与撤销 |

## 参考文档索引

- `references/detection-rules.md`：五层持久化模型、D1—D15 检测规则、重建图拓扑序、清除有效性判据 $C$ / $E_W$。
- `references/ioc-and-forensics.md`：本案例家族特征（BuildID `a5bdb209…`、gconv、P2P 套件、mtime 回填）、取证与证据落地规范。
- `references/hardening-and-decision.md`：SSH 白名单/fail2ban/离线 deb、回滚、原地清理与重装决策边界。
- `references/case-timeline.md`：246 案例脱敏时间线与问题—处置总账，作为研判参照。

## 常见误判与对策

- `chattr -i` 无效 → 检查假 `chattr`/`lsattr`，改用内核 `ioctl`；若 flags 含 `a`（APPEND），须同时清除 `FS_APPEND_FL`。
- 删除 cron 后复活 → 检查被替换的 `passwd`/`chpasswd` 调用链，而非先怀疑内核 rootkit。
- 干净系统工具出现在异常路径（如 `/usr/bin/e2`、`/usr/bin/time-date`）→ 与关键工具比对 SHA256、看 ctime 与文件属性，可能是改名保留的副本（D15），不可按内容合法直接放行。
- `orphan_elf` 上万条 → 多为内核模块、firmware、systemd 等合法来源，按目录归类后只查异常目录与受保护项。
- `dpkg -V` 出现 `c` 标志 → conffile 配置差异，不等于二进制被替换。
- `uname -r` 与 `uname -a` 不一致 → 先做 `dpkg -V`，本案例为用户态工具链劫持，非内核态。
- `paramiko` 认证失败 → 用系统 `ssh -v` 复核主机指纹与密钥加载方式。
- EDR 持续告警但无进程 → 静态残留，取证清除即可，勿误报活跃复发。
- 高 CPU/load → 先确认进程树与可执行文件路径（本案例 `octave-cli` 科研计算、`mfschunkserver` 业务、`tracker-miner-fs-3` 桌面索引均为正常）。
