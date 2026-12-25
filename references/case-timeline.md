# 246 案例脱敏时间线与问题—处置总账

> 本文件为真实案例参照，仅保留机理与流程，不含真实 IP、主机名、机构信息及明文口令。

## 一、入侵链（时间去除年份）

| 时间 | 事件 | 角色 |
|---|---|---|
| 12-02 01:25 起 | 大规模 SSH 爆破 `user`/`root` 等账户，两日累计失败 9 415 次 | 跳板 H2 |
| 12-02 03:09 | 爆破成功，普通账户密码登录 | 跳板 H2 → 受害 H1 |
| 12-05 16:45:10 | 换用另一跳板再次登录普通账户 | 攻击者 A2 |
| 12-05 16:45:16 | 6 s 后免密 sudo 提权 root | 本机 |
| 12-05 16:45:42 | 重启 sshd，植入后门公钥、恶意二进制、`mig` 擦除工具 | 本机 |
| 12-05 16:53:32 | 最早 `127.0.0.1` 回环登录（同一后门公钥），此后共 9 次巡查 | 本机回环 |
| 12-18 17:16 | gconv 后门投放/改动（ctime） | 本机 |
| 12-20 01:22 | 二次加固：篡改口令工具、服务账户免密 sudo、P2P 命令密钥 | 本机回环 |
| 12-21 白天 | 多次重启验证持久化；P2P 节点库更新与回环爆破末条差 6 s | 本机 |
| 12-21 20:36 | 开始应急处置 | 运维 |

**根因**：普通账户与 root 原始口令相同（shadow 哈希离线验证确认），弱口令 + 凭据复用 → 爆破普通账户后免密 sudo 提权。

## 二、问题清单（按发现轮次）

### 首轮（12-21，12 类）
1. 恶意进程 `/var/tmp/<随机>/c14cd393`（UPX ELF，4 个外联地址）。
2. `myservices.service`（每 30 min 执行 `/usr/bin/ssshd`，Restart=always）。
3. 远程下载器 `/usr/bin/ssshd`。
4. `/etc/cron.hourly/0`（5777，SUID+全局可写，带 immutable）。
5. `/var/tmp/<随机>/0b1cae22`、`c5e71d5f` 蠕虫式 cron 变种。
6. `/root/.ssh/authorized_keys` 后门公钥。
7. `/etc/sudoers.d/node`、`/etc/sudoers.d/user` 免密提权。
8. `/usr/bin/passwd`、`/usr/sbin/chpasswd` UPX 恶意版（窃密 + 重建 cron 后门）。
9. `/bin/ls` 篡改版。
10. `/bin/chattr`、`/bin/lsattr` 假脚本（73/282 B）。
11. 痕迹文件 `/tmp/.fontconfig/.fc-cache`、`/.bash_history`、`/root/install.sh`。
12. 普通用户授权公钥被防守方清空。

### 12-23 四轮复核补充
13. `/usr/games/.mozilla/.mozilla/` 隐藏载荷库（19 MB、19 文件，7 个同 BuildID `a5bdb209…` UPX ELF + Go 静态 ELF），与跳板机同路径同家族；静态残留，无引用，EDR 持续告警造成"复发假象"。
14. `/etc/sudoers.d/mfs` 服务账户 `NOPASSWD:ALL`（落在二次加固窗口，经业务确认非必需后撤销）。
15. 用户报告 4 个 IOC + 额外 5 个：伪装 `.py` 的 gconv Go 后门（mtime 回填 2022、ctime 12-18）、`mig` wtmp/utmp 擦除工具、2 221 行校内 `IP:22` 目标清单、13 条 CME 格式凭据（9 台主机含 4 个 root，明文不载）、2 把私钥、36 MB 扫描器、同 BuildID UPX 样本。
16. `/var/lib/node/` 独立 P2P 后门套件（6 文件，UPX 4.24 + Ed25519 命令密钥对 + 加密节点库 + 旧 PID）。
17. 未归档的 `/root/malicious.ls.bak`（755，同恶意 BuildID）。

### 12-25 全盘复核补充
18. `/usr/bin/e2` 与 `/usr/bin/time-date`：干净 `chattr`/`lsattr` 的改名副本（同 SHA256、14,656 B、mtime 回填 2023-10-09、ctime 12-05 16:45:41、无包归属），前者带 `ia`（`0x80030`）；无引用，属静态残留。先取证落地本地校验，再经内核 `ioctl` 清除 `FS_IMMUTABLE_FL | FS_APPEND_FL` 后删除，并清理空的 `/usr/local/games` 目录。

## 三、处置阶段与结果

| 阶段 | 动作 | 关键验证 |
|---|---|---|
| 只读取证 | 日志交叉还原攻击链，样本本地留存 | 9 次回环均同一后门公钥 |
| 原地清理 | mask 服务 → 杀进程 → 内核 ioctl 解锁 → 恢复 `passwd`/`chpasswd`/`ls`/`chattr`/`lsattr` → 消除重建源 → 干净工具轮换 root 口令 | `dpkg -V` 通过（仅 vimrc.tiny），10 s 不复活 |
| 约 15 h 复查 | 运行态全项核验 | 无复发、无回环、无异常外联 |
| 12-23 四轮 | 每轮先取证 SHA256 打包再清除：载荷库 + mfs sudo、9 IOC、系统盘 143 969 文件全盘扫描发现 P2P 后门 | 阴性项全零；业务 9422 正常 |
| SSH 加固 | iptables 22 白名单 + fail2ban + 规则持久化，apt 不可达时离线 deb 安装 | `POST_HARDEN_VERIFY_OK` |
| 证据落地 | 17 项取证传本地、相对路径哈希校验 OK、服务器侧 `/root/forensics` 删除 | `FORENSICS_GONE` |
| 12-25 复核 | 系统盘 203,627 文件全盘扫描；取证落地并清除 2 处改名工具副本与空目录；复扫 203,625 文件 | 恶意特征维度全零；`FORENSICS_TMP_GONE`；9422 业务正常 |

## 四、漏检教训（固化为规则的原因）

1. 按 `mtime` 过滤 → 漏掉回填旧时间戳的 `busybox.py`（mtime 2022 / ctime 12-18）与 `mig`（mtime 2025 / ctime 12-05）。
2. 目录白名单与排除 `/usr/share` → 漏掉 `/usr/local/games`、`/usr/share/terminfo/w`、`/var/lib/node`。
3. 修正：固定增加 **ctime 排序 + BuildID/UPX 特征 + 包归属清单外可执行文件** 三件套（D12—D14）。
4. `dpkg-query -W -f='${Package}\n'` 格式串错误曾导致 `owned_files=0` 全盘误标，须校验归属清单非空。
5. 取证校验清单写绝对路径导致本地 `sha256sum -c` 失败，须转相对路径。
