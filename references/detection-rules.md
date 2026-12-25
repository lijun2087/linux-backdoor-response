# 五层持久化模型与 D1—D14 检测规则

## 一、五层冗余持久化模型

| 层 | 机制 | 本案例典型对象 | 对应规则 |
|---|---|---|---|
| L1 自启动 | systemd 单元、rc.local、自启动目录 | `myservices.service`（每 30 min 启动下载器，`Restart=always`） | D1、D2 |
| L2 定时任务 | crontab、cron.hourly、cron.d、随机目录蠕虫式 cron | `/etc/cron.hourly/0`（5777 + immutable）、`/var/tmp/<随机>/0b1cae22` | D3、D4 |
| L3 密钥与提权 | authorized_keys、sudoers.d | 后门 RSA 公钥、`/etc/sudoers.d/node`、`/etc/sudoers.d/user`、`/etc/sudoers.d/mfs` | D5、D6、D11 |
| L4 文件属性 | immutable、SUID、隐藏目录 | 5777 占位文件、`FS_IMMUTABLE_FL` 保护、`/usr/games/.mozilla/.mozilla/` | D3、D7、D9 |
| L5 命令劫持 | 替换系统二进制与观测工具 | `passwd`/`chpasswd`（UPX 加壳窃密并重建 cron）、`ls`、`chattr`/`lsattr`（73/282 B 假脚本） | D8、D9 |

**根层识别**：L5 既不提供自启动也不产生外联，而是通过污染观测手段保护其余四层。本案例恶意 `passwd`/`chpasswd` 在被调用时重建 cron 后门——用干净 `.orig` 恢复后，删除 `/etc/cron.hourly/0` 不再复活（10 s 稳定），该时序对应是判定 L5 为根层的关键证据。

## 二、重建图与拓扑序约束

重建图 $G=(M,\mathcal{E})$ 为有向无环图。本案例层间重建边：

$$\mathcal{E}=\{(m_8\to m_4),\ (m_{10}\to m_4),\ (m_3\to m_5)\}$$

- $m_8$ 恶意 `passwd`/`chpasswd` → 重建 $m_4$ 定时任务后门
- $m_{10}$ 假 `chattr`/`lsattr` → 重置不可变标志位保护 $m_4$
- $m_3$ 远程下载器 → 重建 $m_5$ 随机目录 cron 变种

**可证命题**：若 $G$ 为 DAG 且 Disable 阶段按拓扑序执行，则进入 Remove 时任一 $m_j$ 的上游重建源 $m_i$ 均已禁用，故清除有效性判据式 (3) 成立。前提是重建边归纳完备。

## 三、D1—D14 检测规则清单

| 编号 | 层 | 检测对象 | 可信取数 |
|---|---|---|---|
| D1 | L1 | systemd 单元异常、mask 状态、Restart 策略 | `systemctl list-units` + 单元时间戳 |
| D2 | L1 | 自启动目录可疑脚本 | 目录 ctime + 内容特征 |
| D3 | L2/L4 | cron 异常项、5777、SUID 定时任务 | `stat` + 内核属性读取 + crontab 文本 |
| D4 | L2 | 随机目录执行、audit 60 s 会话节奏 | syslog、auditd 原始文本 |
| D5 | L3 | 授权公钥与免密提权配置 | 文件 ctime + 配置文本 |
| D6 | L3 | 回环成功登录（来源盲区） | 认证日志 `Accepted … from 127.0.0.1` |
| D7 | L4 | 不可变标志位（属性盲区） | 内核 `ioctl(FS_IOC_GETFLAGS)` |
| D8 | L5 | 包管理器完整性（完整性盲区） | `dpkg -V` / `rpm -V` |
| D9 | 全局 | 关键工具大小、ELF 类型、SUID、异常 `.so` | `stat` + `file` + 包归属 |
| D10 | 全局 | 进程短名、对外可疑连接 | `/proc` 直读 + `ss`；不采信 Live 环境快照作运行时证据 |
| D11 | 全局 | 会话与登录来源、爆破失败来源 | wtmp / btmp / auditd / systemd-logind；wtmp 受损时交叉印证 |
| D12 | 全局 | ctime 排序与 mtime/ctime 背离 | 文件系统元数据与日志时间比对（时间盲区） |
| D13 | 全局 | 已知恶意 BuildID、UPX 壳、gconv 字符串、凭据格式 | 全盘内容特征扫描（范围盲区） |
| D14 | 全局 | 无包归属可执行文件、异常私钥、可疑目录引用 | 包管理器文件清单比对 + 单次全盘遍历（排除超大业务盘） |
| D15 | L4/L5 | 改名保留的干净系统工具副本、immutable + append-only 双重属性 | 内核 `ioctl` 直读 `FS_IMMUTABLE_FL`/`FS_APPEND_FL` + 与关键工具 SHA256 比对 + ctime 窗口 |

> D12—D14 来自 12-23 四轮复核的漏检修正：首轮按 mtime 过滤并排除部分目录，导致 mtime 回填至 2022 年的 `busybox.py`、藏于 `/usr/local/games`、`/usr/share/terminfo/w`、`/var/lib/node` 的静态残留漏检。
> D15 来自 12-25 系统盘全盘复核：攻击者将干净的 `chattr`/`lsattr` 复制改名为 `/usr/bin/e2`、`/usr/bin/time-date`（无包归属、mtime 回填、ctime 落在植入窗口、前者带 `ia` 双重属性），同时用假脚本替换原路径。判据为"非包归属 ELF + 与关键工具同 SHA256 + ctime 落在入侵窗口 + 组合属性"，不可因内容本身是合法系统工具而判为无害。

## 四、判据与口径

- 检测覆盖度 $C = |D(M)\cap M| / |M|$，其中 $M$ 为已枚举恶意项集合。
- 清除有效性 $E_W = 1 - |R_W|/|M|$，$R_W$ 为观察窗 $W$ 内复发项集合。
- **分母完备性优先**：$E_W=100\%$ 仅在已枚举集合 $M$ 上成立。未发现机制不进入分母时会高估，必须以 D12—D14 全盘扫描闭合分母。
- **活跃复发 vs 静态残留**：若磁盘文件无进程/cron/systemd/脚本引用、无重建边，属静态残留而非活跃复发；但功能完整的静态载荷须取证清除，不能因"未运行"判为干净。
- **属性双重保护**：仅清 `FS_IMMUTABLE_FL` 不足以删除带 `FS_APPEND_FL` 的文件（如 `0x80030` 对应 `ia`），`scripts/unlock_immutable.py` 须同时清除两标志位；读取属性一律走内核 `ioctl`，不采信假 `lsattr`。
- **`dpkg -V` 输出判读**：行首第 3 字段为 `c` 表示 conffile 配置差异（如 `??5?????? c /etc/vim/vimrc.tiny`），属正常管理员改动；`5` 出现在非 conffile 的二进制文件上才是工具链被替换的证据。

## 五、顺序约束伪代码

```text
Algorithm LayeredElimination(M, G, W):
  Input:  离线只读取证快照与在线只读通道, 恶意项集合 M, 重建图 G=(M, ℰ), 观察窗 W
  Output: 清除有效性 E_W, 凭据轮换结果
  1  S ← Detect()
  2  for m_i in TopologicalOrder(G) do
  3      Disable(m_i)
  4  KillProcesses()
  5  for m_j in S do
  6      unlock(m_j); Remove(m_j)
  7  RestoreBinaries()
  8  RotateCredentials()
  9  Verify: dpkg -V; 观察窗 W 内统计 R_W, 得 E_W = 1 - |R_W|/|M|
  10 if E_W < 1: return to Step 3; else return E_W 与凭据轮换结果
```

关键顺序：第 7 步须在第 6 步之后、第 8 步之前（先轮换凭据会被劫持的 `chpasswd` 记录新口令；先恢复二进制而不清理文件，恶意工具仍可被其他机制调用）。第 4 步按 `/proc/<pid>/exe` 匹配而非命令名，避免短名进程漏杀。
