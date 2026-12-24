# SSH 加固、离线安装与恢复决策边界

## 一、SSH 白名单 + fail2ban 标准方案

与同网段已核验主机保持一致；先备份再变更，确保在白名单 IP 上已有可用会话，避免自锁。

### 1. iptables 严格白名单（只限 22 端口）

```bash
iptables -A INPUT -i lo -j ACCEPT
iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A INPUT -p tcp -s <运维IP1> --dport 22 -j ACCEPT
iptables -A INPUT -p tcp -s <运维IP2> --dport 22 -j ACCEPT
iptables -A INPUT -p tcp --dport 22 -j DROP
```

- INPUT 默认策略保持 ACCEPT，**仅限制 22**，不影响业务端口（如 MooseFS 9422）。
- 临时放行运维机时，用 `awk` 找到通用 DROP 22 规则行号再 `-I INPUT <行号>` 插入，不要用盲目 `iptables -A`（会被 DROP 之后追加而无效）。
- 持久化：`iptables-persistent` / `netfilter-persistent`，保存至 `/etc/iptables/rules.v4`。

### 2. fail2ban 配置 `/etc/fail2ban/jail.local`

```ini
[DEFAULT]
ignoreip = 127.0.0.1/8 ::1 <运维IP1> <运维IP2>
bantime  = 3600
findtime = 600
maxretry = 5
backend  = systemd

[sshd]
enabled  = true
port     = ssh
filter   = sshd
maxretry = 5
```

含义：10 分钟内同一 IP 认证失败 5 次封禁 1 小时；白名单与回环地址永不封禁。临时放行 IP 须同时追加到 `ignoreip` 并重启 fail2ban。

### 3. 验证清单

- `systemctl is-active fail2ban`、`fail2ban-client status sshd`、`fail2ban-client get sshd ignoreip`
- `iptables -L INPUT -n --line-numbers` 顺序与预期一致
- `/etc/iptables/rules.v4` 含全部规则
- 独立新会话免密登录成功（如 `POST_HARDEN_VERIFY_OK`）
- 业务进程与端口未受影响（如 `mfschunkserver` 与 9422 连接数）

## 二、apt 源不可达时的离线 deb 安装

案例主机无法访问 `cn.archive.ubuntu.com` / `security.ubuntu.com`（IPv6 不可达、IPv4 超时）。做法：

1. 从同网段同发行版可信主机的 `/var/cache/apt/archives/` 取同版本 5 个 deb：
   `fail2ban`、`python3-pyinotify`、`whois`、`iptables-persistent`、`netfilter-persistent`。
2. 经运维机中转至目标机 `/root/security-hardening/`，用 `dpkg -i` 离线安装。
3. 保留本机与服务器侧 deb 副本备查；后续仍须修复 apt 源以承接安全补丁。

## 三、备份与回滚

加固前备份至 `/root/security-hardening/`：`iptables.backup.<日期>`、`sshd_config.backup.<日期>`、变更前 `rules.v4` 与 `jail.local`。回滚：

```bash
iptables -F INPUT
iptables-restore < /root/security-hardening/iptables.backup.<日期>
netfilter-persistent save
systemctl disable --now fail2ban
```

> 回滚前确认已通过白名单 IP 建立可用会话。

## 四、临时授权撤销

临时放行 `10.6.15.66` 一类授权的撤销命令：

```bash
iptables -D INPUT -p tcp -s <临时IP> --dport 22 -j ACCEPT
sed -i 's/ <临时IP>//' /etc/fail2ban/jail.local
systemctl restart fail2ban
netfilter-persistent save
```

或直接恢复变更前备份。运维结束后必须执行，并复验规则数恢复。

## 五、原地清理 vs 重装恢复决策边界

| 判定维度 | 倾向原地清理 | 倾向重装恢复 |
|---|---|---|
| 业务连续性 | 不可中断、无备用节点 | 可迁移、有备份 |
| 隔离与取证 | 已网络隔离、保持开机、具备可信快照 | 已取得离线只读取证 |
| 可信二进制来源 | `.orig` 备份、干净包缓存、snap 镜像 | 无需依赖 |
| 篡改范围 | 用户态工具链，未见内核态 Rootkit | 审计/解析/引导配置广泛被改、首次失陷时刻不明 |
| 结论可靠性 | 以有效性判据界定，不等价于形式化干净 | 重建为最稳妥黄金标准 |

**实证对照**：案例 H1 采用原地分层处置 + 四轮全盘复核 + 加固；H2 因 `ls`/`audit.rules`/`resolv.conf` 被改、首次失陷时刻不明而重装恢复；H3 未感染但承受大量爆破，实施白名单 + fail2ban 收敛暴露面。root 级入侵且存在 `mig` 日志擦除与多套独立后门时，即使全盘核验阴性，仍应把重装作为终极稳妥方案向用户说明。

## 六、后续待办（报告中必须显式提示）

1. 撤销所有临时放行 IP。
2. 凭据泄露清单涉及的主机须通过安全渠道通知管理员强制改密/轮换；明文凭据与私钥不得在普通群聊/邮件传递。
3. 同网段按恶意 BuildID、gconv 特征与 P2P 后门结构做只读 IOC 排查。
4. 修复不可达的软件源，保障后续安全补丁。
5. 确认全部运维通道已用公钥后，再收紧 `PasswordAuthentication no` 与 `PermitRootLogin prohibit-password`。
