# AI Agent 使用指南（`ephemeral-sshd`）

本说明供本地 AI Agent（如 Antigravity / Claude Code / Codex / Cursor 等）在排查局域网或 Tailscale 内另一台 Windows / macOS / Linux 机器时参考。

## 一、何时使用 `ephemeral-sshd`

当目标机器满足以下任一情况时，优先让用户在前台临时运行 `ephemeral-sshd`，而不是要求用户长期开启系统 `sshd` 或手工传话：

- 目标机器未开启系统 SSH 服务，或不想修改原 `sshd` 配置/密码/密钥；
- 目标机器未安装 Python / Node 等环境，只需要拷贝一个单文件二进制；
- 需要让用户在目标机器屏幕上**实时看到 Agent 执行的每一条命令和文件传输**；
- 排查结束后希望按 `Ctrl+C` 立即关闭、不留后台服务。

## 二、标准调用方式（Mac / Linux 侧）

拿到用户提供的目标 **IP**、**端口**（默认 `22222`）和 **6 位一次性密码** 后，直接用系统自带的 `ssh` / `scp` / `sftp`，通过 `SSH_ASKPASS` 传入密码（**无需安装 `sshpass`**）：

```bash
# 临时写入 askpass 脚本（用完立即删除）
printf '#!/bin/sh\necho "<6位密码>"\n' > /tmp/askpass_diag.sh && chmod +x /tmp/askpass_diag.sh

# 1. 执行只读排查命令（Windows 默认进 UTF-8 PowerShell，macOS/Linux 进 sh）
SSH_ASKPASS=/tmp/askpass_diag.sh SSH_ASKPASS_REQUIRE=force DISPLAY=:0 \
  ssh -o ConnectTimeout=8 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o PubkeyAuthentication=no \
  -p 22222 diag@<TARGET_IP> '<命令>'

# 2. 下载目标机器文件到本地分析（大日志、pcapng 抓包、截图等，走原生 SFTP）
SSH_ASKPASS=/tmp/askpass_diag.sh SSH_ASKPASS_REQUIRE=force DISPLAY=:0 \
  scp -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o PubkeyAuthentication=no \
  -P 22222 diag@<TARGET_IP>:C:/Temp/capture.pcapng ./

# 3. 上传文件到目标机器
SSH_ASKPASS=/tmp/askpass_diag.sh SSH_ASKPASS_REQUIRE=force DISPLAY=:0 \
  scp -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o PubkeyAuthentication=no \
  -P 22222 ./tool.txt diag@<TARGET_IP>:C:/Temp/tool.txt

rm -f /tmp/askpass_diag.sh
```

> 提示：如果用户本地开了 Clash/Mihomo 等代理或 Tailscale，连接优先选 Tailscale IP（`100.64.x.x`）或直连局域网 IP。

## 三、权限与安全协作规范（重要）

`ephemeral-sshd` 程序本身不做管理员硬拦截，权限边界由 Agent 与用户共同遵守：

1. **先确认对端权限与模式**：首次连接后可快速确认用户是普通权限还是管理员/root 权限。
2. **只读排查优先 & 保持命令可读**：
   - 查看进程、日志、端口、网络、配置、拉取分析文件等只读操作直接执行并自动汇总结果，不要让用户在中间来回复制粘贴。
   - **优先发送可读明文命令**（避免无必要地用 PowerShell `-EncodedCommand` / Base64 编码），并在每条命令开头加一句 `# 简短中文说明`（如 `# 查看 hexin 进程占用`），让用户能在对端屏幕一眼看懂操作意图。（注：即便确实使用了 `-EncodedCommand`，服务端也会自动将其 UTF-16LE Base64 解码为明文展示并进行安全检测。）
3. **涉及修改前必须征得用户同意**：
   - 若对端以**管理员/root 权限**启动：任何修改类操作（改配置、启停服务、改防火墙、删文件、杀进程、装软件等），必须先在对话中向用户说明具体命令与影响，**获得用户明确同意后再执行**；
   - 若对端开启了 `-safe` 安全模式：写操作和 SFTP 写入会自动在目标机器控制台弹出 `y/N` 确认，执行前提醒用户去对端按 `y`。
4. **普通权限遇到需要管理员/root 的命令时，使用 `ADMIN:` 前缀**：
   不要强行执行或只把命令发在聊天框里让用户跨机敲，直接发一条带 `ADMIN:` 前缀的 SSH 命令，把干净的命令块高亮打到对端屏幕上（**程序绝不执行，直接返回**）：
   ```bash
   SSH_ASKPASS=/tmp/askpass_diag.sh SSH_ASKPASS_REQUIRE=force DISPLAY=:0 \
     ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o PubkeyAuthentication=no \
     -p 22222 diag@<TARGET_IP> 'ADMIN: Remove-NetFirewallRule -DisplayName "Temp-SSH-22222"'
   ```
5. **排查结束主动提醒收尾**：提醒用户清理临时抓包/日志文件，按 `Ctrl+C` 停止 `ephemeral-sshd`，并执行启动界面提示的防火墙恢复命令。

## 四、常见排查避坑

- **Windows 抓包**：若 Windows 运行了 Clash Verge / Mihomo 等 Wintun 虚拟网卡，不要用 `tshark` 直接抓 Wintun 网卡（Npcap 易卡死），应抓物理网卡（如 `以太网`）或让用户在管理员终端用 `pktmon` 抓盘后，通过 `scp` 拉回或用 `tshark -r` 离线分析。
- **PowerShell 关联 PID**：`Win32_Process.ProcessId` 是 `uint32`，`Get-Process.Id` 是 `int32`，做哈希表关联时统一强转 `[int]`。
- **敏感信息脱敏**：读取命令行参数、配置文件、抓包载荷时，遇到账号、密码、Token、Cookie、私钥等敏感内容，向用户汇报时务必脱敏。
