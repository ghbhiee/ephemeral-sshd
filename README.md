# ephemeral-sshd

单文件、零依赖、跨平台（Windows / macOS / Linux）的**临时审计型 SSH / SFTP 服务端**。

专为「局域网 / Tailscale 下临时给远程终端或 AI Agent 排查本机问题，用完即关、不留后台、不碰系统原 `sshd` 服务与密钥」设计。

## 核心特性

- **零污染、不留后台**：前台运行，按 `Ctrl+C` 立即停止并释放端口；完全不触碰系统 `sshd` 服务、原配置、系统密码和 `~/.ssh/` 密钥。
- **一次性 6 位数字密码 + 固定本地主机密钥**：每次启动随机生成 6 位数字密码（用户名任意）；同目录自动复用 `ephemeral-sshd.hostkey`（重启后指纹不变，不再触发 `known_hosts` 冲突），也可加 `-ephemeral-key` 强制每次随机指纹。
- **完整标准 SSH / SFTP 能力**：
  - `ssh exec`：支持标准输入管道、UTF-8 输出、单条命令超时与超时进程树强杀；
  - `ssh` 交互式终端：Windows 原生 **ConPTY**、macOS/Linux 原生 **Unix PTY**（支持回显、Tab 补全、方向键、`Ctrl+C`、窗口缩放）；
  - `scp` / `sftp` 文件传输：内置原生 SFTP 子系统，支持双向传大文件与 Windows 盘符路径兼容。
- **前台实时审计与自动解码**：与系统默认 `sshd` 不同，所有连接/断开、认证失败、每条命令原文、交互终端输入、SFTP 读写删改路径、耗时、退出码与字节数全部实时打印在控制台；**默认自动将 PowerShell `-EncodedCommand` (UTF-16LE Base64) 解码为可读明文**（支持 `-show-output` 同步镜像输出）。
- **默认安全模式（无论普通或管理员权限）**：
  - **默认模式（`-safe=true`）**：只读操作自动放行，任何危险/写命令（含解码后的 `-EncodedCommand`）、SFTP 写入/删除/重命名、交互式 Shell 均在控制台等待人工按 `y` 确认；
  - **免确认模式（`-safe=false`）**：如需关闭写操作确认，显式加 `-safe=false` 即可（仍保持实时解码审计打印）。
- **管理员模式防火墙自动检测与退出清理**：在 Windows 管理员权限下启动时，自动检测端口防火墙是否放行，经你按 `y` 同意后自动创建局域网放行规则，并在 **`Ctrl+C` 退出时自动删除恢复**。
- **`ADMIN:` 屏幕直出 & 启动即打印 Agent 初始化 Prompt**：启动界面直接生成包含本机 IP、端口、一次性密码与权限规范的 Prompt，复制粘贴到控制端 AI Agent 会话即可直接开工。

## 快速开始

从 [Releases](../../releases) 下载对应平台的单文件二进制直接运行，无需任何运行时依赖：

- Windows (x64): `ephemeral-sshd-windows-amd64.exe`
- macOS (Apple Silicon): `ephemeral-sshd-darwin-arm64`
- macOS (Intel): `ephemeral-sshd-darwin-amd64`
- Linux (x64): `ephemeral-sshd-linux-amd64`

### 1. 启动被控端

```bash
# 默认：安全审计模式（端口 22222，默认自动解码 + 危险/写操作需按 y 确认）
./ephemeral-sshd

# 免确认审计模式（无需按 y 确认，仍实时解码审计打印）
./ephemeral-sshd -safe=false

# 自定义端口并镜像输出到本机屏幕
./ephemeral-sshd -port 22222 -show-output -timeout 60s

# 查看全部参数与当前平台防火墙放行/恢复命令
./ephemeral-sshd -h
```

### 2. 防火墙临时放行与恢复（如对端连不上时）

启动时程序会在屏幕直接给出当前平台的完整命令：

- **Windows（管理员 PowerShell）**：
  ```powershell
  # 放行（仅限局域网）
  New-NetFirewallRule -DisplayName "Temp-SSH-22222" -Direction Inbound -Protocol TCP -LocalPort 22222 -Action Allow -RemoteAddress LocalSubnet

  # 用完恢复
  Remove-NetFirewallRule -DisplayName "Temp-SSH-22222"
  ```
- **macOS**：未开启系统应用防火墙时局域网直接可达；如已开启，可按启动提示用 `socketfilterfw --add / --remove` 放行与移除。
- **Linux (`ufw`)**：
  ```bash
  sudo ufw allow from 192.168.0.0/16 to any port 22222 proto tcp
  sudo ufw delete allow from 192.168.0.0/16 to any port 22222 proto tcp
  ```

### 3. 控制端连接（标准 `ssh` / `scp` / `sftp`）

```bash
# 交互式终端（输入屏幕上显示的 6 位密码，用户名任意）
ssh -p 22222 diag@<TARGET_IP>

# 执行单条命令
ssh -p 22222 diag@<TARGET_IP> "Get-Process"

# 仅在目标屏幕高亮展示管理员命令（不执行）
ssh -p 22222 diag@<TARGET_IP> 'ADMIN: Remove-NetFirewallRule -DisplayName "Temp-SSH-22222"'

# 上传 / 下载文件（走内置 SFTP）
scp -P 22222 ./local.txt diag@<TARGET_IP>:C:/Temp/local.txt
scp -P 22222 diag@<TARGET_IP>:C:/Temp/capture.pcapng ./
```

## 文档

- **给本地 AI Agent 的使用规范**：[AGENT_GUIDE.md](./AGENT_GUIDE.md)
- **从零复刻本项目的 Agent Handoff Prompt**：[HANDOFF.md](./HANDOFF.md)

## 从源码编译

需要 Go 1.24+：

```bash
make all
```

产物位于 `dist/` 目录，包含 Windows / macOS (arm64 & amd64) / Linux 四个静态单文件二进制。
