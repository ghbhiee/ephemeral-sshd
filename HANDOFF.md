# Handoff Prompt — 从零构建 `ephemeral-sshd`

下面这段提示词可以直接发给任何编程 AI Agent，用于从零重新设计并构建本项目（保留核心设计目标与边界，具体实现细节交由模型自由发挥）：

```text
请帮我用 Go 从零构建一个单文件、零依赖、跨平台（Windows / macOS / Linux）的临时审计型 SSH/SFTP 服务端 `ephemeral-sshd`，用于局域网或 Tailscale 下临时让远程终端或 AI Agent 排查本机问题。

核心设计目标：
1. 零污染、用完即关：
   - 纯前台运行，按 Ctrl+C 立即停止释放端口，不安装任何系统服务或后台任务。
   - 完全不触碰系统自带 sshd 服务、原 sshd_config、系统用户密码以及 ~/.ssh 密钥。
   - 每次启动生成一次性 6 位数字密码（用户名任意）；在可执行文件同目录持久化复用一份本地 Ed25519 hostkey（避免每次重启指纹变化导致 known_hosts 冲突），并支持 -ephemeral-key 参数强制每次用内存随机密钥。

2. 完整标准 SSH / SFTP 体验：
   - 客户端用标准 ssh / scp / sftp 即可直连（无需专用客户端）。
   - 支持 exec 非交互执行（含 stdin 管道、UTF-8 编码输出、单条命令超时与超时进程树强杀）、原生伪终端交互（Windows 用 ConPTY、macOS/Linux 用 Unix PTY，支持窗口大小同步 window-change），以及原生 SFTP 子系统（支持 scp/sftp 双向传输文件与 Windows 盘符路径兼容）。

3. 实时监控审计与两种运行模式：
   - 默认【标准审计模式】：无需人工确认，但在前台控制台实时清晰打印连接/断开、认证失败、每条 exec 命令、交互 Shell 输入、SFTP 读写删改路径、退出码、耗时与字节数（支持 -show-output 可选镜像命令输出）。
   - 可选【安全模式 (-safe)】：只读操作自动放行，涉及写/修改命令、SFTP 写入/删除/重命名、开启交互 Shell 时在控制台等待人工按 y 确认。
   - 原生支持 `ADMIN:` 命令前缀：收到 `ADMIN: <命令>` 时绝不执行，直接在宿主机控制台高亮框出干净的可复制命令块。
   - 启动界面与 `-h` 帮助中自动标注当前进程权限（普通权限 vs 管理员/root），并按当前操作系统与监听端口自动打印对应的防火墙临时放行与恢复命令。

交付要求：
- 交叉编译出 Windows (amd64)、macOS (arm64 / amd64)、Linux (amd64) 单文件二进制。
- 附带简洁的 README.md 与一份给本地 AI Agent 使用的 AGENT_GUIDE.md（约定权限边界与排查规范，而不在程序里硬编码限制管理员权限）。
```
