package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf16"

	"golang.org/x/crypto/ssh"
)

var (
	portFlag         = flag.Int("port", 22222, "TCP port to listen on")
	safeFlag         = flag.Bool("safe", true, "Safe mode (default true): require y/N confirmation on console for dangerous/write commands and interactive shells; use -safe=false to disable")
	timeoutFlag      = flag.Duration("timeout", 60*time.Second, "Per-command timeout for exec (0 = unlimited)")
	shellFlag        = flag.String("shell", "powershell", "Shell for exec on Windows: powershell or cmd")
	showOutputFlag   = flag.Bool("show-output", false, "Also mirror command stdout/stderr preview to host console")
	ephemeralKeyFlag = flag.Bool("ephemeral-key", false, "Generate a fresh in-memory host key on every startup instead of reusing local hostkey file")
	promptMu         sync.Mutex
	stdinReader      = bufio.NewReader(os.Stdin)
)

// Used only when -safe is enabled: read-only commands auto-run, mutating commands prompt y/N.
var writePattern = regexp.MustCompile(`(?i)\b(Remove-|Stop-|Kill|Restart-|Set-|New-|Add-|Clear-|Rename-|Move-|Copy-|Enable-|Disable-|Install-|Uninstall-|Register-|Unregister-|Start-Process|Invoke-WebRequest|Invoke-RestMethod|taskkill|shutdown|icacls|takeown|reg\s+(add|delete)|sc\s+(config|delete|stop|start)|net\s+(stop|start|user)|del|rm|rmdir|rd|mkdir|md|mv|cp|chmod|chown|sudo)\b`)
var redirectPattern = regexp.MustCompile(`(^|[^12\-])>([^&]|$)`)
var encCmdPattern = regexp.MustCompile(`(?i)(?:^|\s)-(?:e|ec|enc|encodedcommand)\s+['"]?([A-Za-z0-9+/=]{8,})['"]?`)

func decodePSEncodedCommand(raw string) (string, bool) {
	m := encCmdPattern.FindStringSubmatch(raw)
	if len(m) < 2 {
		return "", false
	}
	b, err := base64.StdEncoding.DecodeString(m[1])
	if err != nil || len(b) < 2 || len(b)%2 != 0 {
		return "", false
	}
	u16 := make([]uint16, len(b)/2)
	for i := 0; i < len(u16); i++ {
		u16[i] = binary.LittleEndian.Uint16(b[i*2 : i*2+2])
	}
	return strings.TrimSpace(string(utf16.Decode(u16))), true
}

func formatAuditCommand(cmd string) (display string, decoded string, wasEncoded bool) {
	if dec, ok := decodePSEncodedCommand(cmd); ok && dec != "" {
		return "[EncodedCommand 已自动解码] " + dec, dec, true
	}
	return cmd, "", false
}

func isWriteCommand(cmd string) bool {
	trimmed := strings.TrimSpace(cmd)
	if strings.HasPrefix(strings.ToUpper(trimmed), "WRITE:") {
		return true
	}
	if writePattern.MatchString(trimmed) || redirectPattern.MatchString(trimmed) {
		return true
	}
	if dec, ok := decodePSEncodedCommand(trimmed); ok && dec != "" {
		return writePattern.MatchString(dec) || redirectPattern.MatchString(dec)
	}
	return false
}

type auditWriter struct {
	dst    io.Writer
	count  atomic.Int64
	mirror bool
	prefix string
}

func (w *auditWriter) Write(p []byte) (int, error) {
	n, err := w.dst.Write(p)
	w.count.Add(int64(n))
	if w.mirror && n > 0 {
		for _, line := range bytes.Split(bytes.TrimRight(p[:n], "\r\n"), []byte("\n")) {
			if len(line) > 0 {
				fmt.Printf("  %s %s\n", w.prefix, string(bytes.TrimRight(line, "\r")))
			}
		}
	}
	return n, err
}

func formatBytes(n int64) string {
	switch {
	case n >= 1024*1024:
		return fmt.Sprintf("%.1fMB", float64(n)/(1024*1024))
	case n >= 1024:
		return fmt.Sprintf("%.1fKB", float64(n)/1024)
	default:
		return fmt.Sprintf("%dB", n)
	}
}

func generate6DigitToken() string {
	n, err := rand.Int(rand.Reader, big.NewInt(900000))
	if err != nil {
		return fmt.Sprintf("%06d", time.Now().UnixNano()%900000+100000)
	}
	return fmt.Sprintf("%06d", n.Int64()+100000)
}

func loadOrCreateHostKey() (ssh.Signer, string, error) {
	if *ephemeralKeyFlag {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, "", err
		}
		s, err := ssh.NewSignerFromKey(priv)
		return s, "内存一次性密钥", err
	}

	exePath, err := os.Executable()
	keyPath := "ephemeral-sshd.hostkey"
	if err == nil {
		keyPath = filepath.Join(filepath.Dir(exePath), "ephemeral-sshd.hostkey")
	}

	if data, err := os.ReadFile(keyPath); err == nil {
		if signer, err := ssh.ParsePrivateKey(data); err == nil {
			return signer, keyPath + " (已复用)", nil
		}
	}

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, "", err
	}
	pemBlock, err := ssh.MarshalPrivateKey(priv, "ephemeral-sshd host key")
	if err == nil {
		_ = os.WriteFile(keyPath, pem.EncodeToMemory(pemBlock), 0600)
	}
	s, err := ssh.NewSignerFromKey(priv)
	return s, keyPath + " (首次生成)", err
}

func getLocalIPs() []string {
	var ips []string
	ifaces, err := net.Interfaces()
	if err != nil {
		return ips
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok || ipNet.IP == nil {
				continue
			}
			v4 := ipNet.IP.To4()
			if v4 == nil || v4.IsLoopback() || v4.IsLinkLocalUnicast() {
				continue
			}
			ips = append(ips, fmt.Sprintf("%s (%s)", v4.String(), iface.Name))
		}
	}
	return ips
}

func tsNow() string {
	return time.Now().Format("15:04:05")
}

func askConfirm(kind, remote, cmd string) bool {
	promptMu.Lock()
	defer promptMu.Unlock()

	fmt.Println("------------------------------------------------------------")
	fmt.Printf("[%s] [安全模式/需确认:%s] 来自 %s\n", tsNow(), kind, remote)
	fmt.Printf("命令: %s\n", cmd)
	fmt.Print("是否允许执行？输入 y 确认，其他键拒绝: ")
	line, err := stdinReader.ReadString('\n')
	if err != nil {
		fmt.Printf("[%s] [已拒绝] 读取输入失败\n", tsNow())
		return false
	}
	ans := strings.TrimSpace(strings.ToLower(line))
	if ans == "y" || ans == "yes" {
		fmt.Printf("[%s] [已确认] 开始执行...\n", tsNow())
		return true
	}
	fmt.Printf("[%s] [已拒绝] 用户取消执行\n", tsNow())
	return false
}

func displayAdminCommand(remote, cmd string) {
	promptMu.Lock()
	defer promptMu.Unlock()

	fmt.Println()
	fmt.Println("============================================================")
	fmt.Printf("[%s] [需管理员权限 - 仅展示未执行] 来自 %s\n", tsNow(), remote)
	fmt.Println("请复制以下命令到【管理员 PowerShell】手动执行：")
	fmt.Println("------------------------------------------------------------")
	fmt.Println(cmd)
	fmt.Println("------------------------------------------------------------")
	fmt.Println("============================================================")
	fmt.Println()
}

func sendExitStatus(ch ssh.Channel, code uint32) {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], code)
	_, _ = ch.SendRequest("exit-status", false, b[:])
}

func buildShellCmd(ctx context.Context, command string) *exec.Cmd {
	if runtime.GOOS == "windows" {
		if strings.EqualFold(*shellFlag, "cmd") {
			return exec.CommandContext(ctx, "cmd.exe", "/C", command)
		}
		wrapped := "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; $OutputEncoding = [System.Text.Encoding]::UTF8; " + command
		return exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", wrapped)
	}
	return exec.CommandContext(ctx, "/bin/sh", "-c", command)
}

func killProcessTree(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	if runtime.GOOS == "windows" {
		_ = exec.Command("taskkill", "/T", "/F", "/PID", fmt.Sprintf("%d", cmd.Process.Pid)).Run()
	} else {
		_ = cmd.Process.Kill()
	}
}

func handleExec(ch ssh.Channel, remote, rawCmd string) {
	defer ch.Close()

	trimmed := strings.TrimSpace(rawCmd)

	// ADMIN: prefix always displays cleanly on host console without executing
	if strings.HasPrefix(strings.ToUpper(trimmed), "ADMIN:") {
		adminCmd := strings.TrimSpace(trimmed[len("ADMIN:"):])
		displayAdminCommand(remote, adminCmd)
		_, _ = io.WriteString(ch, "Displayed admin command on host console (not executed).\n")
		sendExitStatus(ch, 0)
		return
	}

	execCmd := trimmed
	isWrite := isWriteCommand(trimmed)
	if strings.HasPrefix(strings.ToUpper(trimmed), "WRITE:") {
		execCmd = strings.TrimSpace(trimmed[len("WRITE:"):])
		isWrite = true
	}

	displayCmd, _, _ := formatAuditCommand(execCmd)

	if *safeFlag && isWrite {
		if !askConfirm("修改", remote, displayCmd) {
			_, _ = io.WriteString(ch.Stderr(), "[REJECTED] User declined the operation on host console.\n")
			sendExitStatus(ch, 2)
			return
		}
	} else {
		tag := "EXEC"
		if isWrite {
			tag = "EXEC/WRITE"
		}
		fmt.Printf("[%s] [%s] (%s) > %s\n", tsNow(), tag, remote, displayCmd)
	}

	start := time.Now()
	ctx := context.Background()
	var cancel context.CancelFunc
	if *timeoutFlag > 0 {
		ctx, cancel = context.WithTimeout(ctx, *timeoutFlag)
	} else {
		ctx, cancel = context.WithCancel(ctx)
	}
	defer cancel()

	cmd := buildShellCmd(ctx, execCmd)
	stdinPipe, err := cmd.StdinPipe()
	if err != nil {
		_, _ = fmt.Fprintf(ch.Stderr(), "failed to open stdin pipe: %v\n", err)
		sendExitStatus(ch, 1)
		return
	}
	outW := &auditWriter{dst: ch, mirror: *showOutputFlag, prefix: "OUT|"}
	errW := &auditWriter{dst: ch.Stderr(), mirror: *showOutputFlag, prefix: "ERR|"}
	cmd.Stdout = outW
	cmd.Stderr = errW

	if err := cmd.Start(); err != nil {
		_ = stdinPipe.Close()
		fmt.Printf("[%s] [启动失败] (%s) %v\n", tsNow(), remote, err)
		_, _ = fmt.Fprintf(ch.Stderr(), "failed to start command: %v\n", err)
		sendExitStatus(ch, 1)
		return
	}

	// Copy SSH stdin in a detached goroutine so cmd.Wait() never blocks waiting for client EOF.
	go func() {
		_, _ = io.Copy(stdinPipe, ch)
		_ = stdinPipe.Close()
	}()

	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
	}()

	var waitErr error
	select {
	case waitErr = <-done:
	case <-ctx.Done():
		killProcessTree(cmd)
		waitErr = <-done
		fmt.Printf("[%s] [超时强杀] (%s) 超过 %s 已终止进程树 | out=%s err=%s\n",
			tsNow(), remote, *timeoutFlag, formatBytes(outW.count.Load()), formatBytes(errW.count.Load()))
		_, _ = fmt.Fprintf(ch.Stderr(), "\n[TIMEOUT] command exceeded %s and was terminated.\n", *timeoutFlag)
		sendExitStatus(ch, 124)
		return
	}

	exitCode := uint32(0)
	if waitErr != nil {
		if exitErr, ok := waitErr.(*exec.ExitError); ok {
			exitCode = uint32(exitErr.ExitCode())
		} else {
			exitCode = 1
		}
	}
	fmt.Printf("[%s] [完成] exit=%d | 耗时 %s | out=%s err=%s (%s)\n",
		tsNow(), exitCode, time.Since(start).Round(time.Millisecond),
		formatBytes(outW.count.Load()), formatBytes(errW.count.Load()), remote)
	sendExitStatus(ch, exitCode)
}

func parsePtyReq(payload []byte) (int, int) {
	if len(payload) < 4 {
		return 120, 30
	}
	termLen := int(binary.BigEndian.Uint32(payload[:4]))
	offset := 4 + termLen
	if len(payload) < offset+8 {
		return 120, 30
	}
	w := int(binary.BigEndian.Uint32(payload[offset : offset+4]))
	h := int(binary.BigEndian.Uint32(payload[offset+4 : offset+8]))
	return w, h
}

func parseWinChange(payload []byte) (int, int) {
	if len(payload) < 8 {
		return 0, 0
	}
	w := int(binary.BigEndian.Uint32(payload[0:4]))
	h := int(binary.BigEndian.Uint32(payload[4:8]))
	return w, h
}

func handleConn(nConn net.Conn, config *ssh.ServerConfig) {
	remote := nConn.RemoteAddr().String()
	sConn, chans, reqs, err := ssh.NewServerConn(nConn, config)
	if err != nil {
		fmt.Printf("[%s] [握手/认证失败] %s: %v\n", tsNow(), remote, err)
		return
	}
	defer func() {
		_ = sConn.Close()
		fmt.Printf("[%s] [断开连接] user=%s from=%s\n", tsNow(), sConn.User(), remote)
	}()
	fmt.Printf("[%s] [已连接] user=%s from=%s\n", tsNow(), sConn.User(), remote)

	go ssh.DiscardRequests(reqs)

	for newChannel := range chans {
		if newChannel.ChannelType() != "session" {
			_ = newChannel.Reject(ssh.UnknownChannelType, "only session channel is supported")
			continue
		}
		channel, requests, err := newChannel.Accept()
		if err != nil {
			continue
		}
		go func(ch ssh.Channel, in <-chan *ssh.Request) {
			ptyW, ptyH := 120, 30
			resizeCh := make(chan [2]int, 8)
			defer close(resizeCh)
			for req := range in {
				switch req.Type {
				case "exec":
					var payload struct{ Command string }
					if err := ssh.Unmarshal(req.Payload, &payload); err != nil {
						_ = req.Reply(false, nil)
						continue
					}
					_ = req.Reply(true, nil)
					go handleExec(ch, remote, payload.Command)
				case "shell":
					_ = req.Reply(true, nil)
					go runInteractiveShell(ch, remote, ptyW, ptyH, resizeCh)
				case "subsystem":
					var sub struct{ Name string }
					if err := ssh.Unmarshal(req.Payload, &sub); err == nil && sub.Name == "sftp" {
						_ = req.Reply(true, nil)
						go handleSFTP(ch, remote)
					} else {
						_ = req.Reply(false, nil)
					}
				case "pty-req":
					ptyW, ptyH = parsePtyReq(req.Payload)
					_ = req.Reply(true, nil)
				case "window-change":
					w, h := parseWinChange(req.Payload)
					select {
					case resizeCh <- [2]int{w, h}:
					default:
					}
					_ = req.Reply(true, nil)
				case "env":
					_ = req.Reply(true, nil)
				default:
					if req.WantReply {
						_ = req.Reply(false, nil)
					}
				}
			}
		}(channel, requests)
	}
}

func firewallHints(port int) (string, string) {
	exePath, err := os.Executable()
	if err != nil {
		exePath = os.Args[0]
	}
	switch runtime.GOOS {
	case "windows":
		allow := fmt.Sprintf(`New-NetFirewallRule -DisplayName "Temp-SSH-%d" -Direction Inbound -Protocol TCP -LocalPort %d -Action Allow -RemoteAddress LocalSubnet`, port, port)
		remove := fmt.Sprintf(`Remove-NetFirewallRule -DisplayName "Temp-SSH-%d"`, port)
		return allow, remove
	case "darwin":
		allow := fmt.Sprintf(`sudo /usr/libexec/ApplicationFirewall/socketfilterfw --add "%s" --unblockapp "%s"  (未开系统防火墙则无需执行)`, exePath, exePath)
		remove := fmt.Sprintf(`sudo /usr/libexec/ApplicationFirewall/socketfilterfw --remove "%s"`, exePath)
		return allow, remove
	default:
		allow := fmt.Sprintf(`sudo ufw allow from 192.168.0.0/16 to any port %d proto tcp`, port)
		remove := fmt.Sprintf(`sudo ufw delete allow from 192.168.0.0/16 to any port %d proto tcp`, port)
		return allow, remove
	}
}

func printAgentInitPrompt(ips []string, port int, token string, elevated, safe bool) {
	hostname, _ := os.Hostname()
	primaryIP := "<TARGET_IP>"
	// Prefer Tailscale 100.64.x.x or first LAN IP as the example IP
	for _, entry := range ips {
		ipOnly := strings.Split(entry, " ")[0]
		if primaryIP == "<TARGET_IP>" {
			primaryIP = ipOnly
		}
		if strings.HasPrefix(ipOnly, "100.") {
			primaryIP = ipOnly
			break
		}
	}

	shellDesc := "sh"
	if runtime.GOOS == "windows" {
		if strings.EqualFold(*shellFlag, "cmd") {
			shellDesc = "cmd.exe"
		} else {
			shellDesc = "PowerShell (UTF-8)"
		}
	}

	privRule := "当前为普通权限：只读排查直接执行；遇到需要管理员/root 权限的命令，禁止强行执行，请发 `ADMIN: <命令>` 把命令直接打到对端屏幕上由我手动执行。"
	if elevated {
		privRule = "当前为管理员/root 权限：只读排查直接执行；任何涉及修改系统/配置/服务/防火墙/删除文件/杀进程的操作，必须先在对话中说明原因与命令，征得我明确同意后再执行。"
	}
	if safe {
		privRule += "（对端已开启 -safe 安全模式，写操作和 SFTP 写入会在对端控制台等待按 y 确认。）"
	}

	fmt.Println("---------- 复制以下内容直接发给控制端 AI Agent ----------")
	fmt.Printf("请通过临时 SSH 连接并协助排查目标机器 %s（%s/%s，Shell: %s）：\n", hostname, runtime.GOOS, runtime.GOARCH, shellDesc)
	fmt.Printf("- 连接地址: IP 列表 [%s]（优先试 %s），端口 %d，用户名 diag，一次性密码 %s\n", strings.Join(ips, ", "), primaryIP, port, token)
	fmt.Printf("- 非交互调用: 用 SSH_ASKPASS + SSH_ASKPASS_REQUIRE=force 调标准 ssh/scp（加 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o PubkeyAuthentication=no），大日志/抓包文件用 scp -P %d 传输。\n", port)
	fmt.Printf("- 透明可读要求: 优先直接发送可读明文命令（避免无必要地使用 -EncodedCommand/Base64），并在每条命令开头加一句 `# 简短中文说明`（如 `# 查看进程状态`），让我能在对端屏幕一眼看懂你在做什么。\n")
	fmt.Printf("- 权限与规范: %s 汇报结果时对账号/密码/Token/Cookie 等敏感信息脱敏；排查结束后提醒我清理临时文件、Ctrl+C 停服务并恢复防火墙。\n", privRule)
	fmt.Println("---------------------------------------------------------")
	fmt.Println()
}

func setupUsage() {
	flag.Usage = func() {
		allow, remove := firewallHints(*portFlag)
		fmt.Fprintf(os.Stderr, "ephemeral-sshd — 单文件临时审计型 SSH/SFTP 服务 (Windows / macOS / Linux)\n\n")
		fmt.Fprintf(os.Stderr, "特性:\n")
		fmt.Fprintf(os.Stderr, "  • 前台运行、不触碰系统 sshd 服务/原配置/系统密码/用户 ~/.ssh 密钥，Ctrl+C 即停\n")
		fmt.Fprintf(os.Stderr, "  • 每次启动生成一次性 6 位数字密码；同目录自动复用 hostkey（固定指纹不冲突）\n")
		fmt.Fprintf(os.Stderr, "  • 默认开启安全模式 + PowerShell -EncodedCommand 自动解码：只读自动放行，危险/写操作需按 y 确认（可用 -safe=false 关闭确认）\n")
		fmt.Fprintf(os.Stderr, "  • Windows 管理员权限启动时自动检测防火墙，经同意后临时放行并在 Ctrl+C 退出时自动清理\n")
		fmt.Fprintf(os.Stderr, "  • 支持标准 ssh (exec + ConPTY/PTY 交互)、scp/sftp 文件传输，以及 ADMIN: 屏幕直出\n\n")
		fmt.Fprintf(os.Stderr, "启动参数:\n")
		flag.PrintDefaults()
		fmt.Fprintf(os.Stderr, "\n防火墙临时放行 / 恢复参考（当前平台: %s，端口: %d）:\n", runtime.GOOS, *portFlag)
		fmt.Fprintf(os.Stderr, "  [放行] %s\n", allow)
		fmt.Fprintf(os.Stderr, "  [恢复] %s\n\n", remove)
		fmt.Fprintf(os.Stderr, "示例:\n")
		fmt.Fprintf(os.Stderr, "  ephemeral-sshd                       # 默认安全+解码审计模式 (端口 22222)\n")
		fmt.Fprintf(os.Stderr, "  ephemeral-sshd -safe=false           # 免确认标准审计模式（仍实时解码打印所有操作）\n")
		fmt.Fprintf(os.Stderr, "  ephemeral-sshd -show-output          # 将命令输出也镜像打印到本机屏幕\n")
	}
}

func main() {
	setupUsage()
	flag.Parse()

	token := generate6DigitToken()
	hostKey, hostKeyInfo, err := loadOrCreateHostKey()
	if err != nil {
		fmt.Fprintf(os.Stderr, "加载/生成主机密钥失败: %v\n", err)
		os.Exit(1)
	}

	config := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if string(pass) == token {
				return &ssh.Permissions{}, nil
			}
			fmt.Printf("[%s] [拒绝] 来自 %s 的密码错误\n", tsNow(), c.RemoteAddr())
			return nil, fmt.Errorf("invalid one-time password")
		},
	}
	config.AddHostKey(hostKey)

	addr := fmt.Sprintf("0.0.0.0:%d", *portFlag)
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "监听 %s 失败: %v\n", addr, err)
		os.Exit(1)
	}

	ips := getLocalIPs()
	modeLabel := "安全审计模式（默认：只读自动放行，危险/写操作/SFTP写入/交互Shell需按 y 确认；自动解码 EncodedCommand）"
	if !*safeFlag {
		modeLabel = "免确认审计模式 (-safe=false)（无需按 y 确认，全过程实时解码审计打印）"
	}
	elevated := isElevated()
	privLabel := "普通权限"
	if elevated {
		if runtime.GOOS == "windows" {
			privLabel = "管理员权限 (Elevated / Admin)"
		} else {
			privLabel = "root 权限 (uid=0)"
		}
	}

	fwAutoOpened := false
	if elevated {
		fwAutoOpened = maybeOpenFirewall(*portFlag)
	}
	fwAllow, fwRemove := firewallHints(*portFlag)

	fmt.Println("============================================================")
	fmt.Printf("  ephemeral-sshd 临时审计型 SSH/SFTP 服务 (%s/%s)\n", runtime.GOOS, runtime.GOARCH)
	fmt.Println("  前台运行，按 Ctrl+C 立即停止；不触碰系统 sshd、密码与 ~/.ssh")
	fmt.Printf("  运行模式   : %s\n", modeLabel)
	fmt.Printf("  当前权限   : %s\n", privLabel)
	fmt.Printf("  主机密钥   : %s\n", hostKeyInfo)
	fmt.Printf("  监听端口   : %d | 命令超时: %s | 输出镜像: %v\n", *portFlag, *timeoutFlag, *showOutputFlag)
	fmt.Printf("  本机 IP    : %s\n", strings.Join(ips, ", "))
	fmt.Printf("  一次性密码 : %s  (用户名任意，如 diag)\n", token)
	fmt.Println("------------------------------------------------------------")
	if fwAutoOpened {
		fmt.Printf("  防火墙状态 : 已自动临时放行 TCP %d（按 Ctrl+C 退出时自动删除恢复）\n", *portFlag)
	} else {
		fmt.Println("  防火墙临时放行 / 恢复命令（如对端连不上时使用）:")
		fmt.Printf("    [放行] %s\n", fwAllow)
		fmt.Printf("    [恢复] %s\n", fwRemove)
	}
	fmt.Println("------------------------------------------------------------")
	fmt.Println("  可选参数: -port 22222  -safe=false  -show-output  -timeout 60s  -ephemeral-key  -h")
	fmt.Println("============================================================")
	fmt.Println()
	printAgentInitPrompt(ips, *portFlag, token, elevated, *safeFlag)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigCh
		fmt.Printf("\n[%s] [已停止] 正在关闭临时 SSH 服务，未残留任何后台进程。\n", tsNow())
		_ = listener.Close()
		if fwAutoOpened {
			cleanupFirewall(*portFlag)
		}
		os.Exit(0)
	}()

	for {
		nConn, err := listener.Accept()
		if err != nil {
			if strings.Contains(err.Error(), "use of closed network connection") {
				return
			}
			continue
		}
		go handleConn(nConn, config)
	}
}
