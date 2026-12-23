//go:build !windows

package main

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/creack/pty"
	"golang.org/x/crypto/ssh"
)

func defaultUnixShell() string {
	if s := os.Getenv("SHELL"); s != "" {
		return s
	}
	if runtime.GOOS == "darwin" {
		return "/bin/zsh"
	}
	if _, err := os.Stat("/bin/bash"); err == nil {
		return "/bin/bash"
	}
	return "/bin/sh"
}

func runInteractiveShell(ch ssh.Channel, remote string, width, height int, resizeCh <-chan [2]int) {
	defer ch.Close()

	if *safeFlag {
		if !askConfirm("交互Shell", remote, "开启交互式终端会话") {
			_, _ = io.WriteString(ch.Stderr(), "[REJECTED] User declined interactive shell on host console.\r\n")
			sendExitStatus(ch, 2)
			return
		}
	}

	if width <= 0 {
		width = 120
	}
	if height <= 0 {
		height = 30
	}

	sh := defaultUnixShell()
	fmt.Printf("[%s] [SHELL-开始] PTY 交互终端已开启 (%s, %dx%d, %s)\n", tsNow(), sh, width, height, remote)
	start := time.Now()

	cmd := exec.Command(sh, "-l")
	cmd.Env = append(os.Environ(), "TERM=xterm-256color")

	ptmx, err := pty.StartWithSize(cmd, &pty.Winsize{
		Cols: uint16(width),
		Rows: uint16(height),
	})
	if err != nil {
		fmt.Printf("[%s] [SHELL-失败] 启动 PTY 失败: %v\n", tsNow(), err)
		_, _ = fmt.Fprintf(ch.Stderr(), "failed to start PTY: %v\r\n", err)
		sendExitStatus(ch, 1)
		return
	}
	defer ptmx.Close()

	// Handle terminal resize events
	go func() {
		for dim := range resizeCh {
			if dim[0] > 0 && dim[1] > 0 {
				_ = pty.Setsize(ptmx, &pty.Winsize{
					Cols: uint16(dim[0]),
					Rows: uint16(dim[1]),
				})
			}
		}
	}()

	outW := &auditWriter{dst: ch, mirror: *showOutputFlag, prefix: "OUT|"}

	// PTY stdout -> SSH channel
	outDone := make(chan struct{})
	go func() {
		defer close(outDone)
		_, _ = io.Copy(outW, ptmx)
	}()

	// SSH channel stdin -> PTY (raw byte streaming + line audit logging)
	go func() {
		buf := make([]byte, 1024)
		var lineBuf []byte
		for {
			n, err := ch.Read(buf)
			if n > 0 {
				chunk := buf[:n]
				if _, werr := ptmx.Write(chunk); werr != nil {
					return
				}
				for _, b := range chunk {
					switch {
					case b == '\r' || b == '\n':
						s := strings.TrimSpace(string(lineBuf))
						if s != "" {
							fmt.Printf("[%s] [SHELL-IN] (%s) > %s\n", tsNow(), remote, s)
						}
						lineBuf = lineBuf[:0]
					case b == 0x7f || b == 0x08:
						if len(lineBuf) > 0 {
							lineBuf = lineBuf[:len(lineBuf)-1]
						}
					case b == 0x03:
						fmt.Printf("[%s] [SHELL-IN] (%s) > ^C\n", tsNow(), remote)
						lineBuf = lineBuf[:0]
					case b >= 32 && b < 127:
						lineBuf = append(lineBuf, b)
					}
				}
			}
			if err != nil {
				_ = ptmx.Close()
				return
			}
		}
	}()

	waitErr := cmd.Wait()
	_ = ptmx.Close()
	<-outDone

	exitCode := uint32(0)
	if waitErr != nil {
		if exitErr, ok := waitErr.(*exec.ExitError); ok {
			exitCode = uint32(exitErr.ExitCode())
		} else {
			exitCode = 1
		}
	}
	fmt.Printf("[%s] [SHELL-结束] exit=%d | 耗时 %s | out=%s (%s)\n",
		tsNow(), exitCode, time.Since(start).Round(time.Millisecond),
		formatBytes(outW.count.Load()), remote)
	sendExitStatus(ch, exitCode)
}
