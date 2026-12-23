//go:build windows

package main

import (
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/UserExistsError/conpty"
	"golang.org/x/crypto/ssh"
)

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

	cmdLine := "powershell.exe -NoLogo -NoProfile"
	if strings.EqualFold(*shellFlag, "cmd") {
		cmdLine = "cmd.exe"
	}

	fmt.Printf("[%s] [SHELL-开始] ConPTY 交互终端已开启 (%dx%d, %s)\n", tsNow(), width, height, remote)
	start := time.Now()

	cpty, err := conpty.Start(cmdLine, conpty.ConPtyDimensions(width, height))
	if err != nil {
		fmt.Printf("[%s] [SHELL-失败] 启动 ConPTY 失败: %v\n", tsNow(), err)
		_, _ = fmt.Fprintf(ch.Stderr(), "failed to start ConPTY: %v\r\n", err)
		sendExitStatus(ch, 1)
		return
	}
	defer cpty.Close()

	// Handle terminal resize events
	go func() {
		for dim := range resizeCh {
			if dim[0] > 0 && dim[1] > 0 {
				_ = cpty.Resize(dim[0], dim[1])
			}
		}
	}()

	outW := &auditWriter{dst: ch, mirror: *showOutputFlag, prefix: "OUT|"}

	// ConPTY stdout -> SSH channel
	outDone := make(chan struct{})
	go func() {
		defer close(outDone)
		_, _ = io.Copy(outW, cpty)
	}()

	// SSH channel stdin -> ConPTY (raw byte streaming + line audit logging)
	go func() {
		buf := make([]byte, 1024)
		var lineBuf []byte
		for {
			n, err := ch.Read(buf)
			if n > 0 {
				chunk := buf[:n]
				if _, werr := cpty.Write(chunk); werr != nil {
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
					case b == 0x7f || b == 0x08: // Backspace
						if len(lineBuf) > 0 {
							lineBuf = lineBuf[:len(lineBuf)-1]
						}
					case b == 0x03: // Ctrl+C
						fmt.Printf("[%s] [SHELL-IN] (%s) > ^C\n", tsNow(), remote)
						lineBuf = lineBuf[:0]
					case b >= 32 && b < 127:
						lineBuf = append(lineBuf, b)
					}
				}
			}
			if err != nil {
				_ = cpty.Close()
				return
			}
		}
	}()

	exitCode, _ := cpty.Wait(context.Background())
	_ = cpty.Close()
	<-outDone

	fmt.Printf("[%s] [SHELL-结束] exit=%d | 耗时 %s | out=%s (%s)\n",
		tsNow(), exitCode, time.Since(start).Round(time.Millisecond),
		formatBytes(outW.count.Load()), remote)
	sendExitStatus(ch, exitCode)
}
