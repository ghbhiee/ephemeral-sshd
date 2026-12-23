//go:build windows

package main

import (
	"fmt"
	"os/exec"
	"strings"
)

func fwRuleName(port int) string {
	return fmt.Sprintf("Temp-SSH-%d", port)
}

func fwRuleExists(port int) bool {
	cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
		fmt.Sprintf("if (Get-NetFirewallRule -DisplayName '%s' -ErrorAction SilentlyContinue) { 'EXISTS' }", fwRuleName(port)))
	out, err := cmd.Output()
	if err != nil {
		return false
	}
	return strings.Contains(string(out), "EXISTS")
}

// maybeOpenFirewall checks Windows Defender Firewall when running elevated.
// If no rule exists for the port, asks the user for consent before adding a LocalSubnet rule.
// Returns true if this process created the rule (so it will be auto-removed on Ctrl+C).
func maybeOpenFirewall(port int) bool {
	name := fwRuleName(port)
	if fwRuleExists(port) {
		fmt.Printf("[防火墙检测] 已存在放行规则 %s（端口 %d），无需重复创建。\n\n", name, port)
		return false
	}

	fmt.Printf("[防火墙检测] 当前为管理员权限，且尚未放行端口 %d（规则 %s）。\n", port, name)
	fmt.Printf("是否立即创建临时局域网放行规则（按 Ctrl+C 退出时将自动删除恢复）？[y/N]: ")
	line, err := stdinReader.ReadString('\n')
	if err != nil {
		return false
	}
	ans := strings.TrimSpace(strings.ToLower(line))
	if ans != "y" && ans != "yes" {
		fmt.Println("[防火墙检测] 已跳过自动放行，如需放行可参考下方命令手动执行。\n")
		return false
	}

	psCmd := fmt.Sprintf(`New-NetFirewallRule -DisplayName "%s" -Direction Inbound -Protocol TCP -LocalPort %d -Action Allow -RemoteAddress LocalSubnet | Out-Null`, name, port)
	if out, err := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", psCmd).CombinedOutput(); err != nil {
		fmt.Printf("[防火墙检测] 创建规则失败: %v (%s)\n\n", err, strings.TrimSpace(string(out)))
		return false
	}
	fmt.Printf("[防火墙检测] 已临时放行局域网 TCP %d（%s），退出时将自动清理。\n\n", port, name)
	return true
}

func cleanupFirewall(port int) {
	name := fwRuleName(port)
	psCmd := fmt.Sprintf(`Remove-NetFirewallRule -DisplayName "%s" -ErrorAction SilentlyContinue`, name)
	if err := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", psCmd).Run(); err != nil {
		fmt.Printf("[%s] [防火墙清理] 自动删除 %s 失败: %v\n", tsNow(), name, err)
		return
	}
	fmt.Printf("[%s] [防火墙清理] 已自动删除临时规则 %s，防火墙已恢复。\n", tsNow(), name)
}
