package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
)

const sshManagedStart = "# >>> OneForLink managed block (auto-generated) >>>"
const sshManagedEnd = "# <<< OneForLink managed block (auto-generated) <<<"

// 旧版本的托管块标记，安装/移除时一并清理，避免升级后留下失效的
// ProxyCommand（旧 exe 改名或删除后会导致 ssh 直接失败）。
const sshManagedStartLegacy = "# >>> SelfVPN managed block (auto-generated) >>>"
const sshManagedEndLegacy = "# <<< SelfVPN managed block (auto-generated) <<<"

type sshBlock struct {
	aliases []string
	options []string
}

func sshConfigPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".ssh", "config"), nil
}

func parseSSHConfig(text string) []sshBlock {
	var blocks []sshBlock
	var cur *sshBlock
	for _, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(line)
		lower := strings.ToLower(trimmed)
		if strings.HasPrefix(lower, "host ") || strings.HasPrefix(lower, "host\t") {
			if cur != nil {
				blocks = append(blocks, *cur)
			}
			fields := strings.Fields(trimmed)
			cur = &sshBlock{}
			if len(fields) > 1 {
				cur.aliases = fields[1:]
			}
			continue
		}
		if cur != nil && trimmed != "" && !strings.HasPrefix(trimmed, "#") {
			cur.options = append(cur.options, trimmed)
		}
	}
	if cur != nil {
		blocks = append(blocks, *cur)
	}
	return blocks
}

func isPrivateIPv4(host string) bool {
	ip := net.ParseIP(strings.TrimSpace(host))
	if ip == nil || ip.To4() == nil {
		return false
	}
	ip4 := ip.To4()
	return ip4[0] == 10 ||
		(ip4[0] == 172 && ip4[1] >= 16 && ip4[1] <= 31) ||
		(ip4[0] == 192 && ip4[1] == 168) ||
		(ip4[0] == 169 && ip4[1] == 254)
}

// installSSHConfig 在 ~/.ssh/config 顶部写入一个由 OneForLink 维护的 Host 块，
// 让其中列出的内网主机通过 OneForLink 的本地 SOCKS5 代理建立 SSH 连接。
// 这样用户原来的 HostName / Port / User 配置全部保持不变。
func installSSHConfig() (string, error) {
	path, err := sshConfigPath()
	if err != nil {
		return "", err
	}
	if _, err := os.Stat(path); os.IsNotExist(err) {
		return "", fmt.Errorf("未找到 %s，请先创建 SSH 配置", path)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	text := string(raw)

	// 去掉新旧版本的托管块
	text = stripSSHManagedBlock(text, sshManagedStart, sshManagedEnd)
	text = stripSSHManagedBlock(text, sshManagedStartLegacy, sshManagedEndLegacy)

	var aliases []string
	seen := map[string]bool{}
	for _, b := range parseSSHConfig(text) {
		if len(b.aliases) == 0 {
			continue
		}
		if strings.Contains(strings.Join(b.aliases, " "), "*") || strings.Contains(strings.Join(b.aliases, " "), "?") {
			continue
		}
		hostName := ""
		hasProxy := false
		for _, opt := range b.options {
			fields := strings.Fields(opt)
			if len(fields) < 2 {
				continue
			}
			switch strings.ToLower(fields[0]) {
			case "hostname":
				hostName = fields[1]
			case "proxycommand":
				hasProxy = true
			}
		}
		if hasProxy || hostName == "" || !isPrivateIPv4(hostName) {
			continue
		}
		for _, a := range b.aliases {
			if !seen[a] {
				seen[a] = true
				aliases = append(aliases, a)
			}
		}
	}
	if len(aliases) == 0 {
		return "", fmt.Errorf("在 SSH 配置中没有找到内网 IP 主机（10/8、172.16/12、192.168/16）")
	}

	exe := exePath()
	var block strings.Builder
	block.WriteString(sshManagedStart + "\n")
	block.WriteString("# 本段由 OneForLink 自动维护；删除本段即可恢复原配置。\n")
	block.WriteString("Host " + strings.Join(aliases, " ") + "\n")
	block.WriteString("    ProxyCommand \"" + exe + "\" --proxy-command %h %p\n")
	// aTrust 会清理长时间空闲的 TCP 流；SSH 自己发 keepalive 可以避免
	// “连上几分钟后无响应/断开”。这些值写在托管块里，优先于后面的同名配置。
	block.WriteString("    ServerAliveInterval 30\n")
	block.WriteString("    ServerAliveCountMax 6\n")
	block.WriteString("    TCPKeepAlive yes\n")
	block.WriteString(sshManagedEnd + "\n\n")

	newText := block.String() + text
	backup := path + ".oneforlink.bak"
	if _, err := os.Stat(backup); os.IsNotExist(err) {
		_ = os.WriteFile(backup, raw, 0o600)
	}
	tmp := path + ".oneforlink.tmp"
	if err := os.WriteFile(tmp, []byte(newText), 0o600); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, path); err != nil {
		return "", err
	}
	return fmt.Sprintf("已写入 %s（备份：%s），共 %d 个内网 SSH 主机", path, backup, len(aliases)), nil
}

func stripSSHManagedBlock(text, startMark, endMark string) string {
	for {
		start := strings.Index(text, startMark)
		if start < 0 {
			return text
		}
		endRel := strings.Index(text[start:], endMark)
		if endRel < 0 {
			return text
		}
		end := start + endRel + len(endMark)
		// 连同块后的一个换行一起移除
		if end < len(text) && text[end] == '\r' {
			end++
		}
		if end < len(text) && text[end] == '\n' {
			end++
		}
		text = text[:start] + text[end:]
	}
}

func removeSSHConfig() (string, error) {
	path, err := sshConfigPath()
	if err != nil {
		return "", err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	text := string(raw)
	found := strings.Contains(text, sshManagedStart) || strings.Contains(text, sshManagedStartLegacy)
	if !found {
		return "没有发现 OneForLink 托管块", nil
	}
	text = stripSSHManagedBlock(text, sshManagedStart, sshManagedEnd)
	text = stripSSHManagedBlock(text, sshManagedStartLegacy, sshManagedEndLegacy)
	if strings.Contains(text, sshManagedStart) || strings.Contains(text, sshManagedStartLegacy) {
		return "", fmt.Errorf("托管块格式损坏，请手工检查 %s", path)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		return "", err
	}
	return "已移除 OneForLink 托管块", nil
}
