//go:build !windows

package cfg

import (
	"errors"
	"strings"
)

const secretPrefix = "dpapi:"

// ProtectSecret 在非 Windows 平台没有 DPAPI 可用：拒绝保存明文密码。
// OneForLink 的正式构建目标是 Windows；此文件只为让配置包能在其它
// 平台编译/测试。
func ProtectSecret(plain string) (string, error) {
	if plain == "" || strings.HasPrefix(plain, secretPrefix) {
		return plain, nil
	}
	return "", errors.New("DPAPI 仅在 Windows 上可用，已拒绝明文保存密码")
}

// UnprotectSecret 在非 Windows 平台无法解密 dpapi: 密文，返回空。
func UnprotectSecret(stored string) string {
	if strings.HasPrefix(stored, secretPrefix) {
		return ""
	}
	return stored
}
