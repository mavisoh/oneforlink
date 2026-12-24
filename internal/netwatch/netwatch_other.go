//go:build !windows

package netwatch

// Start 在其它平台上不做任何事：始终视为在线。
func Start(func(level, text string)) error { return nil }
