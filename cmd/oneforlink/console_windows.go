package main

import (
	"os"

	zlog "github.com/mythologyli/zju-connect/log"
	"golang.org/x/sys/windows"
)

var (
	kernel32          = windows.NewLazySystemDLL("kernel32.dll")
	procAttachConsole = kernel32.NewProc("AttachConsole")
	procAllocConsole  = kernel32.NewProc("AllocConsole")
)

func stdFileType(f *os.File) uint32 {
	if f == nil {
		return windows.FILE_TYPE_UNKNOWN
	}
	t, err := windows.GetFileType(windows.Handle(f.Fd()))
	if err != nil {
		return windows.FILE_TYPE_UNKNOWN
	}
	return t
}

// ensureConsole 让以 -H windowsgui 构建的程序在命令行模式下仍能读写控制台。
// 由 ssh 调用的 --proxy-command 不会走到这里；即使走到，只要 stdio 是管道
// 也会原样保留，不会被 CONIN$/CONOUT$ 替换。
func ensureConsole() {
	outType := stdFileType(os.Stdout)
	inType := stdFileType(os.Stdin)
	needOut := outType == windows.FILE_TYPE_CHAR || outType == windows.FILE_TYPE_UNKNOWN
	needIn := inType == windows.FILE_TYPE_CHAR || inType == windows.FILE_TYPE_UNKNOWN
	if !needOut && !needIn {
		return // stdout/stdin 都已重定向到管道或文件，保持原样
	}

	attached := false
	if r, _, _ := procAttachConsole.Call(^uintptr(0)); r != 0 { // ATTACH_PARENT_PROCESS
		attached = true
	}
	if !attached {
		if r, _, _ := procAllocConsole.Call(); r == 0 {
			return
		}
	}
	if needOut {
		if f, err := os.OpenFile("CONOUT$", os.O_WRONLY, 0); err == nil {
			os.Stdout = f
			os.Stderr = f
			zlog.SetOutput(f)
		}
	}
	if needIn {
		if f, err := os.OpenFile("CONIN$", os.O_RDONLY, 0); err == nil {
			os.Stdin = f
		}
	}
}

// wantsCLIConsole 判断这次启动是否是命令行用法（不是 GUI，也不是
// SSH ProxyCommand）。proxy-command 必须保持 ssh 传入的管道。
func wantsCLIConsole() bool {
	for _, a := range os.Args[1:] {
		if a == "--proxy-command" || a == "-proxy-command" {
			return false
		}
	}
	for _, a := range os.Args[1:] {
		switch a {
		case "--cli", "-cli",
			"--auth-info", "-auth-info",
			"--ssh-fix", "-ssh-fix",
			"--ssh-remove", "-ssh-remove",
			"--help", "-help", "--h", "-h":
			return true
		}
	}
	return false
}
