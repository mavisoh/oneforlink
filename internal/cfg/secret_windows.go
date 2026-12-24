package cfg

import (
	"encoding/base64"
	"fmt"
	"strings"
	"syscall"
	"unsafe"
)

const secretPrefix = "dpapi:"

var (
	modCrypt32  = syscall.NewLazyDLL("crypt32.dll")
	modKernel32 = syscall.NewLazyDLL("kernel32.dll")
	procProtect = modCrypt32.NewProc("CryptProtectData")
	procUnprod  = modCrypt32.NewProc("CryptUnprotectData")
	procFreeHL  = modKernel32.NewProc("LocalFree")
)

type dataBlob struct {
	cbData uint32
	pbData *byte
}

func newBlob(d []byte) *dataBlob {
	if len(d) == 0 {
		return &dataBlob{}
	}
	return &dataBlob{cbData: uint32(len(d)), pbData: &d[0]}
}

func (b *dataBlob) bytes() []byte {
	if b.pbData == nil || b.cbData == 0 {
		return nil
	}
	out := make([]byte, b.cbData)
	copy(out, unsafe.Slice(b.pbData, b.cbData))
	return out
}

func (b *dataBlob) free() {
	if b.pbData != nil {
		procFreeHL.Call(uintptr(unsafe.Pointer(b.pbData)))
	}
}

// ProtectSecret 使用当前用户的 DPAPI 密钥加密敏感字段，返回 dpapi:<base64>。
// 加密失败时返回错误，调用方必须放弃保存——绝不把明文落盘。
func ProtectSecret(plain string) (string, error) {
	if plain == "" || strings.HasPrefix(plain, secretPrefix) {
		return plain, nil
	}
	in := newBlob([]byte(plain))
	var out dataBlob
	r, _, errno := procProtect.Call(
		uintptr(unsafe.Pointer(in)), 0, 0, 0, 0, 0,
		uintptr(unsafe.Pointer(&out)),
	)
	if r == 0 {
		return "", fmt.Errorf("DPAPI 加密失败（%v），已拒绝明文保存", errno)
	}
	defer out.free()
	return secretPrefix + base64.StdEncoding.EncodeToString(out.bytes()), nil
}

// UnprotectSecret 解密 dpapi: 前缀的字段，失败时原样返回。
func UnprotectSecret(stored string) string {
	if !strings.HasPrefix(stored, secretPrefix) {
		return stored
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(stored, secretPrefix))
	if err != nil {
		return ""
	}
	in := newBlob(raw)
	var out dataBlob
	r, _, _ := procUnprod.Call(
		uintptr(unsafe.Pointer(in)), 0, 0, 0, 0, 0,
		uintptr(unsafe.Pointer(&out)),
	)
	if r == 0 {
		return ""
	}
	defer out.free()
	return string(out.bytes())
}
