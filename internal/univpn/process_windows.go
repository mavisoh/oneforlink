//go:build windows

package univpn

import (
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// officialClientRunning reports whether the vendor UI or its privileged
// service is alive. It is advisory only: the native client never controls
// those processes, but the gateway may allow only one session per account.
func officialClientRunning() bool {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(snap)
	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	for err = windows.Process32First(snap, &pe); err == nil; err = windows.Process32Next(snap, &pe) {
		name := strings.ToLower(windows.UTF16ToString(pe.ExeFile[:]))
		if name == "univpn.exe" || name == "univpncs.exe" {
			return true
		}
	}
	return false
}
