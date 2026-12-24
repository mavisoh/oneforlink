package winui

import (
	"errors"
	"runtime"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	user32   = windows.NewLazySystemDLL("user32.dll")
	shell32  = windows.NewLazySystemDLL("shell32.dll")
	dwmapi   = windows.NewLazySystemDLL("dwmapi.dll")
	kernel32 = windows.NewLazySystemDLL("kernel32.dll")

	pRegisterClassExW     = user32.NewProc("RegisterClassExW")
	pCreateWindowExW      = user32.NewProc("CreateWindowExW")
	pDefWindowProcW       = user32.NewProc("DefWindowProcW")
	pGetMessageW          = user32.NewProc("GetMessageW")
	pTranslateMessage     = user32.NewProc("TranslateMessage")
	pDispatchMessageW     = user32.NewProc("DispatchMessageW")
	pPostQuitMessage      = user32.NewProc("PostQuitMessage")
	pDestroyWindow        = user32.NewProc("DestroyWindow")
	pShowWindow           = user32.NewProc("ShowWindow")
	pIsWindowVisible      = user32.NewProc("IsWindowVisible")
	pUpdateWindow         = user32.NewProc("UpdateWindow")
	pSetWindowPos         = user32.NewProc("SetWindowPos")
	pGetClientRect        = user32.NewProc("GetClientRect")
	pSetWindowTextW       = user32.NewProc("SetWindowTextW")
	pSendMessageW         = user32.NewProc("SendMessageW")
	pPostMessageW         = user32.NewProc("PostMessageW")
	pSetForegroundWindow  = user32.NewProc("SetForegroundWindow")
	pGetSystemMetrics     = user32.NewProc("GetSystemMetrics")
	pCreatePopupMenu      = user32.NewProc("CreatePopupMenu")
	pAppendMenuW          = user32.NewProc("AppendMenuW")
	pTrackPopupMenu       = user32.NewProc("TrackPopupMenu")
	pDestroyMenu          = user32.NewProc("DestroyMenu")
	pGetCursorPos         = user32.NewProc("GetCursorPos")
	pSetProcessDpiAware   = user32.NewProc("SetProcessDpiAwarenessContext")
	pIsIconic             = user32.NewProc("IsIconic")
	pSetTimer             = user32.NewProc("SetTimer")
	pKillTimer            = user32.NewProc("KillTimer")
	pGetWindowLongPtrW    = user32.NewProc("GetWindowLongPtrW")
	pSetWindowLongPtrW    = user32.NewProc("SetWindowLongPtrW")
	pAdjustWindowRectEx   = user32.NewProc("AdjustWindowRectEx")
	pLoadCursorW          = user32.NewProc("LoadCursorW")
	pSystemParametersInfo = user32.NewProc("SystemParametersInfoW")
	pFindWindowW          = user32.NewProc("FindWindowW")
	pSetWindowIcon        = user32.NewProc("SetClassLongPtrW")

	pShellNotifyIconW         = shell32.NewProc("Shell_NotifyIconW")
	pCreateIconFromResourceEx = user32.NewProc("CreateIconFromResourceEx")

	pDwmSetWindowAttribute = dwmapi.NewProc("DwmSetWindowAttribute")

	pCreateMutexW     = kernel32.NewProc("CreateMutexW")
	pGetModuleHandleW = kernel32.NewProc("GetModuleHandleW")
	pCreateSolidBrush = lazyGDI("CreateSolidBrush")
)

func lazyGDI(name string) *windows.LazyProc {
	return windows.NewLazySystemDLL("gdi32.dll").NewProc(name)
}

const (
	WM_DESTROY       = 0x0002
	WM_CLOSE         = 0x0010
	WM_QUIT          = 0x0012
	WM_SIZE          = 0x0005
	WM_DPICHANGED    = 0x02E0
	WM_GETMINMAXINFO = 0x0024
	WM_NULL          = 0x0000
	WM_ERASEBKGND    = 0x0014
	WM_APP           = 0x8000

	WM_TRAYICON = WM_APP + 1
	WM_APPPOST  = WM_APP + 2
)

const (
	WS_OVERLAPPEDWINDOW = 0x00CF0000
	WS_OVERLAPPED       = 0x00000000
	WS_VISIBLE          = 0x10000000
	CW_USEDEFAULT       = 0x80000000
	SW_HIDE             = 0
	SW_SHOWNORMAL       = 1
	SW_RESTORE          = 9
	SW_SHOW             = 5

	SWP_NOSIZE       = 0x0001
	SWP_NOMOVE       = 0x0002
	SWP_NOZORDER     = 0x0004
	SWP_NOACTIVATE   = 0x0010
	SWP_FRAMECHANGED = 0x0020

	CS_HREDRAW = 0x0002
	CS_VREDRAW = 0x0001
	IDC_ARROW  = 32512

	SM_CXICON   = 11
	SM_CXSMICON = 49
	SM_CYSMICON = 50

	MF_STRING    = 0x00000000
	MF_SEPARATOR = 0x00000800
	MF_GRAYED    = 0x00000001
	MF_CHECKED   = 0x00000008

	TPM_RIGHTBUTTON = 0x0002
	TPM_RETURNCMD   = 0x0100

	NIM_ADD      = 0
	NIM_MODIFY   = 1
	NIM_DELETE   = 2
	NIF_MESSAGE  = 0x00000001
	NIF_ICON     = 0x00000002
	NIF_TIP      = 0x00000004
	NIF_INFO     = 0x00000010
	NIIF_INFO    = 0x00000001
	NIIF_WARNING = 0x00000003

	DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = ^uintptr(3) // (HANDLE)-4

	DWMWA_USE_IMMERSIVE_DARK_MODE  = 20
	DWMWA_WINDOW_CORNER_PREFERENCE = 33
	DWMWA_SYSTEMBACKDROP_TYPE      = 38
	DWMSBT_MAINWINDOW              = 2
	DWMWCP_ROUND                   = 2
)

type point struct{ X, Y int32 }
type rect struct{ Left, Top, Right, Bottom int32 }

type minMaxInfo struct {
	PtReserved     point
	PtMaxSize      point
	PtMaxPosition  point
	PtMinTrackSize point
	PtMaxTrackSize point
}

type msgStruct struct {
	Hwnd     uintptr
	Message  uint32
	WParam   uintptr
	LParam   uintptr
	Time     uint32
	Pt       point
	LPrivate uint32
}

type wndClassEx struct {
	CbSize        uint32
	Style         uint32
	LpfnWndProc   uintptr
	CbClsExtra    int32
	CbWndExtra    int32
	HInstance     windows.Handle
	HIcon         windows.Handle
	HCursor       windows.Handle
	HbrBackground windows.Handle
	LpszMenuName  *uint16
	LpszClassName *uint16
	HIconSm       windows.Handle
}

type notifyIconData struct {
	CbSize           uint32
	HWnd             uintptr
	UID              uint32
	UFlags           uint32
	UCallbackMessage uint32
	HIcon            uintptr
	SzTip            [128]uint16
	DwState          uint32
	DwStateMask      uint32
	SzInfo           [256]uint16
	UVersion         uint32
	SzInfoTitle      [64]uint16
	DwInfoFlags      uint32
	GuidItem         windows.GUID
	HBalloonIcon     uintptr
}

type MenuItem struct {
	ID      int
	Label   string
	Checked bool
	Enabled bool
	Sep     bool
}

type AppWindow struct {
	Hwnd uintptr

	// 回调（都在 UI 线程执行）
	OnResize   func(w, h int)
	OnClose    func() bool
	OnEscape   func()
	OnResume   func() // 系统从睡眠中唤醒
	OnDestroy  func()
	OnTrayIcon func(kind string)
	TrayMenu   func() []MenuItem
	OnTrayCmd  func(id int)
	OnWMApp    func()

	mu       sync.Mutex
	queue    []func()
	icon     uintptr
	smIcon   uintptr
	trayIcon uintptr
	trayOK   bool
	class    string
	dark     bool
	shown    bool
	minW     int
	minH     int
}

var (
	windowsMu  sync.RWMutex
	windowsMap = map[uintptr]*AppWindow{}
	wndProcFn  = windows.NewCallback(wndProc)
)

func registerWindow(w *AppWindow) {
	windowsMu.Lock()
	windowsMap[w.Hwnd] = w
	windowsMu.Unlock()
}

func lookupWindow(hwnd uintptr) *AppWindow {
	windowsMu.RLock()
	w := windowsMap[hwnd]
	windowsMu.RUnlock()
	return w
}

// EnableDPIAwareness 必须在创建窗口前调用。
func EnableDPIAwareness() {
	pSetProcessDpiAware.Call(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2)
}

// SingleInstance 创建命名互斥量，返回 false 表示已有实例在运行。
func SingleInstance(name string) (uintptr, bool) {
	p, _ := windows.UTF16PtrFromString(name)
	h, _, err := pCreateMutexW.Call(0, 0, uintptr(unsafe.Pointer(p)))
	if errors.Is(err, syscall.ERROR_ALREADY_EXISTS) {
		return h, false
	}
	return h, true
}

// FindByClass 找到已存在的主窗口。
func FindByClass(class string) uintptr {
	p, _ := windows.UTF16PtrFromString(class)
	h, _, _ := pFindWindowW.Call(uintptr(unsafe.Pointer(p)), 0)
	return h
}

// iCOIcon 从 ICO 数据中挑选不小于 want 的最小尺寸（没有则取最大），
// 并按 want×want 创建 HICON。窗口大图标、小图标和托盘图标各自取合适尺寸，
// 避免把 256px 图像硬塞给 16px 场景导致缩放发糊或被系统忽略。
func iCOIcon(data []byte, want int) uintptr {
	if len(data) < 22 {
		return 0
	}
	count := int(*(*uint16)(unsafe.Pointer(&data[4])))
	best, bestSize := -1, 0
	largest, largestSize := -1, 0
	for i := 0; i < count; i++ {
		off := 6 + i*16
		if off+16 > len(data) {
			break
		}
		sz := int(data[off])
		if sz == 0 {
			sz = 256
		}
		if sz > largestSize {
			largest, largestSize = i, sz
		}
		if sz >= want && (best < 0 || sz < bestSize) {
			best, bestSize = i, sz
		}
	}
	if best < 0 {
		best = largest
	}
	if best < 0 {
		return 0
	}
	off := 6 + best*16
	bytesInRes := int(*(*uint32)(unsafe.Pointer(&data[off+8])))
	imageOff := int(*(*uint32)(unsafe.Pointer(&data[off+12])))
	if imageOff+bytesInRes > len(data) {
		return 0
	}
	h, _, _ := pCreateIconFromResourceEx.Call(
		uintptr(unsafe.Pointer(&data[imageOff])),
		uintptr(bytesInRes),
		1, 0x00030000, uintptr(want), uintptr(want), 0,
	)
	return h
}

func systemMetric(idx, fallback int) int {
	if v, _, _ := pGetSystemMetrics.Call(uintptr(idx)); int(v) > 0 {
		return int(v)
	}
	return fallback
}

// NewAppWindow 创建主窗口（Win11 圆角 + 可选深色标题栏）。
func NewAppWindow(class, title string, width, height int, iconICO []byte) (*AppWindow, error) {
	hInstance, _, _ := pGetModuleHandleW.Call(0)

	w := &AppWindow{class: class, minW: 880, minH: 560}
	if len(iconICO) > 0 {
		w.icon = iCOIcon(iconICO, systemMetric(SM_CXICON, 32))
		w.smIcon = iCOIcon(iconICO, systemMetric(SM_CXSMICON, 16))
		if w.smIcon == 0 {
			w.smIcon = w.icon
		}
	}

	className, _ := windows.UTF16PtrFromString(class)
	cursor, _, _ := pLoadCursorW.Call(0, IDC_ARROW)

	wc := wndClassEx{
		CbSize:        uint32(unsafe.Sizeof(wndClassEx{})),
		Style:         CS_HREDRAW | CS_VREDRAW,
		LpfnWndProc:   wndProcFn,
		HInstance:     windows.Handle(hInstance),
		HIcon:         windows.Handle(w.icon),
		HCursor:       windows.Handle(cursor),
		LpszClassName: className,
		HIconSm:       windows.Handle(w.smIcon),
	}
	if r, _, _ := pRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc))); r == 0 {
		return nil, errors.New("RegisterClassExW 失败")
	}

	titlePtr, _ := windows.UTF16PtrFromString(title)
	style := uintptr(WS_OVERLAPPEDWINDOW | WS_VISIBLE)
	r := rect{0, 0, int32(width), int32(height)}
	pAdjustWindowRectEx.Call(uintptr(unsafe.Pointer(&r)), style, 0, 0)

	hwnd, _, err := pCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(className)),
		uintptr(unsafe.Pointer(titlePtr)),
		style,
		CW_USEDEFAULT, CW_USEDEFAULT,
		uintptr(r.Right-r.Left), uintptr(r.Bottom-r.Top),
		0, 0, hInstance, 0,
	)
	if hwnd == 0 {
		return nil, err
	}
	w.Hwnd = hwnd
	registerWindow(w)

	// Win11：圆角 + Mica + 深色标题栏
	corner := int32(DWMWCP_ROUND)
	pDwmSetWindowAttribute.Call(hwnd, DWMWA_WINDOW_CORNER_PREFERENCE, uintptr(unsafe.Pointer(&corner)), 4)

	w.applyBackdrop()
	w.addTray()

	pShowWindow.Call(hwnd, SW_SHOWNORMAL)
	pUpdateWindow.Call(hwnd)
	return w, nil
}

func (w *AppWindow) applyBackdrop() {
	if w.Hwnd == 0 {
		return
	}
	backdrop := int32(DWMSBT_MAINWINDOW)
	pDwmSetWindowAttribute.Call(w.Hwnd, DWMWA_SYSTEMBACKDROP_TYPE, uintptr(unsafe.Pointer(&backdrop)), 4)
	v := int32(0)
	if w.dark {
		v = 1
	}
	pDwmSetWindowAttribute.Call(w.Hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, uintptr(unsafe.Pointer(&v)), 4)
}

func (w *AppWindow) SetDarkMode(dark bool) {
	w.dark = dark
	w.applyBackdrop()
}

func (w *AppWindow) SetTitle(title string) {
	p, _ := windows.UTF16PtrFromString(title)
	pSetWindowTextW.Call(w.Hwnd, uintptr(unsafe.Pointer(p)))
}

func (w *AppWindow) ClientSize() (int, int) {
	var r rect
	pGetClientRect.Call(w.Hwnd, uintptr(unsafe.Pointer(&r)))
	return int(r.Right - r.Left), int(r.Bottom - r.Top)
}

func (w *AppWindow) Visible() bool {
	r, _, _ := pIsWindowVisible.Call(w.Hwnd)
	return r != 0
}

func (w *AppWindow) Show() {
	pShowWindow.Call(w.Hwnd, SW_SHOW)
	pSetForegroundWindow.Call(w.Hwnd)
	w.shown = true
}

func (w *AppWindow) Hide() {
	pShowWindow.Call(w.Hwnd, SW_HIDE)
	w.shown = false
}

// Minimize 最小化到任务栏（没有托盘图标时使用）。
func (w *AppWindow) Minimize() {
	pShowWindow.Call(w.Hwnd, 6) // SW_MINIMIZE
}

func (w *AppWindow) Restore() {
	if r, _, _ := pIsIconic.Call(w.Hwnd); r != 0 {
		pShowWindow.Call(w.Hwnd, SW_RESTORE)
	}
	pShowWindow.Call(w.Hwnd, SW_SHOW)
	pSetForegroundWindow.Call(w.Hwnd)
	w.shown = true
}

// Post 把函数投递到 UI 线程执行。
func (w *AppWindow) Post(f func()) {
	w.mu.Lock()
	w.queue = append(w.queue, f)
	w.mu.Unlock()
	pPostMessageW.Call(w.Hwnd, WM_APPPOST, 0, 0)
}

func (w *AppWindow) drain() {
	w.mu.Lock()
	q := w.queue
	w.queue = nil
	w.mu.Unlock()
	for _, f := range q {
		f()
	}
}

func (w *AppWindow) addTray() {
	nid := notifyIconData{
		HWnd:             w.Hwnd,
		UID:              1,
		UFlags:           NIF_MESSAGE | NIF_ICON | NIF_TIP,
		UCallbackMessage: WM_TRAYICON,
		HIcon:            w.trayIcon,
	}
	if w.trayIcon == 0 {
		nid.HIcon = w.smIcon
	}
	nid.CbSize = uint32(unsafe.Sizeof(nid))
	copy(nid.SzTip[:], windows.StringToUTF16("OneForLink"))
	if r, _, _ := pShellNotifyIconW.Call(NIM_ADD, uintptr(unsafe.Pointer(&nid))); r != 0 {
		w.trayOK = true
	}
}

// TrayAvailable 返回托盘图标是否创建成功。
func (w *AppWindow) TrayAvailable() bool { return w.trayOK }

func (w *AppWindow) SetTrayTip(tip string) {
	nid := notifyIconData{
		HWnd:   w.Hwnd,
		UID:    1,
		UFlags: NIF_TIP,
	}
	nid.CbSize = uint32(unsafe.Sizeof(nid))
	copy(nid.SzTip[:], windows.StringToUTF16(tip))
	pShellNotifyIconW.Call(NIM_MODIFY, uintptr(unsafe.Pointer(&nid)))
}

func (w *AppWindow) Balloon(title, text string, warning bool) {
	nid := notifyIconData{
		HWnd:   w.Hwnd,
		UID:    1,
		UFlags: NIF_INFO,
	}
	nid.CbSize = uint32(unsafe.Sizeof(nid))
	// 留出结尾的 0，过长的内容截断。
	copy(nid.SzInfoTitle[:len(nid.SzInfoTitle)-1], windows.StringToUTF16(title))
	copy(nid.SzInfo[:len(nid.SzInfo)-1], windows.StringToUTF16(text))
	nid.DwInfoFlags = NIIF_INFO
	if warning {
		nid.DwInfoFlags = NIIF_WARNING
	}
	pShellNotifyIconW.Call(NIM_MODIFY, uintptr(unsafe.Pointer(&nid)))
}

func (w *AppWindow) removeTray() {
	nid := notifyIconData{HWnd: w.Hwnd, UID: 1}
	nid.CbSize = uint32(unsafe.Sizeof(nid))
	pShellNotifyIconW.Call(NIM_DELETE, uintptr(unsafe.Pointer(&nid)))
}

func (w *AppWindow) showTrayMenu() {
	if w.TrayMenu == nil {
		return
	}
	menu, _, _ := pCreatePopupMenu.Call()
	if menu == 0 {
		return
	}
	defer pDestroyMenu.Call(menu)
	for _, item := range w.TrayMenu() {
		if item.Sep {
			pAppendMenuW.Call(menu, MF_SEPARATOR, 0, 0)
			continue
		}
		flags := uintptr(MF_STRING)
		if item.Checked {
			flags |= MF_CHECKED
		}
		if !item.Enabled {
			flags |= MF_GRAYED
		}
		label, _ := windows.UTF16PtrFromString(item.Label)
		pAppendMenuW.Call(menu, flags, uintptr(item.ID), uintptr(unsafe.Pointer(label)))
	}
	var pt point
	pGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	pSetForegroundWindow.Call(w.Hwnd)
	cmd, _, _ := pTrackPopupMenu.Call(menu, TPM_RIGHTBUTTON|TPM_RETURNCMD, uintptr(pt.X), uintptr(pt.Y), 0, w.Hwnd, 0)
	pPostMessageW.Call(w.Hwnd, WM_NULL, 0, 0)
	if cmd != 0 && w.OnTrayCmd != nil {
		w.OnTrayCmd(int(cmd))
	}
}

func (w *AppWindow) MessageLoop() {
	var m msgStruct
	for {
		r, _, _ := pGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(r) <= 0 {
			return
		}
		// 线程消息（hwnd == 0）不会被 DispatchMessage 派发，需要单独处理。
		if m.Hwnd == 0 && m.Message == WM_APP {
			if w.OnWMApp != nil {
				w.OnWMApp()
			}
			continue
		}
		pTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		pDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
}

func (w *AppWindow) Destroy() {
	pDestroyWindow.Call(w.Hwnd)
}

func wndProc(hwnd, msg, wp, lp uintptr) uintptr {
	w := lookupWindow(hwnd)
	switch msg {
	case WM_SIZE:
		if w != nil && w.OnResize != nil {
			w.OnResize(int(lp&0xFFFF), int((lp>>16)&0xFFFF))
		}
		return 0
	case WM_APP:
		if w != nil && w.OnWMApp != nil {
			w.OnWMApp()
		}
		return 0
	case WM_APPPOST:
		if w != nil {
			w.drain()
		}
		return 0
	case 0x0100: // WM_KEYDOWN：焦点不在网页里时由窗口自己处理 Esc
		if wp == 0x1B && w != nil && w.OnEscape != nil {
			w.OnEscape()
			return 0
		}
	case 0x0218: // WM_POWERBROADCAST
		if wp == 0x12 && w != nil && w.OnResume != nil { // PBT_APMRESUMEAUTOMATIC
			w.OnResume()
		}
		return 1
	case WM_DPICHANGED:
		if w != nil {
			r := (*rect)(unsafe.Pointer(lp))
			pSetWindowPos.Call(hwnd, 0, uintptr(r.Left), uintptr(r.Top),
				uintptr(r.Right-r.Left), uintptr(r.Bottom-r.Top), 0)
			if w.OnResize != nil {
				cw, ch := w.ClientSize()
				w.OnResize(cw, ch)
			}
		}
		return 0
	case WM_GETMINMAXINFO:
		if w != nil {
			info := (*minMaxInfo)(unsafe.Pointer(lp))
			info.PtMinTrackSize = point{X: int32(w.minW), Y: int32(w.minH)}
		}
		return 0
	case WM_TRAYICON:
		if w != nil {
			switch lp {
			case 0x0202, 0x0405: // WM_LBUTTONUP，或点击了通知（NIN_BALLOONUSERCLICK）
				if w.OnTrayIcon != nil {
					w.OnTrayIcon("left")
				}
			case 0x0205: // WM_RBUTTONUP
				w.showTrayMenu()
			}
		}
		return 0
	case WM_CLOSE:
		if w != nil && w.OnClose != nil {
			if w.OnClose() {
				pDestroyWindow.Call(hwnd)
			}
			return 0
		}
		pDestroyWindow.Call(hwnd)
		return 0
	case WM_DESTROY:
		if w != nil {
			w.removeTray()
			windowsMu.Lock()
			delete(windowsMap, hwnd)
			windowsMu.Unlock()
			if w.OnDestroy != nil {
				w.OnDestroy()
			}
		}
		pPostQuitMessage.Call(0)
		return 0
	}
	r, _, _ := pDefWindowProcW.Call(hwnd, msg, wp, lp)
	return r
}

func init() {
	runtime.LockOSThread()
}

// MessageBox 显示系统消息框。
func MessageBox(title, text string) {
	t, _ := windows.UTF16PtrFromString(title)
	m, _ := windows.UTF16PtrFromString(text)
	pMessageBoxW.Call(0, uintptr(unsafe.Pointer(m)), uintptr(unsafe.Pointer(t)), 0x00000040)
}

// ForceShow 把已有窗口还原并置前（用于单实例唤醒）。
func ForceShow(hwnd uintptr) {
	pShowWindow.Call(hwnd, SW_RESTORE)
	pSetForegroundWindow.Call(hwnd)
}

var pMessageBoxW = user32.NewProc("MessageBoxW")
