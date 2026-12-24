//go:build windows
// +build windows

package edge

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// ICoreWebView2NavigationStartingEventArgs 对应 WebView2 SDK 中的同名接口。
// vtable 顺序：IUnknown, get_Uri, get_IsUserInitiated, get_IsRedirected,
// get_RequestHeaders, get_NavigationId, put_Cancel, get_Cancel
type _ICoreWebView2NavigationStartingEventArgsVtbl struct {
	_IUnknownVtbl
	GetUri             ComProc
	GetIsUserInitiated ComProc
	GetIsRedirected    ComProc
	GetRequestHeaders  ComProc
	GetNavigationId    ComProc
	PutCancel          ComProc
	GetCancel          ComProc
}

type ICoreWebView2NavigationStartingEventArgs struct {
	vtbl *_ICoreWebView2NavigationStartingEventArgsVtbl
}

func (i *ICoreWebView2NavigationStartingEventArgs) AddRef() uintptr {
	r, _, _ := i.vtbl.AddRef.Call()
	return r
}

func (i *ICoreWebView2NavigationStartingEventArgs) Release() uintptr {
	r, _, _ := i.vtbl.Release.Call()
	return r
}

func (i *ICoreWebView2NavigationStartingEventArgs) GetUri() string {
	var uri *uint16
	_, _, _ = i.vtbl.GetUri.Call(
		uintptr(unsafe.Pointer(i)),
		uintptr(unsafe.Pointer(&uri)),
	)
	if uri == nil {
		return ""
	}
	defer windows.CoTaskMemFree(unsafe.Pointer(uri))
	return windows.UTF16PtrToString(uri)
}

func (i *ICoreWebView2NavigationStartingEventArgs) PutCancel(cancel bool) {
	val := uintptr(0)
	if cancel {
		val = 1
	}
	_, _, _ = i.vtbl.PutCancel.Call(uintptr(unsafe.Pointer(i)), val)
}
