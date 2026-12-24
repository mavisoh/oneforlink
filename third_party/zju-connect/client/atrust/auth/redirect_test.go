package auth

import (
	"errors"
	"net/url"
	"testing"
)

func TestParsePortalTicketFromRedirect(t *testing.T) {
	data := url.QueryEscape(`{"ticket":"tk-1"}`)
	cases := []struct {
		name, location, base string
		ok                   bool
	}{
		{"same host", "https://vpn.example.com/portal/shortcut.html?data=" + data, "vpn.example.com", true},
		{"explicit default port", "https://vpn.example.com:443/portal/shortcut.html?data=" + data, "vpn.example.com", true},
		{"default port in base", "https://vpn.example.com/portal/shortcut.html?data=" + data, "vpn.example.com:443", true},
		{"other port", "https://vpn.example.com:8443/portal/shortcut.html?data=" + data, "vpn.example.com", false},
		{"other host", "https://evil.example.com/portal/shortcut.html?data=" + data, "vpn.example.com", false},
		{"userinfo trick", "https://vpn.example.com@evil.example.com/portal/shortcut.html?data=" + data, "vpn.example.com", false},
	}
	for _, tc := range cases {
		got, err := parsePortalTicketFromRedirect(tc.location, tc.base)
		if tc.ok != (err == nil) || (tc.ok && got != "tk-1") {
			t.Errorf("%s: got %q, %v", tc.name, got, err)
		}
	}
}

func TestParsePortalRedirectReportsPortalError(t *testing.T) {
	info := url.QueryEscape(`{"errorCode":75500000,"errorMessage":"已达到用户并发数上限","errorTitle":"认证失败"}`)
	_, err := parsePortalTicketFromRedirect("https://vpn.example.com:443/portal/shortcut.html?type=common_error&err_info="+info, "vpn.example.com")
	var pe *PortalError
	if !errors.As(err, &pe) || pe.Code != 75500000 || pe.Message != "已达到用户并发数上限" {
		t.Fatalf("err = %v, want portal error", err)
	}
}
