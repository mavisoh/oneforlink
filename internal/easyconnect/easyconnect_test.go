package easyconnect

import (
	"net"
	"testing"

	"github.com/oneforlink/oneforlink/internal/cfg"
)

func TestServerHostPort(t *testing.T) {
	cases := []struct {
		server string
		port   int
		want   string
	}{
		{"vpn.example.edu.cn", 443, "vpn.example.edu.cn:443"},
		{"https://vpn.example.edu.cn/", 443, "vpn.example.edu.cn:443"},
		{"vpn.example.edu.cn:8443", 443, "vpn.example.edu.cn:8443"},
		{"192.0.2.1", 0, "192.0.2.1:443"},
	}
	for _, tc := range cases {
		if got := serverHostPort(tc.server, tc.port); got != tc.want {
			t.Errorf("serverHostPort(%q, %d) = %q, want %q", tc.server, tc.port, got, tc.want)
		}
	}
}

func TestIPInRange(t *testing.T) {
	lo, hi := net.ParseIP("192.0.2.0"), net.ParseIP("192.0.2.255")
	if !ipInRange(net.ParseIP("192.0.2.10"), lo, hi) {
		t.Fatal("in-range address rejected")
	}
	if ipInRange(net.ParseIP("198.51.100.10"), lo, hi) {
		t.Fatal("out-of-range address accepted")
	}
}

func TestOwnsTargetConfiguredSubnets(t *testing.T) {
	store, err := cfg.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Update(func(c *cfg.Config) {
		c.EasyConnect.Enabled = true
		c.EasyConnect.Subnets = []string{"192.0.2.0/24"}
	}); err != nil {
		t.Fatal(err)
	}
	m := New(store, nil, nil, nil)
	if !m.OwnsTarget("192.0.2.10") {
		t.Fatal("configured subnet target not owned")
	}
	if m.OwnsTarget("198.51.100.10") {
		t.Fatal("outside target claimed")
	}
	if m.OwnsTarget("host.example.edu.cn") {
		t.Fatal("unknown hostname claimed before login resources arrive")
	}
}
