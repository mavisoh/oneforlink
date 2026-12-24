package underlay

import (
	"net"
	"os"
	"testing"
)

func TestMain(m *testing.M) {
	// The dialer tests use placeholder hostnames; keep them off the network.
	realAddressResolution = false
	os.Exit(m.Run())
}

func TestIsFakeIP(t *testing.T) {
	cases := map[string]bool{
		"198.18.0.1":     true,
		"198.19.4.93":    true,
		"198.20.0.1":     false,
		"223.166.199.12": false,
		"10.0.0.1":       false,
		"::1":            false,
	}
	for ip, want := range cases {
		if got := IsFakeIP(net.ParseIP(ip)); got != want {
			t.Errorf("IsFakeIP(%s) = %v, want %v", ip, got, want)
		}
	}
}

func TestResolveRealAddressKeepsLiteralIP(t *testing.T) {
	realAddressResolution = true
	defer func() { realAddressResolution = false }()
	d := &Dialer{}
	for _, addr := range []string{"1.2.3.4:443", "[2001:db8::1]:443"} {
		if got := d.resolveRealAddress(t.Context(), addr, ""); got != addr {
			t.Errorf("resolveRealAddress(%q) = %q, want unchanged", addr, got)
		}
	}
}
