package univpn

import (
	"context"
	"net"
	"testing"
)

func TestIsFakeIP(t *testing.T) {
	cases := []struct {
		ip   string
		want bool
	}{
		{"198.18.0.1", true},
		{"198.19.1.61", true},
		{"198.19.255.254", true},
		{"198.20.0.1", false},
		{"223.166.199.12", false},
		{"20.0.0.8", false},
		{"::1", false},
	}
	for _, tc := range cases {
		if got := isFakeIP(net.ParseIP(tc.ip)); got != tc.want {
			t.Errorf("isFakeIP(%s) = %v, want %v", tc.ip, got, tc.want)
		}
	}
}

func TestResolveGatewayLiteral(t *testing.T) {
	// Literal addresses must not trigger DNS or HTTPS DNS lookups.
	got, err := resolveGateway(context.Background(), "223.166.199.12", func(string, string, ...any) {})
	if err != nil {
		t.Fatal(err)
	}
	if got != "223.166.199.12" {
		t.Fatalf("resolveGateway = %q, want 223.166.199.12", got)
	}
}
