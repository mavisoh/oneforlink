package univpn

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/oneforlink/oneforlink/internal/cfg"
)

// TestNativeConnect is opt-in because it contacts the real gateway and needs
// the account's UniVPN password. It never stores the password in the repo.
//
//	SELFVPN_UNIVPN_NATIVE=1 SELFVPN_UNIVPN_PASSWORD=... go test ./internal/univpn -run TestNativeConnect -count=1 -v
func TestNativeConnect(t *testing.T) {
	if os.Getenv("SELFVPN_UNIVPN_NATIVE") == "" {
		t.Skip("set SELFVPN_UNIVPN_NATIVE=1 and SELFVPN_UNIVPN_PASSWORD=...")
	}
	store, err := cfg.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Update(func(c *cfg.Config) {
		c.UniVPN.Enabled = true
		c.UniVPN.Password = os.Getenv("SELFVPN_UNIVPN_PASSWORD")
	}); err != nil {
		t.Fatal(err)
	}
	m := New(store, func(st Status) {
		t.Logf("status: %s %s ip=%s err=%s", st.State, st.Message, st.VirtualIP, st.Error)
	}, func(level, text string) {
		t.Logf("log %s: %s", level, text)
	})
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	if err := m.Connect(ctx); err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer func() { _ = m.Disconnect(context.Background()) }()
	st := m.Status()
	if !st.Connected {
		t.Fatalf("not connected: %+v", st)
	}
	if st.VirtualIP == "" || st.VirtualIP == "0.0.0.0" {
		t.Fatalf("bad virtual IP: %+v", st)
	}
	t.Logf("connected: %+v", st)
}

// TestNativeHandshakeWrongPassword proves the L2TP control channel, LCP
// negotiation and CHAP-MD5 packet encoding reach the gateway by expecting a
// clean CHAP failure. It does not authenticate a session.
func TestNativeHandshakeWrongPassword(t *testing.T) {
	if os.Getenv("SELFVPN_UNIVPN_WRONG_PASS") == "" {
		t.Skip("set SELFVPN_UNIVPN_WRONG_PASS=1")
	}
	store, err := cfg.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Update(func(c *cfg.Config) {
		c.UniVPN.Enabled = true
		c.UniVPN.Password = "not-the-real-password"
	}); err != nil {
		t.Fatal(err)
	}
	m := New(store, nil, func(level, text string) {
		t.Logf("log %s: %s", level, text)
	})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	err = m.Connect(ctx)
	if err == nil {
		_ = m.Disconnect(context.Background())
		t.Fatal("unexpected success with a wrong password")
	}
	t.Logf("expected failure: %v", err)
	if !strings.Contains(err.Error(), "CHAP") {
		t.Fatalf("expected a CHAP failure, got: %v", err)
	}
}
