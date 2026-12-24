package vpn

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"testing"
	"time"

	"github.com/mythologyli/zju-connect/client/atrust/auth"

	"github.com/oneforlink/oneforlink/internal/cfg"
)

func TestSessionInvalidClassification(t *testing.T) {
	cases := []struct {
		err  error
		want bool
	}{
		{nil, false},
		{errors.New("tcp tunnel authentication failed (code 10000004): invalid SID"), true},
		{errors.New("authConfig code 75500002"), true},
		{errors.New("authConfig code 75500001"), true},
		{auth.ErrSessionInvalid, true},
		{errors.New("context deadline exceeded"), false},
	}
	for _, tc := range cases {
		if got := isSessionInvalid(tc.err); got != tc.want {
			t.Errorf("isSessionInvalid(%v) = %v, want %v", tc.err, got, tc.want)
		}
	}
}

func TestAccountOnlineClassification(t *testing.T) {
	cases := []struct {
		text string
		want bool
	}{
		{"sessionIdExchange failed with code 75500006: account online", true},
		{"登录失败：账号已在线", true},
		{"the account is still online, retry later", true},
		{"password authentication failed with code 75500000", false},
	}
	for _, tc := range cases {
		if got := isAccountOnline(errors.New(tc.text)); got != tc.want {
			t.Errorf("isAccountOnline(%q) = %v, want %v", tc.text, got, tc.want)
		}
	}
}

func TestHostPortAndTicket(t *testing.T) {
	c := cfg.Default()
	c.Server.Address = "vpn.example.edu.cn"
	if got := hostPort(*c); got != "vpn.example.edu.cn" {
		t.Fatalf("hostPort default = %q", got)
	}
	c.Server.Port = 8443
	if got := hostPort(*c); got != "vpn.example.edu.cn:8443" {
		t.Fatalf("hostPort 8443 = %q", got)
	}
	if got := extractTicket("https://vpn.example.edu.cn/passport/v1/auth/cas?sfDomain=x&ticket=ST-1"); got != "ST-1" {
		t.Fatalf("extractTicket = %q", got)
	}
	if got := extractTicket("not a url"); got != "" {
		t.Fatalf("extractTicket invalid = %q", got)
	}
}

func TestSessionStoreKeepsTicketAcrossLoginClears(t *testing.T) {
	s := newSessionStore(t.TempDir())
	sf := &sessionFile{
		DeviceID:  "device-1",
		Username:  "student001",
		SID:       "sid-1",
		SIDTicket: "ticket-1",
		SignKey:   "sign-1",
		Cookies:   []auth.Cookie{{Host: "vpn.example.edu.cn", Scheme: "https", Name: "sid", Value: "sid-1"}},
		MACs:      []string{"AA:BB:CC:DD:EE:FF"},
		Resource:  json.RawMessage(`{"code":0}`),
	}
	if err := s.save(sf); err != nil {
		t.Fatal(err)
	}

	s.clearLoginState()
	got, err := s.load()
	if err != nil {
		t.Fatal(err)
	}
	if got.SID != "" || len(got.Cookies) != 0 || len(got.Resource) != 0 {
		t.Fatalf("login state was not cleared: %+v", got)
	}
	if got.SIDTicket != "ticket-1" || got.DeviceID != "device-1" || got.SignKey != "sign-1" {
		t.Fatalf("identity/ticket was lost: %+v", got)
	}

	s.clearTicket()
	got, _ = s.load()
	if got.SIDTicket != "" {
		t.Fatalf("ticket was not cleared: %+v", got)
	}

	if err := s.save(sf); err != nil {
		t.Fatal(err)
	}
	s.clear()
	got, err = s.load()
	if err != nil {
		t.Fatal(err)
	}
	if got.DeviceID != "device-1" || got.Username != "" || got.SID != "" || got.SIDTicket != "" {
		t.Fatalf("clear kept the wrong fields: %+v", got)
	}
}

func TestPortalUnavailableClassification(t *testing.T) {
	cases := []struct {
		err  error
		want bool
	}{
		{nil, false},
		{errors.New("authConfig HTTP 503"), true},
		{errors.New("sessionIdExchange HTTP 502"), true},
		{&url.Error{Op: "Get", URL: "https://x/authConfig", Err: context.DeadlineExceeded}, true},
		{fmt.Errorf("Post: %w", io.EOF), true},
		{context.Canceled, false},
		{errors.New("authConfig HTTP 403"), false},
		{errors.New("authConfig code 75500002"), false},
		{errors.New("用户名或密码错误"), false},
	}
	for _, tc := range cases {
		if got := isPortalUnavailable(tc.err); got != tc.want {
			t.Errorf("isPortalUnavailable(%v) = %v, want %v", tc.err, got, tc.want)
		}
	}
}

func TestPortalFullClassification(t *testing.T) {
	full := loginAttemptError{fmt.Errorf("登录失败：%w", &auth.PortalError{Code: 75500000, Message: "已达到用户并发数上限"})}
	if !isPortalFull(full) {
		t.Error("wrapped concurrency error not recognised")
	}
	if isPortalFull(&auth.PortalError{Code: 75500000, Message: "票据无效"}) || isPortalFull(nil) {
		t.Error("unrelated error treated as full")
	}
}

func TestWaitForPortalSchedulesRetry(t *testing.T) {
	store, err := cfg.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	events := make(chan Status, 16)
	e := New(store, t.TempDir(), func(ev Event) {
		if ev.Kind == "status" {
			events <- ev.Status
		}
	}, nil)

	// 默认配置：进入等待并给出重试时间，取消后立即退出。
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan bool, 1)
	go func() { done <- e.waitForPortal(ctx, "满员") }()
	st := <-events
	if st.State != StateError || st.Message != "满员" || st.RetryAt == nil {
		t.Fatalf("waiting status = %+v", st)
	}
	if d := time.Until(*st.RetryAt); d < 4*time.Minute || d > 5*time.Minute {
		t.Errorf("retry in %v, want about 5m", d)
	}
	cancel()
	select {
	case ok := <-done:
		if ok {
			t.Error("canceled wait reported success")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("wait did not stop after cancel")
	}

	// 间隔为 0：不重试，直接停在失败状态。
	if _, err := store.Update(func(c *cfg.Config) { c.Behavior.RetryMinutes = 0 }); err != nil {
		t.Fatal(err)
	}
	if e.waitForPortal(context.Background(), "满员") {
		t.Error("disabled retry reported success")
	}
	if st := <-events; st.State != StateError || st.RetryAt != nil {
		t.Errorf("disabled status = %+v", st)
	}
}
