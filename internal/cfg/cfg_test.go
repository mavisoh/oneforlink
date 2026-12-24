package cfg

import "testing"

func TestDefaultIsEmpty(t *testing.T) {
	c := Default()
	if c.Server.Address != "" || c.Auth.Username != "" || c.Auth.Password != "" {
		t.Fatalf("default aTrust config is not empty: %+v", c.Server)
	}
	if len(c.Forwards) != 0 || len(c.Keepalive.Targets) != 0 {
		t.Fatal("default config must not preset forwards or keepalive targets")
	}
	if c.UniVPN.Enabled || c.UniVPN.Server != "" || c.UniVPN.Username != "" || len(c.UniVPN.Subnets) != 0 {
		t.Fatal("default UniVPN config is not empty")
	}
	if c.EasyConnect.Enabled || c.EasyConnect.Server != "" || c.EasyConnect.Username != "" || len(c.EasyConnect.Subnets) != 0 {
		t.Fatal("default EasyConnect config is not empty")
	}
	if len(c.Auth.SSOHosts) != 0 || c.Auth.CASLoginURL != "" {
		t.Fatal("default SSO config is not empty")
	}
}

func TestEffectiveCASLoginURL(t *testing.T) {
	cases := []struct {
		server, casURL, want string
	}{
		{"vpn.example.edu.cn", "", "https://sso.example.edu.cn/login"},
		{"vpn.example.edu.cn:8443", "", "https://sso.example.edu.cn/login"},
		{"https://vpn.example.edu.cn/", "", "https://sso.example.edu.cn/login"},
		{"vpn.example.edu.cn", "https://cas.example.org/login", "https://cas.example.org/login"},
		{"vpn.example.edu.cn", "cas.example.org/login", "https://cas.example.org/login"},
		{"", "", ""},
		{"192.0.2.1", "", ""},
		{"example.com", "", ""},
	}
	for _, tc := range cases {
		c := Default()
		c.Server.Address = tc.server
		c.Auth.CASLoginURL = tc.casURL
		if got := c.EffectiveCASLoginURL(); got != tc.want {
			t.Errorf("server=%q cas=%q: got %q, want %q", tc.server, tc.casURL, got, tc.want)
		}
	}
}
