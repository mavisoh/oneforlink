package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/oneforlink/oneforlink/internal/cfg"
)

func TestSSOAutofillHosts(t *testing.T) {
	c := cfg.Default()
	c.Server.Address = "vpn.example.edu.cn"
	c.Auth.SSOHosts = []string{"https://sso.example.edu.cn/login", "CAS.Example.org:8443", ""}
	hosts := ssoAutofillHosts(*c)
	want := map[string]bool{"sso.example.edu.cn": true, "cas.example.org": true}
	if len(hosts) != len(want) {
		t.Fatalf("hosts = %v, want %v", hosts, want)
	}
	for _, h := range hosts {
		if !want[h] {
			t.Fatalf("unexpected host %q in %v", h, hosts)
		}
	}
}

func TestBuildSSOAutofillJS(t *testing.T) {
	js := buildSSOAutofillJS([]string{"sso.example.edu.cn"}, "student001", `p"a\ss`, true)
	for _, want := range []string{`"sso.example.edu.cn"`, `"student001"`, `"p\"a\\ss"`, "var ok = allowed.some"} {
		if !strings.Contains(js, want) {
			t.Fatalf("script missing %q", want)
		}
	}
	if strings.Contains(js, "__USER__") || strings.Contains(js, "__PASS__") {
		t.Fatal("script placeholders were not replaced")
	}
}

// 用 Node 做一次真正的语法检查（本机没有 Node 时跳过）。
func TestAutofillJSSyntax(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	js := buildSSOAutofillJS([]string{"sso.example.edu.cn"}, "user", "pass", true)
	path := filepath.Join(t.TempDir(), "autofill.js")
	if err := os.WriteFile(path, []byte(js), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(node, "--check", path).CombinedOutput()
	if err != nil {
		t.Fatalf("invalid autofill JS: %v\n%s", err, out)
	}
}
