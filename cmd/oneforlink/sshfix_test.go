package main

import "testing"

func TestParseSSHConfigAndPrivateHosts(t *testing.T) {
	text := `
Host gpu-1 gpu-2
    HostName 192.168.10.20
    User alice
    Port 22

Host public
    HostName 203.0.113.10

Host alias-no-host
    User root
`
	blocks := parseSSHConfig(text)
	if len(blocks) != 3 {
		t.Fatalf("blocks = %d, want 3", len(blocks))
	}
	if len(blocks[0].aliases) != 2 || blocks[0].aliases[0] != "gpu-1" {
		t.Fatalf("first block aliases = %v", blocks[0].aliases)
	}
	if !isPrivateIPv4("192.168.10.20") || !isPrivateIPv4("10.0.0.1") || !isPrivateIPv4("192.168.1.1") {
		t.Fatal("private IPv4 detection failed")
	}
	if isPrivateIPv4("203.0.113.10") || isPrivateIPv4("not-an-ip") {
		t.Fatal("public/invalid address classified as private")
	}
}
