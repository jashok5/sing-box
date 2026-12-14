package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestPlatformTUNOwnership(t *testing.T) {
	content, err := platformConfig(`{"inbounds":[{"type":"tun","stack":"mixed","auto_route":true,"auto_redirect":true,"mtu":1280,"address":["172.19.0.1/30"]},{"type":"mixed","listen_port":2080}],"dns":{"final":"custom"},"experimental":{"clash_api":{"external_controller":"127.0.0.1:9090"}},"marker":9007199254740993}`)
	if err != nil {
		t.Fatal(err)
	}
	var config struct {
		Inbounds []struct {
			Stack        string   `json:"stack"`
			AutoRoute    bool     `json:"auto_route"`
			AutoRedirect bool     `json:"auto_redirect"`
			MTU          int      `json:"mtu"`
			Address      []string `json:"address"`
			ListenPort   int      `json:"listen_port"`
		} `json:"inbounds"`
	}
	if err = json.Unmarshal([]byte(content), &config); err != nil {
		t.Fatal(err)
	}
	tun := config.Inbounds[0]
	if tun.Stack != "gvisor" || tun.AutoRoute || tun.AutoRedirect || tun.MTU != 1280 || len(tun.Address) != 1 || config.Inbounds[1].ListenPort != 2080 {
		t.Fatalf("invalid platform configuration: %s", content)
	}
	for _, preserved := range []string{`"final":"custom"`, `127.0.0.1:9090`, `9007199254740993`} {
		if !strings.Contains(content, preserved) {
			t.Fatalf("lost %s: %s", preserved, content)
		}
	}
}

func TestRejectAmbiguousTUN(t *testing.T) {
	for _, content := range []string{`{`, `null`, `{}`, `{"inbounds":[]}`, `{"inbounds":[{"type":"mixed"}]}`, `{"inbounds":[{"type":"tun"},{"type":"tun"}]}`} {
		if _, err := platformConfig(content); err == nil {
			t.Fatalf("accepted %s", content)
		}
	}
}
