//go:build linux && arm64

package main

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/sagernet/sing-box/daemon"
	"github.com/sagernet/sing-box/experimental/libbox"
)

func TestAsyncOpenTunFailureAndCancellation(t *testing.T) {
	interfaces, err := nativeInterfaces()
	if err != nil || len(interfaces) == 0 {
		t.Fatalf("interfaces: %v", err)
	}
	config := `{"inbounds":[{"type":"tun","address":["172.19.0.1/30"],"mtu":1280}],"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"},"log":{"level":"error","output":"/dev/null"}}`
	for _, cancelRequest := range []bool{false, true} {
		id := events.subscribe()
		opID, err := beginAsyncStart(config, t.TempDir(), interfaces[0].Name, 100, `{"type":"other"}`, id, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		var request struct {
			RequestID uint64 `json:"requestID"`
			Options   struct {
				MTU          int      `json:"mtu"`
				Inet4Address []string `json:"inet4Address"`
			} `json:"options"`
		}
		deadline := time.Now().Add(5 * time.Second)
		for request.RequestID == 0 && time.Now().Before(deadline) {
			event, err := events.next(id, time.Second)
			if err != nil {
				t.Fatal(err)
			}
			if event.Type == "tunRequest" {
				if err = json.Unmarshal(event.Data.(json.RawMessage), &request); err != nil {
					t.Fatal(err)
				}
			}
			if event.Type == "startResult" {
				t.Fatalf("start failed before OpenTun: %s", event.Data)
			}
		}
		if request.RequestID == 0 || request.Options.MTU != 1280 || len(request.Options.Inet4Address) != 1 {
			t.Fatalf("invalid TUN request: %+v", request)
		}
		if cancelRequest {
			if err = cancelAsyncStart(opID); err != nil {
				t.Fatal(err)
			}
		} else {
			if err = tunBridge.complete(request.RequestID, -1, "", "simulated system create rejection", nil); err != nil {
				t.Fatal(err)
			}
		}
		startOperations.Lock()
		op := startOperations.active
		startOperations.Unlock()
		select {
		case <-op.done:
		case <-time.After(3 * time.Second):
			t.Fatal("startup did not finish")
		}
		if op.state != "failed" || running != nil {
			t.Fatalf("invalid failure cleanup: %+v", op)
		}
		if err = tunBridge.complete(request.RequestID, 7, "tun0", "", func(int32) (int32, error) { t.Fatal("late fd copied"); return 0, nil }); err == nil {
			t.Fatal("late completion accepted")
		}
		events.unsubscribe(id)
	}
}

func TestDaemonControlsAndStreams(t *testing.T) {
	dir := t.TempDir()
	if err := libbox.Setup(&libbox.SetupOptions{BasePath: dir, WorkingPath: dir, TempPath: dir, OomKillerDisabled: true}); err != nil {
		t.Fatal(err)
	}
	interfaces, err := nativeInterfaces()
	if err != nil || len(interfaces) == 0 {
		t.Fatalf("interfaces: %v", err)
	}
	platform := &harmonyPlatform{iface: interfaces[0].Name, netID: 100}
	server, err := libbox.NewCommandServer(&commandHandler{}, platform)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	config := `{"outbounds":[{"type":"direct","tag":"a"},{"type":"direct","tag":"b"},{"type":"selector","tag":"Proxy","outbounds":["a","b"]}],"route":{"final":"Proxy","rules":[{"clash_mode":"global","outbound":"Proxy"}]},"experimental":{"clash_api":{"default_mode":"rule"}},"log":{"level":"error","output":"/dev/null"}}`
	if err = server.StartOrReloadService(config, &libbox.OverrideOptions{}); err != nil {
		t.Fatal(err)
	}
	running, activePlatform = server, platform
	defer func() { stopMonitor(); _ = server.CloseService(); running = nil; activePlatform = nil }()
	id := events.subscribe()
	defer events.unsubscribe(id)
	startMonitor(server)
	ctx := context.Background()
	if _, err = server.SelectOutbound(ctx, &daemon.SelectOutboundRequest{GroupTag: "Proxy", OutboundTag: "b"}); err != nil {
		t.Fatal(err)
	}
	if _, err = server.SetClashMode(ctx, &daemon.ClashMode{Mode: "global"}); err != nil {
		t.Fatal(err)
	}
	snapshot, err := snapshotLocked()
	if err != nil || !snapshot.Running || snapshot.ClashMode.CurrentMode != "global" || snapshot.Groups.Group[0].Selected != "b" || snapshot.Status == nil {
		t.Fatalf("snapshot: %+v %v", snapshot, err)
	}
	if _, err = server.URLTest(ctx, &daemon.URLTestRequest{OutboundTag: "missing"}); err == nil {
		t.Fatal("missing outbound accepted")
	}
	if err = platform.updatePhysicalNetwork("", 0, physicalNetworkState{Type: "other"}); err != nil {
		t.Fatal(err)
	}
	if err = platform.AutoDetectInterfaceControl(1); err == nil {
		t.Fatal("socket allowed without physical network")
	}
	if err = platform.updatePhysicalNetwork(interfaces[0].Name, 100, physicalNetworkState{Type: "other"}); err != nil {
		t.Fatal(err)
	}
	seen := make(map[string]bool)
	deadline := time.Now().Add(3 * time.Second)
	for len(seen) < 3 && time.Now().Before(deadline) {
		event, err := events.next(id, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		if event.Type == "status" || event.Type == "groups" || event.Type == "clashMode" {
			seen[event.Type] = true
		}
	}
	if len(seen) != 3 {
		t.Fatalf("missing daemon streams: %v", seen)
	}
}
