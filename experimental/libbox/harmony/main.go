//go:build linux && arm64

// 独立鸿蒙 C ABI；VPN 授权、TUN 地址和系统路由由调用方配置。
package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"sync"
	"time"
	"unsafe"

	"github.com/sagernet/sing-box/daemon"
	"github.com/sagernet/sing-box/experimental/libbox"
	"golang.org/x/sys/unix"
)

var lifecycle sync.Mutex
var running *libbox.CommandServer
var activePlatform *harmonyPlatform

func result(err error, message string) *C.char {
	if err != nil {
		message = err.Error()
	}
	data, _ := json.Marshal(struct {
		OK      bool   `json:"ok"`
		Message string `json:"message"`
	}{err == nil, message})
	return C.CString(string(data))
}

//export SBFree
func SBFree(value *C.char) { C.free(unsafe.Pointer(value)) }

//export SBVersion
func SBVersion() *C.char { return C.CString(libbox.Version()) }

//export SBCheck
func SBCheck(config *C.char) *C.char {
	lifecycle.Lock()
	defer lifecycle.Unlock()
	return result(libbox.CheckConfig(C.GoString(config)), "configuration valid")
}

//export SBStart
func SBStart(config *C.char, fd C.int, workPath *C.char, iface *C.char, tunName *C.char, netID C.int, network *C.char) *C.char {
	lifecycle.Lock()
	defer lifecycle.Unlock()
	if running != nil {
		return result(fmt.Errorf("service already running"), "")
	}
	if fd < 0 || netID <= 0 || C.GoString(tunName) == "" || C.GoString(iface) == "" || C.GoString(workPath) == "" {
		return result(fmt.Errorf("TUN fd, physical netID, interface names and work path are required"), "")
	}
	state, err := parsePhysicalNetworkState(C.GoString(network))
	if err != nil {
		return result(err, "")
	}
	content, err := platformConfig(C.GoString(config))
	if err != nil {
		return result(err, "")
	}
	path := C.GoString(workPath)
	platform := &harmonyPlatform{fd: int32(fd), iface: C.GoString(iface), tunName: C.GoString(tunName), netID: int32(netID), networkState: state}
	return result(startCore(content, path, platform), "started")
}

func startCore(content, path string, platform *harmonyPlatform) error {
	var err error
	if err = libbox.Setup(&libbox.SetupOptions{BasePath: path, WorkingPath: path, TempPath: path, LogMaxLines: 100, OomKillerDisabled: true}); err != nil {
		return err
	}
	server, err := libbox.NewCommandServer(&commandHandler{}, platform)
	if err != nil {
		return err
	}
	if err = server.StartOrReloadService(content, &libbox.OverrideOptions{}); err != nil {
		_ = server.CloseService()
		server.Close()
		platform.releaseTun()
		return err
	}
	running, activePlatform = server, platform
	activeConfig = content
	startMonitor(server)
	events.publish("service", map[string]string{"state": "running"})
	return nil
}

//export SBStop
func SBStop() *C.char {
	_ = cancelAsyncStart(0)
	lifecycle.Lock()
	defer lifecycle.Unlock()
	var err error
	if running != nil {
		stopMonitor()
		err = running.CloseService()
		running.Close()
		activePlatform.releaseTun()
		running, activePlatform = nil, nil
		activeConfig = ""
	}
	events.publish("service", map[string]string{"state": "stopped"})
	return result(err, "stopped")
}

//export SBStats
func SBStats() *C.char {
	lifecycle.Lock()
	defer lifecycle.Unlock()
	var uplink, downlink int64
	if running != nil && running.Instance() != nil && running.Instance().TrafficManager() != nil {
		uplink, downlink = running.Instance().TrafficManager().Total()
	}
	data, _ := json.Marshal(struct {
		Uplink   int64 `json:"uplink"`
		Downlink int64 `json:"downlink"`
	}{uplink, downlink})
	return C.CString(string(data))
}

//export SBUpdateNetwork
func SBUpdateNetwork(iface *C.char, netID C.int, network *C.char) *C.char {
	lifecycle.Lock()
	defer lifecycle.Unlock()
	if activePlatform == nil {
		return result(fmt.Errorf("service not running"), "")
	}
	state, err := parsePhysicalNetworkState(C.GoString(network))
	if err != nil {
		return result(err, "")
	}
	if err = activePlatform.updatePhysicalNetwork(C.GoString(iface), int32(netID), state); err != nil {
		return result(err, "")
	}
	running.ResetNetwork()
	running.UpdateWIFIState()
	events.publish("network", map[string]any{"interface": C.GoString(iface), "netID": int32(netID)})
	return result(nil, "network updated")
}

//export SBReload
func SBReload(config *C.char) *C.char {
	lifecycle.Lock()
	defer lifecycle.Unlock()
	return result(reloadLocked(C.GoString(config)), "reloaded")
}

//export SBSelectOutbound
func SBSelectOutbound(group, outbound *C.char) *C.char {
	lifecycle.Lock()
	defer lifecycle.Unlock()
	if running == nil {
		return result(fmt.Errorf("service not running"), "")
	}
	_, err := running.SelectOutbound(context.Background(), &daemon.SelectOutboundRequest{GroupTag: C.GoString(group), OutboundTag: C.GoString(outbound)})
	if err == nil {
		if snapshot, snapshotErr := snapshotLocked(); snapshotErr == nil {
			events.publish("groups", snapshot.Groups)
		}
	}
	return result(err, "selected")
}

//export SBSetClashMode
func SBSetClashMode(mode *C.char) *C.char {
	lifecycle.Lock()
	defer lifecycle.Unlock()
	if running == nil {
		return result(fmt.Errorf("service not running"), "")
	}
	status, err := running.GetClashModeStatus(context.Background(), nil)
	if err != nil {
		return result(err, "")
	}
	if !slices.Contains(status.ModeList, C.GoString(mode)) {
		return result(fmt.Errorf("unsupported clash mode"), "")
	}
	_, err = running.SetClashMode(context.Background(), &daemon.ClashMode{Mode: C.GoString(mode)})
	return result(err, "mode updated")
}

//export SBURLTest
func SBURLTest(outbound *C.char) *C.char {
	lifecycle.Lock()
	defer lifecycle.Unlock()
	if running == nil {
		return result(fmt.Errorf("service not running"), "")
	}
	_, err := running.URLTest(context.Background(), &daemon.URLTestRequest{OutboundTag: C.GoString(outbound)})
	return result(err, "test scheduled; results arrive in groups events")
}

//export SBResetNetwork
func SBResetNetwork() *C.char {
	lifecycle.Lock()
	defer lifecycle.Unlock()
	if running == nil {
		return result(fmt.Errorf("service not running"), "")
	}
	running.ResetNetwork()
	return result(nil, "network reset")
}

//export SBGetSnapshot
func SBGetSnapshot() *C.char {
	lifecycle.Lock()
	defer lifecycle.Unlock()
	snapshot, err := snapshotLocked()
	if err != nil {
		return result(err, "")
	}
	data, _ := json.Marshal(snapshot)
	return C.CString(string(data))
}

//export SBSubscribe
func SBSubscribe() C.ulonglong { return C.ulonglong(events.subscribe()) }

//export SBNextEvent
func SBNextEvent(subscription C.ulonglong, timeoutMs C.int) *C.char {
	event, err := events.next(uint64(subscription), time.Duration(timeoutMs)*time.Millisecond)
	if err != nil {
		return result(err, "")
	}
	data, _ := json.Marshal(event)
	return C.CString(string(data))
}

//export SBUnsubscribe
func SBUnsubscribe(subscription C.ulonglong) {
	events.unsubscribe(uint64(subscription))
	startOperations.Lock()
	if op := startOperations.active; op != nil && op.subscription == uint64(subscription) {
		select {
		case <-op.done:
		default:
			op.cancel()
		}
	}
	startOperations.Unlock()
}

//export SBStartAsync
func SBStartAsync(config, workPath, iface *C.char, netID C.int, network *C.char, subscription C.ulonglong, timeoutMs C.int) *C.char {
	id, err := beginAsyncStart(C.GoString(config), C.GoString(workPath), C.GoString(iface), int32(netID), C.GoString(network), uint64(subscription), time.Duration(timeoutMs)*time.Millisecond)
	if err != nil {
		return result(err, "")
	}
	data, _ := json.Marshal(map[string]any{"ok": true, "operationID": id})
	return C.CString(string(data))
}

//export SBCompleteTun
func SBCompleteTun(requestID C.ulonglong, fd C.int, tunName, message *C.char) *C.char {
	err := tunBridge.complete(uint64(requestID), int32(fd), C.GoString(tunName), C.GoString(message), func(fd int32) (int32, error) {
		copy, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
		return int32(copy), err
	})
	return result(err, "TUN reply accepted; original fd remains caller-owned")
}

//export SBCancelStart
func SBCancelStart(operationID C.ulonglong) *C.char {
	return result(cancelAsyncStart(uint64(operationID)), "cancellation requested")
}

//export SBGetStartStatus
func SBGetStartStatus(operationID C.ulonglong) *C.char {
	status, err := startOperationStatus(uint64(operationID))
	if err != nil {
		return result(err, "")
	}
	data, _ := json.Marshal(status)
	return C.CString(string(data))
}

//export SBGetTunRequest
func SBGetTunRequest(requestID C.ulonglong) *C.char {
	data, err := tunBridge.get(uint64(requestID))
	if err != nil {
		return result(err, "")
	}
	return C.CString(string(data))
}

type commandHandler struct{}

func (*commandHandler) ServiceStop() error   { return nil }
func (*commandHandler) ServiceReload() error { return fmt.Errorf("stop before reload") }
func (*commandHandler) GetSystemProxyStatus() (*libbox.SystemProxyStatus, error) {
	return &libbox.SystemProxyStatus{}, nil
}
func (*commandHandler) SetSystemProxyEnabled(bool) error {
	return fmt.Errorf("system proxy unavailable")
}
func (*commandHandler) TriggerNativeCrash() error { return fmt.Errorf("native crash unavailable") }
func (*commandHandler) WriteDebugMessage(string)  {}
func (*commandHandler) ConnectSSHAgent() (int32, error) {
	return -1, fmt.Errorf("SSH agent unavailable")
}
func main() {}
