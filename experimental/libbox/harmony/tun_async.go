//go:build linux && arm64

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/sagernet/sing-box/experimental/libbox"
	"golang.org/x/sys/unix"
)

type asyncStart struct {
	id           uint64
	ctx          context.Context
	cancel       context.CancelFunc
	done         chan struct{}
	subscription uint64
	state        string
	message      string
}

var startOperations struct {
	sync.Mutex
	next   uint64
	active *asyncStart
}

func stringsFrom(iterator libbox.StringIterator) []string {
	values := []string{}
	if iterator != nil {
		for iterator.HasNext() {
			values = append(values, iterator.Next())
		}
	}
	return values
}

func prefixesFrom(iterator libbox.RoutePrefixIterator) []string {
	values := []string{}
	if iterator != nil {
		for iterator.HasNext() {
			values = append(values, iterator.Next().String())
		}
	}
	return values
}

func tunParameters(options libbox.TunOptions) (json.RawMessage, error) {
	dns, err := options.GetDNSServerAddress()
	if err != nil {
		return nil, err
	}
	mtu := options.GetMTU()
	v4, v6 := prefixesFrom(options.GetInet4Address()), prefixesFrom(options.GetInet6Address())
	if mtu < 576 || mtu > 1500 || (len(v6) > 0 && mtu < 1280) {
		return nil, fmt.Errorf("HarmonyOS requires MTU 576..1500, or 1280..1500 with IPv6")
	}
	include, exclude := stringsFrom(options.GetIncludePackage()), stringsFrom(options.GetExcludePackage())
	if len(include) > 0 && len(exclude) > 0 {
		return nil, fmt.Errorf("trusted and blocked application lists are mutually exclusive")
	}
	if len(include) > 256 || len(exclude) > 256 {
		return nil, fmt.Errorf("application list exceeds HarmonyOS API 23+ limit of 256")
	}
	if options.IsHTTPProxyEnabled() {
		return nil, fmt.Errorf("HarmonyOS VPN HTTP proxy mapping is not implemented")
	}
	return json.Marshal(map[string]any{
		"inet4Address": v4, "inet6Address": v6, "mtu": mtu,
		"dnsMode": options.GetDNSMode().Value, "dnsAddresses": stringsFrom(dns),
		"autoRoute": options.GetAutoRoute(), "strictRoute": options.GetStrictRoute(),
		"inet4RouteAddress":        prefixesFrom(options.GetInet4RouteAddress()),
		"inet6RouteAddress":        prefixesFrom(options.GetInet6RouteAddress()),
		"inet4RouteExcludeAddress": prefixesFrom(options.GetInet4RouteExcludeAddress()),
		"inet6RouteExcludeAddress": prefixesFrom(options.GetInet6RouteExcludeAddress()),
		"inet4RouteRange":          prefixesFrom(options.GetInet4RouteRange()),
		"inet6RouteRange":          prefixesFrom(options.GetInet6RouteRange()),
		"trustedApplications":      include, "blockedApplications": exclude,
	})
}

func (p *harmonyPlatform) requestTun(options libbox.TunOptions) (int32, error) {
	// 重载时系统 VPN 不变，复用我们持有的桥接副本；libbox 仍另做 dup。
	if p.ownedTun >= 0 {
		return p.ownedTun, nil
	}
	data, err := tunParameters(options)
	if err != nil {
		return -1, err
	}
	reply, err := tunBridge.wait(p.start.ctx, data, func(id uint64, data json.RawMessage) error {
		return events.sendTo(p.start.subscription, "tunRequest", map[string]any{"operationID": p.start.id, "requestID": id, "options": data})
	}, func(fd int32) { _ = unix.Close(int(fd)) })
	if err != nil {
		return -1, err
	}
	p.ownedTun, p.tunName = reply.fd, reply.name
	return reply.fd, nil
}

func (p *harmonyPlatform) releaseTun() {
	if p != nil && p.start != nil && p.ownedTun >= 0 {
		_ = unix.Close(int(p.ownedTun))
		p.ownedTun = -1
	}
}

func beginAsyncStart(config, path, iface string, netID int32, network string, subscription uint64, timeout time.Duration) (uint64, error) {
	if !events.contains(subscription) {
		return 0, fmt.Errorf("subscribe before asynchronous start")
	}
	if timeout < time.Second || timeout > 2*time.Minute {
		return 0, fmt.Errorf("timeout must be 1000..120000 ms")
	}
	if path == "" || iface == "" || netID <= 0 {
		return 0, fmt.Errorf("work path and physical network required")
	}
	state, err := parsePhysicalNetworkState(network)
	if err != nil {
		return 0, err
	}
	content, err := platformConfigForStart(config, true)
	if err != nil {
		return 0, err
	}
	startOperations.Lock()
	defer startOperations.Unlock()
	if operation := startOperations.active; operation != nil {
		select {
		case <-operation.done:
		default:
			return 0, fmt.Errorf("start already in progress")
		}
	}
	// 使用 TryLock 避免 C ABI 在 UI 线程上等待其他生命周期操作。
	if !lifecycle.TryLock() {
		return 0, fmt.Errorf("core lifecycle busy")
	}
	if running != nil {
		lifecycle.Unlock()
		return 0, fmt.Errorf("service already running")
	}
	startOperations.next++
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	operation := &asyncStart{id: startOperations.next, ctx: ctx, cancel: cancel, done: make(chan struct{}), subscription: subscription, state: "starting"}
	startOperations.active = operation
	go func() {
		// lifecycle 已由调用线程取得，Go Mutex 允许在工作 goroutine 中释放。
		defer func() { lifecycle.Unlock(); close(operation.done) }()
		defer operation.cancel()
		platform := &harmonyPlatform{fd: -1, ownedTun: -1, iface: iface, netID: netID, networkState: state, start: operation}
		err := startCore(content, path, platform)
		if err == nil && ctx.Err() != nil {
			stopMonitor()
			_ = running.CloseService()
			running.Close()
			running, activePlatform = nil, nil
			activeConfig = ""
			platform.releaseTun()
			err = ctx.Err()
		}
		startOperations.Lock()
		operation.state = "running"
		if err != nil {
			operation.state = "failed"
			operation.message = err.Error()
		}
		startOperations.Unlock()
		events.publish("startResult", map[string]any{"operationID": operation.id, "ok": err == nil, "message": operation.message})
	}()
	return operation.id, nil
}

func cancelAsyncStart(id uint64) error {
	startOperations.Lock()
	defer startOperations.Unlock()
	operation := startOperations.active
	if operation == nil || (id != 0 && operation.id != id) {
		return fmt.Errorf("unknown start operation")
	}
	select {
	case <-operation.done:
		return fmt.Errorf("start already completed; use SBStop")
	default:
	}
	operation.cancel()
	return nil
}

func startOperationStatus(id uint64) (any, error) {
	startOperations.Lock()
	defer startOperations.Unlock()
	op := startOperations.active
	if op == nil || op.id != id {
		return nil, fmt.Errorf("unknown start operation")
	}
	return map[string]any{"operationID": op.id, "state": op.state, "message": op.message}, nil
}
