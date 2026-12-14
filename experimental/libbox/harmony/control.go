//go:build linux && arm64

package main

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/sagernet/sing-box/daemon"
	"github.com/sagernet/sing-box/experimental/libbox"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/types/known/emptypb"
)

// 直接适配 daemon 的流接口，不启动 gRPC 监听器。
type localStream[T any] struct {
	ctx  context.Context
	send func(*T) error
}

func (s *localStream[T]) Context() context.Context   { return s.ctx }
func (*localStream[T]) SetHeader(metadata.MD) error  { return nil }
func (*localStream[T]) SendHeader(metadata.MD) error { return nil }
func (*localStream[T]) SetTrailer(metadata.MD)       {}
func (*localStream[T]) RecvMsg(any) error            { return fmt.Errorf("receive not supported") }
func (s *localStream[T]) SendMsg(value any) error {
	message, ok := value.(*T)
	if !ok {
		return fmt.Errorf("unexpected stream message")
	}
	return s.Send(message)
}
func (s *localStream[T]) Send(value *T) error {
	if err := s.ctx.Err(); err != nil {
		return err
	}
	return s.send(value)
}

var stopSample = errors.New("sample complete")

func sample[T any](run func(*localStream[T]) error) (*T, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var value *T
	err := run(&localStream[T]{ctx: ctx, send: func(message *T) error { value = message; return stopSample }})
	if errors.Is(err, stopSample) {
		return value, nil
	}
	return value, err
}

type coreSnapshot struct {
	Running          bool                    `json:"running"`
	Status           *daemon.Status          `json:"status,omitempty"`
	Groups           *daemon.Groups          `json:"groups,omitempty"`
	ClashMode        *daemon.ClashModeStatus `json:"clashMode,omitempty"`
	ModeError        string                  `json:"modeError,omitempty"`
	NetworkAvailable bool                    `json:"networkAvailable"`
}

func snapshotLocked() (coreSnapshot, error) {
	snapshot := coreSnapshot{Running: running != nil && running.Instance() != nil}
	if running == nil {
		return snapshot, nil
	}
	var err error
	snapshot.Status, err = sample(func(stream *localStream[daemon.Status]) error {
		return running.SubscribeStatus(&daemon.SubscribeStatusRequest{Interval: int64(time.Second)}, stream)
	})
	if err != nil {
		return snapshot, err
	}
	latestStatus.RLock()
	if latestStatus.value != nil {
		snapshot.Status.Uplink = latestStatus.value.Uplink
		snapshot.Status.Downlink = latestStatus.value.Downlink
	}
	latestStatus.RUnlock()
	if !snapshot.Running {
		return snapshot, nil
	}
	snapshot.Groups, err = sample(func(stream *localStream[daemon.Groups]) error {
		return running.SubscribeGroups(&emptypb.Empty{}, stream)
	})
	if err != nil {
		return snapshot, err
	}
	snapshot.ClashMode, err = running.GetClashModeStatus(context.Background(), &emptypb.Empty{})
	if err != nil {
		snapshot.ModeError = err.Error()
	}
	activePlatform.mu.RLock()
	snapshot.NetworkAvailable = activePlatform.netID > 0
	activePlatform.mu.RUnlock()
	return snapshot, nil
}

type coreMonitor struct {
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

var monitor *coreMonitor
var activeConfig string
var latestStatus struct {
	sync.RWMutex
	value *daemon.Status
}

func startMonitor(server *libbox.CommandServer) {
	ctx, cancel := context.WithCancel(context.Background())
	m := &coreMonitor{cancel: cancel}
	monitor = m
	latestStatus.Lock()
	latestStatus.value = nil
	latestStatus.Unlock()
	launch := func(kind string, run func() error) {
		m.wg.Add(1)
		go func() {
			defer m.wg.Done()
			if err := run(); err != nil && ctx.Err() == nil {
				events.publish("streamError", map[string]string{"stream": kind, "message": err.Error()})
			}
		}()
	}
	launch("status", func() error {
		return server.SubscribeStatus(&daemon.SubscribeStatusRequest{Interval: int64(time.Second)}, &localStream[daemon.Status]{ctx, func(value *daemon.Status) error {
			latestStatus.Lock()
			latestStatus.value = value
			latestStatus.Unlock()
			events.publish("status", value)
			return nil
		}})
	})
	launch("groups", func() error {
		return server.SubscribeGroups(&emptypb.Empty{}, &localStream[daemon.Groups]{ctx, func(value *daemon.Groups) error { events.publish("groups", value); return nil }})
	})
	launch("clashMode", func() error {
		return server.SubscribeClashMode(&emptypb.Empty{}, &localStream[daemon.ClashMode]{ctx, func(value *daemon.ClashMode) error { events.publish("clashMode", value); return nil }})
	})
}

func stopMonitor() {
	if monitor != nil {
		monitor.cancel()
		monitor.wg.Wait()
		monitor = nil
	}
}

func reloadLocked(content string) error {
	if running == nil {
		return fmt.Errorf("service not running")
	}
	config, err := platformConfigForStart(content, activePlatform != nil && activePlatform.start != nil)
	if err != nil {
		return err
	}
	// 先校验，避免格式错误导致正在运行的服务被 daemon 关闭。
	if err = libbox.CheckConfig(config); err != nil {
		return err
	}
	previous := activeConfig
	if err = checkReloadTUN(previous, config); err != nil {
		return err
	}
	previousState, err := snapshotLocked()
	if err != nil {
		return err
	}
	stopMonitor()
	defer startMonitor(running)
	events.publish("service", map[string]string{"state": "reloading"})
	err = running.StartOrReloadService(config, &libbox.OverrideOptions{})
	if err != nil {
		if restoreErr := running.StartOrReloadService(previous, &libbox.OverrideOptions{}); restoreErr != nil {
			events.publish("service", map[string]string{"state": "failed", "message": restoreErr.Error()})
			return fmt.Errorf("reload failed: %v; restore failed: %w", err, restoreErr)
		}
		restoreSelections(previousState)
		events.publish("service", map[string]string{"state": "running", "message": "previous configuration restored"})
		return fmt.Errorf("reload failed; previous configuration restored: %w", err)
	}
	activeConfig = config
	restoreSelections(previousState)
	events.publish("service", map[string]string{"state": "running"})
	return nil
}

func restoreSelections(snapshot coreSnapshot) {
	if snapshot.ClashMode != nil {
		_, _ = running.SetClashMode(context.Background(), &daemon.ClashMode{Mode: snapshot.ClashMode.CurrentMode})
	}
	if snapshot.Groups != nil {
		for _, group := range snapshot.Groups.Group {
			if group.Selectable && group.Selected != "" {
				if _, err := running.SelectOutbound(context.Background(), &daemon.SelectOutboundRequest{GroupTag: group.Tag, OutboundTag: group.Selected}); err != nil {
					events.publish("selectionReset", map[string]string{"group": group.Tag, "message": err.Error()})
				}
			}
		}
	}
}
