//go:build with_quic

package atp

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/listener"
	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
)

type failedQUICServerConfig struct {
	tls.ServerConfig
	err error
}

func (c *failedQUICServerConfig) HandshakeTimeout() time.Duration { return time.Second }

func (c *failedQUICServerConfig) STDConfig() (*tls.STDConfig, error) { return nil, c.err }

func TestQUICStartupFailureReleasesUDPListener(t *testing.T) {
	// Reserve a known port, then verify that the listener opened during startup
	// no longer owns it after the failed component's scope is closed.
	reserved, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := reserved.LocalAddr().String()
	port := reserved.LocalAddr().(*net.UDPAddr).Port
	_ = reserved.Close()
	logger := log.NewNOPFactory().Logger()
	config := &failedQUICServerConfig{err: errors.New("QUIC config failed")}
	h := &Inbound{
		ctx: context.Background(), logger: logger, tlsConfig: config,
		listener: listener.New(listener.Options{
			Context: context.Background(), Logger: logger,
			Listen: option.ListenOptions{ListenPort: uint16(port)},
		}),
	}
	scope := adapter.NewScope(context.Background(), logger)
	t.Cleanup(func() { _ = scope.Close() })
	if err = h.startQUIC(scope); !errors.Is(err, config.err) {
		t.Fatalf("unexpected startup error: %v", err)
	}
	if err = scope.Close(); err != nil {
		t.Fatal(err)
	}
	rebound, err := net.ListenPacket("udp4", address)
	if err != nil {
		t.Fatalf("failed QUIC startup leaked UDP listener: %v", err)
	}
	_ = rebound.Close()
}
