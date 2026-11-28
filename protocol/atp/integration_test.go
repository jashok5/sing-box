package atp

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"

	"github.com/miekg/dns"
)

func newManagedTestSession(t *testing.T) (*Outbound, *sessionConn) {
	t.Helper()
	client, server := net.Pipe()
	t.Cleanup(func() { _ = server.Close() })
	link := &sessionConn{conn: client}
	o := &Outbound{session: link, logger: log.NewNOPFactory().Logger()}
	link.owner.Store(o)
	t.Cleanup(func() { _ = o.Close() })
	return o, link
}

type echTestTransportManager struct {
	adapter.DNSTransportManager
	transport adapter.DNSTransport
}

func (m *echTestTransportManager) Transport(tag string) (adapter.DNSTransport, bool) {
	return m.transport, tag == "atp-resolver"
}

type echTestRouter struct {
	adapter.DNSRouter
	transport adapter.DNSTransport
	err       error
}

func (r *echTestRouter) Exchange(ctx context.Context, message *dns.Msg, options adapter.DNSQueryOptions) (*dns.Msg, error) {
	r.transport = options.Transport
	return nil, r.err
}

type echTestTransport struct{ adapter.DNSTransport }

func TestOutboundECHUsesDomainResolver(t *testing.T) {
	ctx := service.ContextWithDefaultRegistry(context.Background())
	transport := &echTestTransport{}
	router := &echTestRouter{err: errors.New("ECH query reached configured resolver")}
	service.MustRegister[adapter.DNSTransportManager](ctx, &echTestTransportManager{transport: transport})
	service.MustRegister[adapter.DNSRouter](ctx, router)
	outbound, err := NewOutbound(ctx, nil, log.NewNOPFactory().Logger(), "atp", option.ATPOutboundOptions{
		DialerOptions: option.DialerOptions{AbstractDialerOptions: option.AbstractDialerOptions{
			DomainResolver: &option.DomainResolveOptions{Server: "atp-resolver"},
		}},
		ServerOptions: option.ServerOptions{Server: "127.0.0.1", ServerPort: 443},
		Token:         "token",
		Transport:     "tls",
		OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{TLS: &option.OutboundTLSOptions{
			Enabled: true, ServerName: "example.com", ECH: &option.OutboundECHOptions{Enabled: true},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	o := outbound.(*Outbound)
	defer o.Close()
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	_, err = tls.ClientHandshake(ctx, client, o.tlsConfig)
	if !errors.Is(err, router.err) || router.transport != transport {
		t.Fatalf("ECH did not query the ATP domain resolver: transport=%v, err=%v", router.transport, err)
	}
	if o.maintenanceDone != nil {
		t.Fatal("constructor started maintenance before lifecycle start")
	}
}

func TestOutboundScopeClosesSession(t *testing.T) {
	o, link := newManagedTestSession(t)
	scope := adapter.NewScope(context.Background(), o.logger)
	for _, stage := range adapter.ListStartStages {
		if err := o.Start(stage, scope); err != nil {
			t.Fatal(err)
		}
	}
	if err := scope.Close(); err != nil {
		t.Fatal(err)
	}
	if !link.closed.Load() || o.currentSession() != nil {
		t.Fatal("scope close did not release the ATP session")
	}
	select {
	case <-o.maintenanceDone:
	default:
		t.Fatal("scope close did not stop session maintenance")
	}
	if _, err := o.getOrCreateSession(context.Background()); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("closed outbound allowed another session: %v", err)
	}
}

func TestOutboundNetworkChangeReleasesSession(t *testing.T) {
	o, link := newManagedTestSession(t)
	st := &streamState{readCh: make(chan []byte, 1), closeCh: make(chan struct{})}
	link.streams = map[uint32]*streamState{2: st}
	o.InterfaceUpdated(context.Background())
	if !link.closed.Load() || o.currentSession() != nil {
		t.Fatal("network change did not invalidate the old session")
	}
	select {
	case <-st.closeCh:
	default:
		t.Fatal("network change did not notify the active stream")
	}
	if o.closed {
		t.Fatal("network change permanently closed the outbound")
	}
}

func TestOutboundIdleConnections(t *testing.T) {
	for _, keepSession := range []bool{false, true} {
		t.Run(map[bool]string{false: "business", true: "probe"}[keepSession], func(t *testing.T) {
			o, link := newManagedTestSession(t)
			link.streams = map[uint32]*streamState{
				2: {network: NetworkTCP, readCh: make(chan []byte, 1), closeCh: make(chan struct{}), keepSession: keepSession},
				4: {network: NetworkUDP, readCh: make(chan []byte, 1), closeCh: make(chan struct{}), keepSession: keepSession},
			}
			o.SetKeepIdleConnections(false)
			if link.closed.Load() {
				t.Fatal("idle cleanup interrupted active streams")
			}
			link.closeStream(2)
			o.CloseIdleConnections()
			if link.closed.Load() {
				t.Fatal("closing TCP stream interrupted the UDP stream")
			}
			link.closeStream(4)
			if link.closed.Load() == keepSession {
				t.Fatalf("unexpected session state after final stream: closed=%v, keepSession=%v", link.closed.Load(), keepSession)
			}
			// Explicit cleanup also releases a session retained for URL testing.
			o.CloseIdleConnections()
			if !link.closed.Load() {
				t.Fatal("explicit cleanup retained an idle session")
			}
		})
	}
}

func TestOutboundKeepIdleConnections(t *testing.T) {
	o, link := newManagedTestSession(t)
	link.streams = map[uint32]*streamState{2: {closeCh: make(chan struct{})}}
	o.SetKeepIdleConnections(false)
	o.SetKeepIdleConnections(true)
	link.closeStream(2)
	if link.closed.Load() {
		t.Fatal("referenced outbound did not retain its idle session")
	}
	o.SetKeepIdleConnections(false)
	if !link.closed.Load() {
		t.Fatal("unreferenced outbound did not release its idle session")
	}
}

func TestSessionOpenDuringIdleCleanup(t *testing.T) {
	for range 100 {
		client, server := net.Pipe()
		link := &sessionConn{conn: client}
		// A successful open must keep its stream alive even if cleanup runs
		// concurrently. Drain the peer so writing OPEN_STREAM cannot block.
		go func() { _, _ = io.Copy(io.Discard, server) }()
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			link.closeIfIdle()
		}()
		go func() {
			defer wg.Done()
			_, st, err := link.open(context.Background(), NetworkTCP, M.ParseSocksaddr("example.com:443"))
			if err == nil {
				select {
				case <-st.closeCh:
					t.Error("idle cleanup interrupted a successfully opened stream")
				default:
				}
			}
		}()
		wg.Wait()
		_ = link.close()
		_ = server.Close()
	}
}
