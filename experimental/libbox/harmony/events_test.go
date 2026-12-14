package main

import (
	"testing"
	"time"
)

func TestEventIsolationOverflowAndCancel(t *testing.T) {
	hub := eventHub{subscribers: make(map[uint64]*eventSubscription)}
	first, second := hub.subscribe(), hub.subscribe()
	for i := 0; i < 100; i++ {
		hub.publish("status", i)
	}
	a, err := hub.next(first, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	b, err := hub.next(second, time.Second)
	if err != nil || a.Sequence != b.Sequence || a.Sequence != 37 {
		t.Fatalf("invalid bounded queues: %+v %+v %v", a, b, err)
	}
	third := hub.subscribe()
	done := make(chan error, 1)
	go func() { _, err := hub.next(third, 30*time.Second); done <- err }()
	hub.unsubscribe(third)
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("cancel returned no error")
		}
	case <-time.After(time.Second):
		t.Fatal("cancel did not wake waiter")
	}
	hub.unsubscribe(first)
	hub.unsubscribe(second)
}

func TestReloadRequiresSameSystemTUN(t *testing.T) {
	previous := `{"inbounds":[{"type":"tun","mtu":1280}],"outbounds":[]}`
	if err := checkReloadTUN(previous, `{"inbounds":[{"mtu":1280,"type":"tun"}],"outbounds":[{"type":"direct"}]}`); err != nil {
		t.Fatal(err)
	}
	if err := checkReloadTUN(previous, `{"inbounds":[{"type":"tun","mtu":1400}]}`); err == nil {
		t.Fatal("accepted incompatible system TUN")
	}
}
