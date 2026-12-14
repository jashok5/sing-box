package main

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

func TestTunRequestReplyOwnership(t *testing.T) {
	b := tunRequests{pending: make(map[uint64]*tunRequest)}
	request := make(chan uint64, 1)
	done := make(chan error, 1)
	go func() {
		reply, err := b.wait(context.Background(), json.RawMessage(`{"mtu":1280}`), func(id uint64, _ json.RawMessage) error { request <- id; return nil }, func(int32) { t.Error("unexpected release") })
		if err == nil && (reply.fd != 42 || reply.name != "tun0") {
			t.Error("invalid reply")
		}
		done <- err
	}()
	id := <-request
	if _, err := b.get(id); err != nil {
		t.Fatal(err)
	}
	duplicates := 0
	duplicate := func(fd int32) (int32, error) { duplicates++; return 42, nil }
	if err := b.complete(id, 7, "tun0", "", duplicate); err != nil {
		t.Fatal(err)
	}
	if err := b.complete(id, 7, "tun0", "", duplicate); err == nil {
		t.Fatal("duplicate accepted")
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if duplicates != 1 {
		t.Fatalf("copied %d times", duplicates)
	}
}

func TestTunRequestCancellationAndLateReply(t *testing.T) {
	b := tunRequests{pending: make(map[uint64]*tunRequest)}
	ctx, cancel := context.WithCancel(context.Background())
	request := make(chan uint64, 1)
	done := make(chan error, 1)
	go func() {
		_, err := b.wait(ctx, nil, func(id uint64, _ json.RawMessage) error { request <- id; return nil }, func(int32) {})
		done <- err
	}()
	id := <-request
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("cancel succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("blocked cancel")
	}
	if err := b.complete(id, 7, "tun0", "", func(int32) (int32, error) { t.Fatal("late fd copied"); return 0, nil }); err == nil {
		t.Fatal("late reply accepted")
	}
}

func TestTunReplyCancellationReleasesCopy(t *testing.T) {
	b := tunRequests{pending: make(map[uint64]*tunRequest)}
	ctx, cancel := context.WithCancel(context.Background())
	released := false
	_, err := b.wait(ctx, nil, func(id uint64, _ json.RawMessage) error {
		if err := b.complete(id, 7, "tun0", "", func(int32) (int32, error) { return 42, nil }); err != nil {
			t.Fatal(err)
		}
		cancel()
		return nil
	}, func(fd int32) { released = fd == 42 })
	if err == nil || !released {
		t.Fatalf("copy leaked: %v %v", err, released)
	}
}

func TestTunRequestTimeout(t *testing.T) {
	b := tunRequests{pending: make(map[uint64]*tunRequest)}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	var id uint64
	_, err := b.wait(ctx, nil, func(requestID uint64, _ json.RawMessage) error { id = requestID; return nil }, func(int32) { t.Error("unexpected close") })
	if err != context.DeadlineExceeded {
		t.Fatalf("unexpected timeout: %v", err)
	}
	if _, err = b.get(id); err == nil {
		t.Fatal("expired request still pending")
	}
}
