package main

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
)

type tunReply struct {
	fd   int32
	name string
	err  error
}

type tunRequest struct {
	ctx       context.Context
	id        uint64
	data      json.RawMessage
	done      chan struct{}
	completed bool
	reply     tunReply
}

type tunRequests struct {
	mu      sync.Mutex
	next    uint64
	pending map[uint64]*tunRequest
}

var tunBridge = tunRequests{pending: make(map[uint64]*tunRequest)}

func (b *tunRequests) wait(ctx context.Context, data json.RawMessage, notify func(uint64, json.RawMessage) error, release func(int32)) (tunReply, error) {
	b.mu.Lock()
	b.next++
	r := &tunRequest{id: b.next, ctx: ctx, data: data, done: make(chan struct{})}
	b.pending[r.id] = r
	b.mu.Unlock()
	if err := notify(r.id, data); err != nil {
		b.mu.Lock()
		delete(b.pending, r.id)
		b.mu.Unlock()
		return tunReply{}, err
	}
	select {
	case <-ctx.Done():
	case <-r.done:
	}
	b.mu.Lock()
	delete(b.pending, r.id)
	reply := r.reply
	err := ctx.Err()
	b.mu.Unlock()
	if err != nil {
		if r.completed && reply.err == nil {
			release(reply.fd)
		}
		return tunReply{}, err
	}
	return reply, reply.err
}

// 在锁内复制 fd，确保取消与回填之间只有一方取得所有权。
func (b *tunRequests) complete(id uint64, fd int32, name, message string, duplicate func(int32) (int32, error)) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	r := b.pending[id]
	if r == nil || r.completed || r.ctx.Err() != nil {
		return fmt.Errorf("TUN request expired or already completed")
	}
	var reply tunReply
	if message != "" {
		reply.err = fmt.Errorf("create system VPN: %s", message)
	} else {
		if fd < 0 || name == "" {
			return fmt.Errorf("valid TUN fd and verified interface name required")
		}
		owned, err := duplicate(fd)
		if err != nil {
			return err
		}
		reply.fd, reply.name = owned, name
	}
	r.reply, r.completed = reply, true
	close(r.done)
	return nil
}

func (b *tunRequests) get(id uint64) (json.RawMessage, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if r := b.pending[id]; r != nil && !r.completed && r.ctx.Err() == nil {
		return append(json.RawMessage(nil), r.data...), nil
	}
	return nil, fmt.Errorf("TUN request not pending")
}
