package main

import (
	"encoding/json"
	"fmt"
	"sync"
	"time"
)

type coreEvent struct {
	Sequence uint64 `json:"sequence"`
	Type     string `json:"type"`
	Data     any    `json:"data,omitempty"`
}

type eventSubscription struct {
	queue chan coreEvent
	done  chan struct{}
}

type eventHub struct {
	mu          sync.Mutex
	nextID      uint64
	sequence    uint64
	subscribers map[uint64]*eventSubscription
}

var events = eventHub{subscribers: make(map[uint64]*eventSubscription)}

func (h *eventHub) contains(id uint64) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.subscribers[id] != nil
}

func (h *eventHub) sendTo(id uint64, kind string, data any) error {
	encoded, err := json.Marshal(data)
	if err != nil {
		return err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	subscriber := h.subscribers[id]
	if subscriber == nil {
		return fmt.Errorf("TUN event subscription closed")
	}
	h.sequence++
	select {
	case subscriber.queue <- coreEvent{Sequence: h.sequence, Type: kind, Data: json.RawMessage(encoded)}:
		return nil
	default:
		return fmt.Errorf("TUN event queue full; drain events before starting")
	}
}

func (h *eventHub) subscribe() uint64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.nextID++
	h.subscribers[h.nextID] = &eventSubscription{queue: make(chan coreEvent, 64), done: make(chan struct{})}
	return h.nextID
}

func (h *eventHub) unsubscribe(id uint64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if subscriber := h.subscribers[id]; subscriber != nil {
		delete(h.subscribers, id)
		close(subscriber.done)
	}
}

func (h *eventHub) publish(kind string, data any) {
	// 将 protobuf 的复用缓冲转换为不可变 JSON，避免投递后被修改。
	encoded, err := json.Marshal(data)
	if err != nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.sequence++
	event := coreEvent{Sequence: h.sequence, Type: kind, Data: json.RawMessage(encoded)}
	for _, subscriber := range h.subscribers {
		select {
		case subscriber.queue <- event:
		default:
			select {
			case <-subscriber.queue:
			default:
			}
			select {
			case subscriber.queue <- event:
			default:
			}
		}
	}
}

func (h *eventHub) next(id uint64, timeout time.Duration) (coreEvent, error) {
	h.mu.Lock()
	subscriber := h.subscribers[id]
	h.mu.Unlock()
	if subscriber == nil {
		return coreEvent{}, fmt.Errorf("unknown subscription")
	}
	if timeout < 0 || timeout > 30*time.Second {
		return coreEvent{}, fmt.Errorf("timeout must be 0..30000 ms")
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-subscriber.done:
		return coreEvent{}, fmt.Errorf("subscription closed")
	case event := <-subscriber.queue:
		return event, nil
	case <-timer.C:
		return coreEvent{Type: "timeout"}, nil
	}
}
