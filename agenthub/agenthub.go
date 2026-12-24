// Package agenthub is a process-wide registry of live agent push channels. It
// lets the server deliver a dispatched task to a connected agent INSTANTLY over
// the agent's persistent outbound WebSocket, instead of waiting for the agent's
// next poll. If the agent isn't connected, Push reports false and the task is
// still picked up on the agent's next poll (the offline fallback).
//
// This is the real-time half of the RMM-style command-and-control model: agents
// hold one outbound connection; the server pushes down it. No inbound ports.
package agenthub

import "sync"

// Hub maps an agent ID to its push channel (set while the agent's WebSocket is
// connected).
type Hub struct {
	mu    sync.RWMutex
	conns map[string]chan []byte
}

// Default is the process-wide hub shared by the API and web dispatch paths.
var Default = &Hub{conns: make(map[string]chan []byte)}

// Register opens a push channel for an agent and returns it plus an unregister
// func to call when the connection closes. A buffered channel avoids blocking
// the dispatcher if the agent's writer is briefly busy.
func (h *Hub) Register(agentID string) (<-chan []byte, func()) {
	ch := make(chan []byte, 16)
	h.mu.Lock()
	// If a stale connection exists for this agent, drop it.
	if old, ok := h.conns[agentID]; ok {
		close(old)
	}
	h.conns[agentID] = ch
	h.mu.Unlock()

	return ch, func() {
		h.mu.Lock()
		if cur, ok := h.conns[agentID]; ok && cur == ch {
			delete(h.conns, agentID)
			close(ch)
		}
		h.mu.Unlock()
	}
}

// Push delivers a message to a connected agent. Returns true if the agent was
// connected and the message was queued, false otherwise (caller relies on the
// agent's poll fallback). Non-blocking: a full buffer also returns false.
func (h *Hub) Push(agentID string, msg []byte) bool {
	h.mu.RLock()
	ch, ok := h.conns[agentID]
	h.mu.RUnlock()
	if !ok {
		return false
	}
	select {
	case ch <- msg:
		return true
	default:
		return false
	}
}

// Online reports whether an agent currently has a live push channel.
func (h *Hub) Online(agentID string) bool {
	h.mu.RLock()
	_, ok := h.conns[agentID]
	h.mu.RUnlock()
	return ok
}

// Count returns the number of currently-connected agents.
func (h *Hub) Count() int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.conns)
}

// Broadcast delivers msg to every connected agent in agentIDs (non-blocking)
// and returns the count of agents that received the message.
func (h *Hub) Broadcast(agentIDs []string, msg []byte) int {
	if len(agentIDs) == 0 {
		return 0
	}
	delivered := 0
	for _, id := range agentIDs {
		if h.Push(id, msg) {
			delivered++
		}
	}
	return delivered
}

// OnlineIDs returns a snapshot of all currently connected agent IDs.
func (h *Hub) OnlineIDs() []string {
	h.mu.RLock()
	defer h.mu.RUnlock()
	ids := make([]string, 0, len(h.conns))
	for id := range h.conns {
		ids = append(ids, id)
	}
	return ids
}
