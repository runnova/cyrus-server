package http

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
)

type sseClient struct {
	userID uuid.UUID
	ch     chan []byte
	done   chan struct{}
	once   sync.Once
}

func (c *sseClient) close() {
	c.once.Do(func() { close(c.done) })
}

type hub struct {
	mu      sync.Mutex
	clients map[uuid.UUID]map[*sseClient]struct{}
	seq     atomic.Uint64
}

func newHub() *hub {
	return &hub{clients: make(map[uuid.UUID]map[*sseClient]struct{})}
}

func (h *hub) subscribe(userID uuid.UUID) (*sseClient, int) {
	client := &sseClient{
		userID: userID,
		ch:     make(chan []byte, 64),
		done:   make(chan struct{}),
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	if h.clients[userID] == nil {
		h.clients[userID] = make(map[*sseClient]struct{})
	}
	h.clients[userID][client] = struct{}{}

	return client, len(h.clients[userID])
}

func (h *hub) unsubscribe(client *sseClient) int {
	h.mu.Lock()
	defer h.mu.Unlock()

	set := h.clients[client.userID]
	delete(set, client)
	remaining := len(set)
	if remaining == 0 {
		delete(h.clients, client.userID)
	}

	client.close()
	return remaining
}

func (h *hub) publish(userID uuid.UUID, eventType string, data any) {
	payload, err := json.Marshal(data)
	if err != nil {
		log.Printf("event marshal error: %v", err)
		return
	}

	id := h.seq.Add(1)
	frame := []byte(fmt.Sprintf("id: %d\nevent: %s\ndata: %s\n\n", id, eventType, payload))

	h.mu.Lock()
	defer h.mu.Unlock()

	for client := range h.clients[userID] {
		select {
		case client.ch <- frame:
		default:
			client.close()
		}
	}
}

func (h *hub) hasClients(userID uuid.UUID) bool {
	h.mu.Lock()
	defer h.mu.Unlock()

	return len(h.clients[userID]) > 0
}

func (h *hub) closeUser(userID uuid.UUID) {
	h.mu.Lock()
	defer h.mu.Unlock()

	for client := range h.clients[userID] {
		client.close()
	}
}

func (s *Server) setPresenceStatus(ctx context.Context, id uuid.UUID, status string) {
	current := presenceData{Status: "OFFLINE"}
	if raw, err := s.loadUserKey(ctx, id, "presence"); err == nil {
		current = parsePresence(raw)
	}
	if current.Status == status {
		return
	}

	encoded, err := json.Marshal(presenceData{Status: status, Text: current.Text})
	if err != nil {
		return
	}
	if err := s.setKey(ctx, id, "presence", encoded); err != nil {
		log.Printf("presence update error: %v", err)
	}
}

func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	uid := userID(r)
	if !s.limits.Allow("user:"+uid.String(), "events:"+uid.String(), 50, time.Minute) {
		writeError(w, http.StatusTooManyRequests, "rate limited")
		return
	}

	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	if _, err := io.WriteString(w, "retry: 3000\n\n"); err != nil {
		return
	}
	flusher.Flush()

	client, count := s.hub.subscribe(uid)
	if count == 1 {
		s.setPresenceStatus(r.Context(), uid, "ONLINE")
	}

	defer func() {
		remaining := s.hub.unsubscribe(client)
		if remaining == 0 {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			s.setPresenceStatus(ctx, uid, "OFFLINE")
			go s.dropIdleConnections(uid)
		}
	}()

	keepAlive := time.NewTicker(20 * time.Second)
	defer keepAlive.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-client.done:
			return
		case frame := <-client.ch:
			if _, err := w.Write(frame); err != nil {
				return
			}
			flusher.Flush()
		case <-keepAlive.C:
			if _, err := io.WriteString(w, ": ping\n\n"); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}
