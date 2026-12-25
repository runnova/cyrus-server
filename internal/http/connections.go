package http

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

type connection struct {
	ID          uuid.UUID
	RequesterID uuid.UUID
	TargetID    uuid.UUID
	Status      string
}

type signalRequest struct {
	ConnectionID uuid.UUID       `json:"connection_id"`
	Payload      json.RawMessage `json:"payload"`
}

func (s *Server) loadConnection(ctx context.Context, id uuid.UUID) (connection, error) {
	var c connection
	err := s.db.QueryRow(ctx, `
		SELECT id, requester_id, target_id, status
		FROM connections
		WHERE id = $1
	`, id).Scan(&c.ID, &c.RequesterID, &c.TargetID, &c.Status)
	if err == pgx.ErrNoRows {
		return c, &apiError{http.StatusNotFound, "connection not found"}
	}
	return c, err
}

func (s *Server) usernameByID(ctx context.Context, id uuid.UUID) (string, error) {
	var username string
	err := s.db.QueryRow(ctx, `SELECT username FROM users WHERE id = $1`, id).Scan(&username)
	if err == pgx.ErrNoRows {
		return "", &apiError{http.StatusNotFound, "user not found"}
	}
	return username, err
}

func (s *Server) connect(w http.ResponseWriter, r *http.Request) {
	uid := userID(r)
	if !s.limits.Allow("user:"+uid.String(), "connect:"+uid.String(), 25, time.Hour) {
		writeError(w, http.StatusTooManyRequests, "rate limited")
		return
	}

	targetID, err := s.userByName(r.Context(), chi.URLParam(r, "username"))
	if err != nil {
		writeAPIError(w, err)
		return
	}
	if targetID == uid {
		writeError(w, http.StatusBadRequest, "cannot connect to yourself")
		return
	}

	callerName, err := s.usernameByID(r.Context(), uid)
	if err != nil {
		writeAPIError(w, err)
		return
	}
	targetName, err := s.usernameByID(r.Context(), targetID)
	if err != nil {
		writeAPIError(w, err)
		return
	}

	authorized, err := s.getUserList(r.Context(), targetID, "user_lists/authorized")
	if err != nil {
		writeAPIError(w, err)
		return
	}
	if !containsFold(authorized, callerName) {
		writeError(w, http.StatusForbidden, "not authorized")
		return
	}

	callerBlocked, err := s.getUserList(r.Context(), uid, "user_lists/blocked")
	if err != nil {
		writeAPIError(w, err)
		return
	}
	targetBlocked, err := s.getUserList(r.Context(), targetID, "user_lists/blocked")
	if err != nil {
		writeAPIError(w, err)
		return
	}
	if containsFold(callerBlocked, targetName) || containsFold(targetBlocked, callerName) {
		writeError(w, http.StatusConflict, "user is blocked")
		return
	}

	var busy bool
	err = s.db.QueryRow(r.Context(), `
		SELECT EXISTS (
			SELECT 1 FROM connections
			WHERE status IN ('pending', 'accepted')
				AND (requester_id IN ($1, $2) OR target_id IN ($1, $2))
		)
	`, uid, targetID).Scan(&busy)
	if err != nil {
		writeAPIError(w, err)
		return
	}
	if busy {
		writeError(w, http.StatusConflict, "user is busy")
		return
	}

	id := uuid.New()
	_, err = s.db.Exec(r.Context(), `
		INSERT INTO connections (id, requester_id, target_id, status)
		VALUES ($1, $2, $3, 'pending')
	`, id, uid, targetID)
	if err != nil {
		if isUniqueViolation(err, "connections_pair_idx") {
			writeError(w, http.StatusConflict, "user is busy")
			return
		}
		writeAPIError(w, err)
		return
	}

	s.hub.publish(targetID, "invited", map[string]any{
		"connection_id": id,
		"from":          callerName,
	})

	writeJSON(w, http.StatusCreated, map[string]any{"connection_id": id})
}

func (s *Server) acceptConnection(w http.ResponseWriter, r *http.Request) {
	uid := userID(r)
	if !s.limits.Allow("user:"+uid.String(), "accept:"+uid.String(), 30, time.Minute) {
		writeError(w, http.StatusTooManyRequests, "rate limited")
		return
	}

	id, err := uuid.Parse(chi.URLParam(r, "connection_id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "connection not found")
		return
	}

	c, err := s.loadConnection(r.Context(), id)
	if err != nil {
		writeAPIError(w, err)
		return
	}
	if c.TargetID != uid {
		writeError(w, http.StatusNotFound, "connection not found")
		return
	}
	if c.Status != "pending" {
		writeError(w, http.StatusConflict, "connection is not pending")
		return
	}

	_, err = s.db.Exec(r.Context(), `
		UPDATE connections
		SET status = 'accepted', accepted_at = now()
		WHERE id = $1 AND status = 'pending'
	`, id)
	if err != nil {
		writeAPIError(w, err)
		return
	}

	peer, err := s.usernameByID(r.Context(), c.RequesterID)
	if err != nil {
		writeAPIError(w, err)
		return
	}

	s.hub.publish(c.RequesterID, "accepted", map[string]any{
		"connection_id": id,
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"connection_id": id,
		"peer":          map[string]any{"username": peer},
	})
}

func (s *Server) rejectConnection(w http.ResponseWriter, r *http.Request) {
	uid := userID(r)
	if !s.limits.Allow("user:"+uid.String(), "reject:"+uid.String(), 30, time.Minute) {
		writeError(w, http.StatusTooManyRequests, "rate limited")
		return
	}

	id, err := uuid.Parse(chi.URLParam(r, "connection_id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "connection not found")
		return
	}

	c, err := s.loadConnection(r.Context(), id)
	if err != nil {
		writeAPIError(w, err)
		return
	}
	if c.TargetID != uid {
		writeError(w, http.StatusNotFound, "connection not found")
		return
	}
	if c.Status != "pending" {
		writeError(w, http.StatusConflict, "connection is not pending")
		return
	}

	if _, err := s.db.Exec(r.Context(), `DELETE FROM connections WHERE id = $1`, id); err != nil {
		writeAPIError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"connection_id": id})
}

func (s *Server) deleteConnection(w http.ResponseWriter, r *http.Request) {
	uid := userID(r)
	if !s.limits.Allow("user:"+uid.String(), "disconnect:"+uid.String(), 50, time.Hour) {
		writeError(w, http.StatusTooManyRequests, "rate limited")
		return
	}

	id, err := uuid.Parse(chi.URLParam(r, "connection_id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "connection not found")
		return
	}

	c, err := s.loadConnection(r.Context(), id)
	if err != nil {
		writeAPIError(w, err)
		return
	}
	if c.RequesterID != uid && c.TargetID != uid {
		writeError(w, http.StatusNotFound, "connection not found")
		return
	}

	if _, err := s.db.Exec(r.Context(), `DELETE FROM connections WHERE id = $1`, id); err != nil {
		writeAPIError(w, err)
		return
	}

	peer := c.TargetID
	if c.TargetID == uid {
		peer = c.RequesterID
	}
	s.hub.publish(peer, "disconnected", map[string]any{"connection_id": id})

	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) signal(w http.ResponseWriter, r *http.Request) {
	uid := userID(r)
	if !s.limits.Allow("user:"+uid.String(), "signal:"+uid.String(), 30, time.Minute) {
		writeError(w, http.StatusTooManyRequests, "rate limited")
		return
	}

	var req signalRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.ConnectionID == uuid.Nil || len(req.Payload) == 0 || !json.Valid(req.Payload) {
		writeError(w, http.StatusBadRequest, "invalid signal")
		return
	}

	c, err := s.loadConnection(r.Context(), req.ConnectionID)
	if err != nil {
		writeAPIError(w, err)
		return
	}
	if c.RequesterID != uid && c.TargetID != uid {
		writeError(w, http.StatusNotFound, "connection not found")
		return
	}
	if c.Status != "accepted" {
		writeError(w, http.StatusConflict, "connection is not accepted")
		return
	}

	peer := c.TargetID
	if c.TargetID == uid {
		peer = c.RequesterID
	}

	s.hub.publish(peer, "signal", map[string]any{
		"connection_id": c.ID,
		"payload":       req.Payload,
	})

	writeJSON(w, http.StatusOK, map[string]any{"connection_id": c.ID})
}

const idleConnectionGrace = 15 * time.Second

func (s *Server) dropIdleConnections(uid uuid.UUID) {
	time.Sleep(idleConnectionGrace)
	if s.hub.hasClients(uid) {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	s.dropConnections(ctx, uid)
}

func (s *Server) dropConnections(ctx context.Context, uid uuid.UUID) {
	rows, err := s.db.Query(ctx, `
		SELECT id, requester_id, target_id FROM connections
		WHERE status IN ('pending', 'accepted') AND (requester_id = $1 OR target_id = $1)
	`, uid)
	if err != nil {
		return
	}
	type dropped struct{ id, peer uuid.UUID }
	var list []dropped
	for rows.Next() {
		var id, requester, target uuid.UUID
		if err := rows.Scan(&id, &requester, &target); err != nil {
			rows.Close()
			return
		}
		peer := target
		if target == uid {
			peer = requester
		}
		list = append(list, dropped{id, peer})
	}
	rows.Close()
	if len(list) == 0 {
		return
	}

	if _, err := s.db.Exec(ctx, `
		DELETE FROM connections
		WHERE status IN ('pending', 'accepted') AND (requester_id = $1 OR target_id = $1)
	`, uid); err != nil {
		log.Printf("drop connections error: %v", err)
		return
	}

	for _, d := range list {
		s.hub.publish(d.peer, "disconnected", map[string]any{"connection_id": d.id})
	}
}
