package http

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

type apiError struct {
	status  int
	message string
}

func (e *apiError) Error() string { return e.message }

func writeAPIError(w http.ResponseWriter, err error) {
	var apiErr *apiError
	if errors.As(err, &apiErr) {
		writeError(w, apiErr.status, apiErr.message)
		return
	}
	log.Printf("internal error: %v", err)
	writeError(w, http.StatusInternalServerError, "internal server error")
}

func (s *Server) userByName(ctx context.Context, username string) (uuid.UUID, error) {
	var id uuid.UUID
	err := s.db.QueryRow(ctx, `
		SELECT id FROM users WHERE lower(username) = lower($1)
	`, username).Scan(&id)
	if err == pgx.ErrNoRows {
		return uuid.Nil, &apiError{http.StatusNotFound, "user not found"}
	}
	return id, err
}

func (s *Server) getUserList(ctx context.Context, id uuid.UUID, path string) ([]string, error) {
	raw, err := s.loadUserKey(ctx, id, path)
	if err != nil {
		if err == pgx.ErrNoRows {
			return []string{}, nil
		}
		return nil, err
	}

	var list []string
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, err
	}
	if list == nil {
		list = []string{}
	}
	return list, nil
}

func (s *Server) mutateUserList(ctx context.Context, id uuid.UUID, path string, update func([]string) ([]string, error)) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	raw, err := func() (json.RawMessage, error) {
		var value json.RawMessage
		err := tx.QueryRow(ctx, `
			SELECT value FROM user_keys
			WHERE user_id = $1 AND key_path = $2
			FOR UPDATE
		`, id, path).Scan(&value)
		if err == pgx.ErrNoRows {
			return json.RawMessage(`[]`), nil
		}
		return value, err
	}()
	if err != nil {
		return err
	}

	var list []string
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &list); err != nil {
			return err
		}
	}

	newList, err := update(list)
	if err != nil {
		return err
	}
	if newList == nil {
		newList = []string{}
	}

	encoded, err := json.Marshal(newList)
	if err != nil {
		return err
	}

	if _, err := tx.Exec(ctx, `
		INSERT INTO user_keys (user_id, key_path, value)
		VALUES ($1, $2, $3)
		ON CONFLICT (user_id, key_path) DO UPDATE
		SET value = $3
	`, id, path, encoded); err != nil {
		return err
	}

	return tx.Commit(ctx)
}

func containsFold(list []string, name string) bool {
	for _, item := range list {
		if strings.EqualFold(item, name) {
			return true
		}
	}
	return false
}

func removeFold(list []string, name string) ([]string, bool) {
	out := make([]string, 0, len(list))
	removed := false
	for _, item := range list {
		if strings.EqualFold(item, name) {
			removed = true
			continue
		}
		out = append(out, item)
	}
	return out, removed
}

func parsePresence(raw json.RawMessage) presenceData {
	var presence presenceData
	if len(raw) > 0 && json.Unmarshal(raw, &presence) == nil && validPresence(presence) {
		return presence
	}
	return presenceData{Status: "OFFLINE"}
}

func displayNameFromKeys(keys map[string]json.RawMessage, fallback string) string {
	raw, ok := keys["profile/display_name"]
	if !ok {
		return fallback
	}
	var name string
	if json.Unmarshal(raw, &name) != nil || name == "" {
		return fallback
	}
	return name
}

func publicKey(path string) bool {
	switch path {
	case "profile/display_name", "profile/avatar", "profile/banner", "profile/accent", "presence", "public_key":
		return true
	}
	return strings.HasPrefix(path, "public/")
}

func (s *Server) getUser(w http.ResponseWriter, r *http.Request) {
	if !s.limits.Allow("user:"+userID(r).String(), "get-user:"+userID(r).String(), 30, time.Minute) {
		writeError(w, http.StatusTooManyRequests, "rate limited")
		return
	}

	id, err := s.userByName(r.Context(), chi.URLParam(r, "username"))
	if err != nil {
		writeAPIError(w, err)
		return
	}

	keys, err := s.loadKeys(r.Context(), id)
	if err != nil {
		writeAPIError(w, err)
		return
	}

	var username string
	if err := s.db.QueryRow(r.Context(), `SELECT username FROM users WHERE id = $1`, id).Scan(&username); err != nil {
		writeAPIError(w, err)
		return
	}

	var createdAt any
	var created time.Time
	if err := s.db.QueryRow(r.Context(), `SELECT created_at FROM users WHERE id = $1`, id).Scan(&created); err == nil {
		createdAt = created
	}

	var publicKeyValue any
	if raw, ok := keys["public_key"]; ok {
		var key string
		if json.Unmarshal(raw, &key) == nil {
			publicKeyValue = key
		}
	}

	presence := parsePresence(keys["presence"])

	writeJSON(w, http.StatusOK, map[string]any{
		"username":     username,
		"display_name": displayNameFromKeys(keys, username),
		"avatar":       keys["profile/avatar"],
		"banner":       keys["profile/banner"],
		"accent":       keys["profile/accent"],
		"presence":     presence,
		"created_at":   createdAt,
		"public_key":   publicKeyValue,
	})
}

func (s *Server) getUserKey(w http.ResponseWriter, r *http.Request) {
	if !s.limits.Allow("user:"+userID(r).String(), "get-user-key:"+userID(r).String(), 30, time.Minute) {
		writeError(w, http.StatusTooManyRequests, "rate limited")
		return
	}

	path := keyPathParam(r)
	if !validKeyPath(path) || !publicKey(path) {
		writeError(w, http.StatusNotFound, "key not found")
		return
	}

	id, err := s.userByName(r.Context(), chi.URLParam(r, "username"))
	if err != nil {
		writeAPIError(w, err)
		return
	}

	value, err := s.loadUserKey(r.Context(), id, path)
	if err != nil {
		if err == pgx.ErrNoRows {
			writeError(w, http.StatusNotFound, "key not found")
			return
		}
		writeAPIError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]json.RawMessage{"value": value})
}

func (s *Server) setPresence(w http.ResponseWriter, r *http.Request) {
	if !s.limits.Allow("user:"+userID(r).String(), "presence:"+userID(r).String(), 25, time.Minute) {
		writeError(w, http.StatusTooManyRequests, "rate limited")
		return
	}

	var req presenceData
	if !decodeJSON(w, r, &req) {
		return
	}
	if !validPresence(req) {
		writeError(w, http.StatusBadRequest, "invalid presence")
		return
	}

	current := presenceData{Status: "OFFLINE"}
	if raw, err := s.loadUserKey(r.Context(), userID(r), "presence"); err == nil {
		current = parsePresence(raw)
	}

	text := current.Text
	if req.Text != nil {
		text = req.Text
	}

	presence := presenceData{Status: req.Status, Text: text}
	encoded, err := json.Marshal(presence)
	if err != nil {
		writeAPIError(w, err)
		return
	}

	if err := s.setKey(r.Context(), userID(r), "presence", encoded); err != nil {
		writeAPIError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, presence)
}

func (s *Server) setKey(ctx context.Context, id uuid.UUID, path string, value []byte) error {
	_, err := s.db.Exec(ctx, `
		INSERT INTO user_keys (user_id, key_path, value)
		VALUES ($1, $2, $3)
		ON CONFLICT (user_id, key_path) DO UPDATE
		SET value = $3
	`, id, path, value)
	return err
}

func (s *Server) getAuthorized(w http.ResponseWriter, r *http.Request) {
	if !s.limits.Allow("user:"+userID(r).String(), "authorized:"+userID(r).String(), 30, time.Minute) {
		writeError(w, http.StatusTooManyRequests, "rate limited")
		return
	}

	list, err := s.getUserList(r.Context(), userID(r), "user_lists/authorized")
	if err != nil {
		writeAPIError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"users": list})
}

func (s *Server) getBlocked(w http.ResponseWriter, r *http.Request) {
	if !s.limits.Allow("user:"+userID(r).String(), "blocked:"+userID(r).String(), 30, time.Minute) {
		writeError(w, http.StatusTooManyRequests, "rate limited")
		return
	}

	list, err := s.getUserList(r.Context(), userID(r), "user_lists/blocked")
	if err != nil {
		writeAPIError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"users": list})
}

func (s *Server) authorizeUser(w http.ResponseWriter, r *http.Request) {
	if !s.limits.Allow("user:"+userID(r).String(), "authorize:"+userID(r).String(), 25, time.Minute) {
		writeError(w, http.StatusTooManyRequests, "rate limited")
		return
	}

	targetName := chi.URLParam(r, "username")
	targetID, err := s.userByName(r.Context(), targetName)
	if err != nil {
		writeAPIError(w, err)
		return
	}
	if targetID == userID(r) {
		writeError(w, http.StatusBadRequest, "cannot authorize yourself")
		return
	}

	var canonical string
	if err := s.db.QueryRow(r.Context(), `SELECT username FROM users WHERE id = $1`, targetID).Scan(&canonical); err != nil {
		writeAPIError(w, err)
		return
	}

	blocked, err := s.getUserList(r.Context(), userID(r), "user_lists/blocked")
	if err != nil {
		writeAPIError(w, err)
		return
	}
	if containsFold(blocked, canonical) {
		writeError(w, http.StatusConflict, "user is blocked")
		return
	}

	err = s.mutateUserList(r.Context(), userID(r), "user_lists/authorized", func(list []string) ([]string, error) {
		if containsFold(list, canonical) {
			return nil, &apiError{http.StatusConflict, "user already authorized"}
		}
		return append(list, canonical), nil
	})
	if err != nil {
		writeAPIError(w, err)
		return
	}

	w.WriteHeader(http.StatusCreated)
}

func (s *Server) unauthorizeUser(w http.ResponseWriter, r *http.Request) {
	if !s.limits.Allow("user:"+userID(r).String(), "authorize:"+userID(r).String(), 25, time.Minute) {
		writeError(w, http.StatusTooManyRequests, "rate limited")
		return
	}

	targetName := chi.URLParam(r, "username")
	if _, err := s.userByName(r.Context(), targetName); err != nil {
		writeAPIError(w, err)
		return
	}

	err := s.mutateUserList(r.Context(), userID(r), "user_lists/authorized", func(list []string) ([]string, error) {
		out, removed := removeFold(list, targetName)
		if !removed {
			return nil, &apiError{http.StatusNotFound, "user is not authorized"}
		}
		return out, nil
	})
	if err != nil {
		writeAPIError(w, err)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) blockUser(w http.ResponseWriter, r *http.Request) {
	if !s.limits.Allow("user:"+userID(r).String(), "block:"+userID(r).String(), 25, time.Minute) {
		writeError(w, http.StatusTooManyRequests, "rate limited")
		return
	}

	targetName := chi.URLParam(r, "username")
	targetID, err := s.userByName(r.Context(), targetName)
	if err != nil {
		writeAPIError(w, err)
		return
	}
	if targetID == userID(r) {
		writeError(w, http.StatusBadRequest, "cannot block yourself")
		return
	}

	var canonical string
	if err := s.db.QueryRow(r.Context(), `SELECT username FROM users WHERE id = $1`, targetID).Scan(&canonical); err != nil {
		writeAPIError(w, err)
		return
	}

	err = s.mutateUserList(r.Context(), userID(r), "user_lists/blocked", func(list []string) ([]string, error) {
		if containsFold(list, canonical) {
			return nil, &apiError{http.StatusConflict, "user already blocked"}
		}
		return append(list, canonical), nil
	})
	if err != nil {
		writeAPIError(w, err)
		return
	}

	if err := s.mutateUserList(r.Context(), userID(r), "user_lists/authorized", func(list []string) ([]string, error) {
		out, _ := removeFold(list, canonical)
		return out, nil
	}); err != nil {
		writeAPIError(w, err)
		return
	}

	rows, err := s.db.Query(r.Context(), `
		SELECT id FROM connections
		WHERE requester_id = $1 AND target_id = $2
		   OR requester_id = $2 AND target_id = $1
	`, userID(r), targetID)
	if err != nil {
		writeAPIError(w, err)
		return
	}
	var purged []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			writeAPIError(w, err)
			return
		}
		purged = append(purged, id)
	}
	rows.Close()

	if _, err := s.db.Exec(r.Context(), `
		DELETE FROM connections
		WHERE requester_id = $1 AND target_id = $2
		   OR requester_id = $2 AND target_id = $1
	`, userID(r), targetID); err != nil {
		writeAPIError(w, err)
		return
	}

	for _, id := range purged {
		s.hub.publish(targetID, "disconnected", map[string]any{"connection_id": id})
	}

	w.WriteHeader(http.StatusCreated)
}

func (s *Server) unblockUser(w http.ResponseWriter, r *http.Request) {
	if !s.limits.Allow("user:"+userID(r).String(), "block:"+userID(r).String(), 25, time.Minute) {
		writeError(w, http.StatusTooManyRequests, "rate limited")
		return
	}

	targetName := chi.URLParam(r, "username")
	if _, err := s.userByName(r.Context(), targetName); err != nil {
		writeAPIError(w, err)
		return
	}

	err := s.mutateUserList(r.Context(), userID(r), "user_lists/blocked", func(list []string) ([]string, error) {
		out, removed := removeFold(list, targetName)
		if !removed {
			return nil, &apiError{http.StatusNotFound, "user is not blocked"}
		}
		return out, nil
	})
	if err != nil {
		writeAPIError(w, err)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}
