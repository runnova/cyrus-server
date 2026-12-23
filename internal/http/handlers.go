package http

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strings"
	"time"

	"example.com/go-api/internal/auth"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type registerRequest struct {
	Email    string `json:"email"`
	Username string `json:"username"`
	Password string `json:"password"`
}

type passwordRequest struct {
	Password string `json:"password"`
}

type keyRequest struct {
	Value json.RawMessage `json:"value"`
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if !s.limits.Allow("ip:"+ip, "login:"+ip, 100, time.Hour) {
		writeError(w, http.StatusTooManyRequests, "rate limited")
		return
	}

	var req loginRequest
	if !decodeJSON(w, r, &req) {
		return
	}

	req.Username = strings.TrimSpace(req.Username)
	if req.Username == "" || req.Password == "" {
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}

	var id uuid.UUID
	var passwordHash string
	var banned bool

	err := s.db.QueryRow(r.Context(), `
		SELECT id, password_hash, banned_at IS NOT NULL
		FROM users
		WHERE lower(username) = lower($1)
	`, req.Username).Scan(&id, &passwordHash, &banned)

	if err != nil {
		if err == pgx.ErrNoRows {
			writeError(w, http.StatusUnauthorized, "invalid credentials")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	if !auth.CheckPassword(passwordHash, req.Password) {
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}

	if banned {
		writeError(w, http.StatusForbidden, "account banned")
		return
	}

	var active, activeFromIP int
	err = s.db.QueryRow(r.Context(), `
		SELECT
			(SELECT count(*) FROM sessions WHERE user_id = $1 AND expires_at > now()),
			(SELECT count(*) FROM sessions WHERE user_id = $1 AND expires_at > now() AND ip = $2)
	`, id, ip).Scan(&active, &activeFromIP)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	if active >= 10 || activeFromIP >= 4 {
		writeError(w, http.StatusConflict, "too many active sessions")
		return
	}

	token, tokenHash, err := auth.NewToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	expiry := time.Now().UTC().Add(s.sessionTTL)

	_, err = s.db.Exec(r.Context(), `
		INSERT INTO sessions (id, user_id, token_hash, expires_at, ip, user_agent)
		VALUES ($1, $2, $3, $4, $5, $6)
	`, uuid.New(), id, tokenHash, expiry, ip, r.UserAgent())

	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"token":  token,
		"expiry": expiry,
	})
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	header := strings.Fields(r.Header.Get("Authorization"))
	if len(header) != 2 {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	_, err := s.db.Exec(r.Context(), `
		DELETE FROM sessions
		WHERE token_hash = $1
	`, auth.HashToken(header[1]))

	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) register(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)

	var req registerRequest
	if !decodeJSON(w, r, &req) {
		return
	}

	req.Email = strings.ToLower(strings.TrimSpace(req.Email))
	req.Username = strings.TrimSpace(req.Username)

	if !validUsername(req.Username) || !validEmail(req.Email) || !validPassword(req.Password) {
		writeError(w, http.StatusBadRequest, "invalid registration data")
		return
	}

	if !s.limits.Allow("ip:"+ip, "register:ip:"+ip, 3, 24*time.Hour) {
		writeError(w, http.StatusTooManyRequests, "rate limited")
		return
	}

	if !s.limits.Allow("email:"+req.Email, "register:email:"+req.Email, 3, 24*time.Hour) {
		writeError(w, http.StatusTooManyRequests, "rate limited")
		return
	}

	var registrationBanned bool
	if err := s.db.QueryRow(r.Context(), `
		SELECT
			EXISTS (SELECT 1 FROM banned_usernames WHERE lower(username) = lower($1))
			OR EXISTS (SELECT 1 FROM banned_emails WHERE lower(email) = $2)
	`, req.Username, req.Email).Scan(&registrationBanned); err != nil {
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	if registrationBanned {
		writeError(w, http.StatusForbidden, "registration not allowed")
		return
	}

	passwordHash, err := auth.HashPassword(req.Password)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	tx, err := s.db.Begin(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	defer tx.Rollback(r.Context())

	newID := uuid.New()
	_, err = tx.Exec(r.Context(), `
		INSERT INTO users (id, username, email, password_hash, register_ip)
		VALUES ($1, $2, $3, $4, $5)
	`, newID, req.Username, req.Email, string(passwordHash), ip)

	if err != nil {
		if isUniqueViolation(err, "users_username_lower_idx") {
			writeError(w, http.StatusConflict, "username unavailable")
			return
		}
		if isUniqueViolation(err, "users_email_lower_idx") {
			writeError(w, http.StatusConflict, "email unavailable")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	if err := initUserData(r.Context(), tx, newID, req.Username); err != nil {
		log.Printf("init user data error: %v", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	if err := tx.Commit(r.Context()); err != nil {
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	w.WriteHeader(http.StatusCreated)
}

func (s *Server) deleteMe(w http.ResponseWriter, r *http.Request) {
	if !s.limits.Allow("user:"+userID(r).String(), "delete-me:"+userID(r).String(), 1, time.Hour) {
		writeError(w, http.StatusTooManyRequests, "rate limited")
		return
	}

	var req passwordRequest
	if !decodeJSON(w, r, &req) {
		return
	}

	var passwordHash string
	err := s.db.QueryRow(r.Context(), `
		SELECT password_hash FROM users WHERE id = $1
	`, userID(r)).Scan(&passwordHash)

	if err != nil || !auth.CheckPassword(passwordHash, req.Password) {
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}

	type peerConnection struct {
		id   uuid.UUID
		peer uuid.UUID
	}

	rows, err := s.db.Query(r.Context(), `
		SELECT id, CASE WHEN requester_id = $1 THEN target_id ELSE requester_id END
		FROM connections
		WHERE requester_id = $1 OR target_id = $1
	`, userID(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	var peers []peerConnection
	for rows.Next() {
		var pc peerConnection
		if err := rows.Scan(&pc.id, &pc.peer); err != nil {
			rows.Close()
			writeAPIError(w, err)
			return
		}
		peers = append(peers, pc)
	}
	rows.Close()

	_, err = s.db.Exec(r.Context(), `DELETE FROM users WHERE id = $1`, userID(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	for _, pc := range peers {
		s.hub.publish(pc.peer, "disconnected", map[string]any{"connection_id": pc.id})
	}
	s.hub.closeUser(userID(r))

	w.WriteHeader(http.StatusOK)
}

func (s *Server) getMe(w http.ResponseWriter, r *http.Request) {
	var id uuid.UUID
	var username, email string
	var createdAt time.Time

	err := s.db.QueryRow(r.Context(), `
		SELECT id, username, email, created_at
		FROM users
		WHERE id = $1
	`, userID(r)).Scan(&id, &username, &email, &createdAt)

	if err != nil {
		if err == pgx.ErrNoRows {
			writeError(w, http.StatusNotFound, "user not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	keys, err := s.loadKeys(r.Context(), id)
	if err != nil {
		writeAPIError(w, err)
		return
	}

	authorized, err := s.getUserList(r.Context(), id, "user_lists/authorized")
	if err != nil {
		writeAPIError(w, err)
		return
	}
	blocked, err := s.getUserList(r.Context(), id, "user_lists/blocked")
	if err != nil {
		writeAPIError(w, err)
		return
	}

	var publicKeyValue any
	if raw, ok := keys["public_key"]; ok {
		var key string
		if json.Unmarshal(raw, &key) == nil {
			publicKeyValue = key
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"id":       id,
		"username": username,
		"email":    email,
		"profile": map[string]any{
			"display_name": displayNameFromKeys(keys, username),
			"avatar":       keys["profile/avatar"],
			"banner":       keys["profile/banner"],
			"accent":       keys["profile/accent"],
		},
		"presence":   parsePresence(keys["presence"]),
		"public_key": publicKeyValue,
		"user_lists": map[string]any{
			"authorized": authorized,
			"blocked":    blocked,
		},
		"created_at": createdAt,
	})
}

func (s *Server) listKeys(w http.ResponseWriter, r *http.Request) {
	if !s.limits.Allow("user:"+userID(r).String(), "list-keys:"+userID(r).String(), 100, time.Hour) {
		writeError(w, http.StatusTooManyRequests, "rate limited")
		return
	}

	keys, err := s.loadKeys(r.Context(), userID(r))
	if err != nil {
		log.Printf("list keys error: %v", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"keys": keys})
}

func (s *Server) putKey(w http.ResponseWriter, r *http.Request) {
	if !s.limits.Allow("user:"+userID(r).String(), "put-key:"+userID(r).String(), 25, time.Minute) {
		writeError(w, http.StatusTooManyRequests, "rate limited")
		return
	}

	path := keyPathParam(r)
	if !validKeyPath(path) {
		writeError(w, http.StatusBadRequest, "invalid key path")
		return
	}
	if readOnlyKey(path) {
		writeError(w, http.StatusForbidden, "key is read-only")
		return
	}

	var req keyRequest
	if !decodeJSON(w, r, &req) {
		return
	}

	if len(req.Value) == 0 || len(req.Value) > maxKeyValueBytes || !json.Valid(req.Value) {
		writeError(w, http.StatusBadRequest, "invalid value")
		return
	}

	if path == "presence" {
		var presence presenceData
		if json.Unmarshal(req.Value, &presence) != nil || !validPresence(presence) {
			writeError(w, http.StatusBadRequest, "invalid presence")
			return
		}
		normalized, err := json.Marshal(presence)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal server error")
			return
		}
		req.Value = normalized
	}

	if path == "public_key" {
		var key string
		if json.Unmarshal(req.Value, &key) != nil {
			writeError(w, http.StatusBadRequest, "invalid public_key")
			return
		}
	}

	var used int
	if err := s.db.QueryRow(r.Context(), `
		SELECT COALESCE(SUM(octet_length(key_path) + octet_length(value::text)), 0)
		FROM user_keys
		WHERE user_id = $1 AND key_path <> $2
	`, userID(r), path).Scan(&used); err != nil {
		log.Printf("user space query error: %v", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	if used+len(path)+len(req.Value) > maxUserObjectSize {
		writeError(w, http.StatusRequestEntityTooLarge, "user data limit exceeded")
		return
	}

	var isInsert bool
	err := s.db.QueryRow(r.Context(), `
		INSERT INTO user_keys (user_id, key_path, value)
		VALUES ($1, $2, $3)
		ON CONFLICT (user_id, key_path) DO UPDATE
		SET value = $3
		RETURNING (xmax = 0) AS is_insert
		`, userID(r), path, req.Value).Scan(&isInsert)

	if err != nil {
		log.Printf("PUT key error: %v", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	if isInsert {
		w.WriteHeader(http.StatusCreated)
	} else {
		w.WriteHeader(http.StatusOK)
	}
}

func (s *Server) getKey(w http.ResponseWriter, r *http.Request) {
	path := keyPathParam(r)
	if !validKeyPath(path) {
		writeError(w, http.StatusBadRequest, "invalid key path")
		return
	}

	if !s.limits.Allow("user:"+userID(r).String(), "get-key:"+userID(r).String(), 1000, time.Hour) {
		writeError(w, http.StatusTooManyRequests, "rate limited")
		return
	}

	var value json.RawMessage
	err := s.db.QueryRow(r.Context(), `
		SELECT value
		FROM user_keys
		WHERE user_id = $1 AND key_path = $2
	`, userID(r), path).Scan(&value)

	if err != nil {
		if err == pgx.ErrNoRows {
			writeError(w, http.StatusNotFound, "key not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	writeJSON(w, http.StatusOK, map[string]json.RawMessage{"value": value})
}

func (s *Server) deleteKey(w http.ResponseWriter, r *http.Request) {
	if !s.limits.Allow("user:"+userID(r).String(), "delete-key:"+userID(r).String(), 4, time.Hour) {
		writeError(w, http.StatusTooManyRequests, "rate limited")
		return
	}

	path := keyPathParam(r)
	if !validKeyPath(path) {
		writeError(w, http.StatusBadRequest, "invalid key path")
		return
	}
	if readOnlyKey(path) {
		writeError(w, http.StatusForbidden, "key is read-only")
		return
	}

	result, err := s.db.Exec(r.Context(), `
		DELETE FROM user_keys
		WHERE user_id = $1 AND key_path = $2
	`, userID(r), path)

	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	if result.RowsAffected() == 0 {
		writeError(w, http.StatusNotFound, "key not found")
		return
	}

	w.WriteHeader(http.StatusOK)
}

func decodeJSON(w http.ResponseWriter, r *http.Request, target any) bool {
	defer r.Body.Close()

	r.Body = http.MaxBytesReader(w, r.Body, 1<<16)

	decoder := json.NewDecoder(r.Body)
	if err := decoder.Decode(target); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return false
	}

	return true
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

func isUniqueViolation(err error, constraint string) bool {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code == "23505" && pgErr.ConstraintName == constraint
	}
	return false
}
