package http

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strings"
	"time"

	"example.com/go-api/internal/auth"

	"github.com/go-chi/chi/v5"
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
	if !s.limits.Allow("login:"+clientIP(r), 100, time.Hour) {
		writeError(w, http.StatusTooManyRequests, "rate limited")
		return
	}

	var req loginRequest
	if !decodeJSON(w, r, &req) {
		return
	}

	var id uuid.UUID
	var passwordHash string

	err := s.db.QueryRow(r.Context(), `
		SELECT id, password_hash
		FROM users
		WHERE username = $1
	`, strings.TrimSpace(req.Username)).Scan(&id, &passwordHash)

	if err != nil || !auth.CheckPassword(passwordHash, req.Password) {
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}

	token, tokenHash, err := auth.NewToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	expiry := time.Now().UTC().Add(s.sessionTTL)

	_, err = s.db.Exec(r.Context(), `
		INSERT INTO sessions (id, user_id, token_hash, expires_at)
		VALUES ($1, $2, $3, $4)
	`, uuid.New(), id, tokenHash, expiry)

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

	req.Email = strings.TrimSpace(req.Email)
	req.Username = strings.TrimSpace(req.Username)

	if req.Email == "" || req.Username == "" || len(req.Password) < 8 || len(req.Username) > 64 || len(req.Email) > 320 {
		writeError(w, http.StatusBadRequest, "invalid registration data")
		return
	}

	if !s.limits.Allow("register:ip:"+ip, 3, 24*time.Hour) {
		writeError(w, http.StatusTooManyRequests, "rate limited")
		return
	}

	if !s.limits.Allow("register:email:"+strings.ToLower(req.Email), 3, 24*time.Hour) {
		writeError(w, http.StatusTooManyRequests, "rate limited")
		return
	}

	passwordHash, err := auth.HashPassword(req.Password)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	_, err = s.db.Exec(r.Context(), `
		INSERT INTO users (id, username, email, password_hash)
		VALUES ($1, $2, $3, $4)
	`, uuid.New(), req.Username, req.Email, string(passwordHash))

	if err != nil {
		if isUniqueViolation(err, "users_username_key") {
			writeError(w, http.StatusConflict, "username unavailable")
			return
		}
		if isUniqueViolation(err, "users_email_key") {
			writeError(w, http.StatusConflict, "email unavailable")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	w.WriteHeader(http.StatusCreated)
}

func (s *Server) deleteMe(w http.ResponseWriter, r *http.Request) {
	if !s.limits.Allow("delete-me:"+userID(r).String(), 1, time.Hour) {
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

	_, err = s.db.Exec(r.Context(), `DELETE FROM users WHERE id = $1`, userID(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}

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

	writeJSON(w, http.StatusOK, map[string]any{
		"id":         id,
		"username":   username,
		"email":      email,
		"created_at": createdAt,
	})
}

func (s *Server) listKeys(w http.ResponseWriter, r *http.Request) {
	if !s.limits.Allow("list-keys:"+userID(r).String(), 100, time.Hour) {
		writeError(w, http.StatusTooManyRequests, "rate limited")
		return
	}

	rows, err := s.db.Query(r.Context(), `
		SELECT key_path, value
		FROM user_keys
		WHERE user_id = $1
		ORDER BY key_path
	`, userID(r))

	if err != nil {
		log.Printf("list keys query error: %v", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	defer rows.Close()

	keys := make(map[string]json.RawMessage)
	for rows.Next() {
		var path string
		var value json.RawMessage
		if err := rows.Scan(&path, &value); err != nil {
			log.Printf("list keys scan error: %v", err)
			writeError(w, http.StatusInternalServerError, "internal server error")
			return
		}
		keys[path] = value
	}

	if err := rows.Err(); err != nil {
		log.Printf("list keys iteration error: %v", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"keys": keys})
}

func (s *Server) putKey(w http.ResponseWriter, r *http.Request) {
	if !s.limits.Allow("put-key:"+userID(r).String(), 25, time.Minute) {
		writeError(w, http.StatusTooManyRequests, "rate limited")
		return
	}

	path := chi.URLParam(r, "key_path")
	if !validKeyPath(path) {
		writeError(w, http.StatusBadRequest, "invalid key path")
		return
	}

	var req keyRequest
	if !decodeJSON(w, r, &req) {
		return
	}

	if len(req.Value) == 0 || !json.Valid(req.Value) {
		writeError(w, http.StatusBadRequest, "invalid value")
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
	path := chi.URLParam(r, "key_path")
	if !validKeyPath(path) {
		writeError(w, http.StatusBadRequest, "invalid key path")
		return
	}

	if !s.limits.Allow("get-key:"+userID(r).String(), 1000, time.Hour) {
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
	if !s.limits.Allow("delete-key:"+userID(r).String(), 4, time.Hour) {
		writeError(w, http.StatusTooManyRequests, "rate limited")
		return
	}

	path := chi.URLParam(r, "key_path")
	if !validKeyPath(path) {
		writeError(w, http.StatusBadRequest, "invalid key path")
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

func validKeyPath(path string) bool {
	if path == "" || len(path) > 512 || strings.HasPrefix(path, "/") || strings.HasSuffix(path, "/") {
		return false
	}

	for _, part := range strings.Split(path, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}

	return true
}

func decodeJSON(w http.ResponseWriter, r *http.Request, target any) bool {
	defer r.Body.Close()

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
