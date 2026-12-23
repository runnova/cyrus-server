package http

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed admin.html
var adminPage []byte

type ipBans struct {
	mu     sync.RWMutex
	blocks map[string]bool
}

func newIPBans() *ipBans {
	return &ipBans{blocks: make(map[string]bool)}
}

func (b *ipBans) isBlocked(ip string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.blocks[ip]
}

func (b *ipBans) add(ip string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.blocks[ip] = true
}

func (b *ipBans) remove(ip string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.blocks, ip)
}

func (b *ipBans) count() int {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return len(b.blocks)
}

func (b *ipBans) replace(ips []string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.blocks = make(map[string]bool, len(ips))
	for _, ip := range ips {
		b.blocks[ip] = true
	}
}

type Server struct {
	db         *pgxpool.Pool
	sessionTTL time.Duration
	limits     *RateLimiter
	bans       *ipBans
	hub        *hub
	paused     atomic.Bool
}

func (s *Server) loadBans(ctx context.Context) error {
	rows, err := s.db.Query(ctx, `SELECT ip FROM ip_bans`)
	if err != nil {
		return err
	}
	ips, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	s.bans.replace(ips)
	return nil
}

func (s *Server) gate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := clientIP(r)
		if s.bans.isBlocked(ip) {
			writeError(w, http.StatusForbidden, "IP banned")
			return
		}
		if s.paused.Load() {
			w.Header().Set("Retry-After", "60")
			writeError(w, http.StatusServiceUnavailable, "service paused")
			return
		}
		next.ServeHTTP(w, r)
	})
}

type sessionRow struct {
	ID          uuid.UUID `json:"id"`
	UserID      uuid.UUID `json:"user_id"`
	Username    string    `json:"username"`
	IP          string    `json:"ip"`
	CreatedAt   time.Time `json:"created_at"`
	ExpiresAt   time.Time `json:"expires_at"`
	RateLimited bool      `json:"rate_limited"`
}

type userRow struct {
	ID          uuid.UUID  `json:"id"`
	Username    string     `json:"username"`
	Email       string     `json:"email"`
	CreatedAt   time.Time  `json:"created_at"`
	RegisterIP  string     `json:"register_ip"`
	BannedAt    *time.Time `json:"banned_at"`
	Sessions    int        `json:"sessions"`
	IPs         []string   `json:"ips"`
	RateLimited bool       `json:"rate_limited"`
}

type ipBanRow struct {
	IP        string    `json:"ip"`
	Reason    string    `json:"reason"`
	CreatedAt time.Time `json:"created_at"`
}

type usernameRequest struct {
	Username string `json:"username"`
}

type sessionIDRequest struct {
	ID uuid.UUID `json:"id"`
}

type ipRequest struct {
	IP     string `json:"ip"`
	Reason string `json:"reason"`
}

func queryList[T any](ctx context.Context, db *pgxpool.Pool, query string, args ...any) ([]T, error) {
	rows, err := db.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, pgx.RowToStructByPos[T])
	if err != nil {
		return nil, err
	}
	if out == nil {
		out = []T{}
	}
	return out, nil
}

func (s *Server) adminRouter(token string) http.Handler {
	want := sha256.Sum256([]byte(token))

	guard := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !s.limits.Allow("ip:"+clientIP(r), "admin:"+clientIP(r), 300, time.Minute) {
				writeError(w, http.StatusTooManyRequests, "rate limited")
				return
			}
			parts := strings.Fields(r.Header.Get("Authorization"))
			if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
				writeError(w, http.StatusUnauthorized, "unauthorized")
				return
			}
			got := sha256.Sum256([]byte(parts[1]))
			if subtle.ConstantTimeCompare(got[:], want[:]) != 1 {
				writeError(w, http.StatusUnauthorized, "unauthorized")
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
			next.ServeHTTP(w, r)
		})
	}

	r := chi.NewRouter()

	r.Get("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; connect-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; frame-ancestors 'none'")
		_, _ = w.Write(adminPage)
	})

	r.Route("/api", func(r chi.Router) {
		r.Use(guard)
		r.Get("/stats", s.adminStats)
		r.Get("/sessions", s.adminSessions)
		r.Get("/users", s.adminUsers)
		r.Get("/ips", s.adminIPBans)
		r.Post("/sessions/end", s.adminEndSession)
		r.Post("/sessions/purge", s.adminPurgeSessions)
		r.Post("/users/kick", s.adminKickUser)
		r.Post("/users/ban", s.adminBanUser)
		r.Post("/users/unban", s.adminUnbanUser)
		r.Post("/ratelimits/reset", s.adminResetRateLimit)
		r.Post("/ips/ban", s.adminBanIP)
		r.Post("/ips/unban", s.adminUnbanIP)
		r.Post("/pause", func(w http.ResponseWriter, r *http.Request) {
			s.paused.Store(true)
			w.WriteHeader(http.StatusNoContent)
		})
		r.Post("/resume", func(w http.ResponseWriter, r *http.Request) {
			s.paused.Store(false)
			w.WriteHeader(http.StatusNoContent)
		})
	})

	return r
}

func (s *Server) adminStats(w http.ResponseWriter, r *http.Request) {
	var sessions, usersOnline, users, bannedUsers int
	err := s.db.QueryRow(r.Context(), `
		SELECT
			(SELECT count(*) FROM sessions WHERE expires_at > now()),
			(SELECT count(DISTINCT user_id) FROM sessions WHERE expires_at > now()),
			(SELECT count(*) FROM users),
			(SELECT count(*) FROM users WHERE banned_at IS NOT NULL)
	`).Scan(&sessions, &usersOnline, &users, &bannedUsers)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"sessions":     sessions,
		"users_online": usersOnline,
		"users":        users,
		"banned_users": bannedUsers,
		"banned_ips":   s.bans.count(),
		"paused":       s.paused.Load(),
	})
}

func (s *Server) adminSessions(w http.ResponseWriter, r *http.Request) {
	rows, err := queryList[sessionRow](r.Context(), s.db, `
		SELECT s.id, s.user_id, u.username, s.ip, s.created_at, s.expires_at, false
		FROM sessions s
		JOIN users u ON u.id = s.user_id
		WHERE s.expires_at > now()
		ORDER BY s.created_at DESC
		LIMIT 500
	`)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	for i := range rows {
		rows[i].RateLimited = s.limits.Limited("user:" + rows[i].UserID.String())
	}
	writeJSON(w, http.StatusOK, rows)
}

func (s *Server) adminUsers(w http.ResponseWriter, r *http.Request) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))

	rows, err := queryList[userRow](r.Context(), s.db, `
		SELECT
			u.id, u.username, u.email, u.created_at, u.register_ip, u.banned_at,
			(SELECT count(*) FROM sessions s WHERE s.user_id = u.id AND s.expires_at > now()),
			COALESCE((SELECT array_agg(DISTINCT s.ip) FROM sessions s WHERE s.user_id = u.id AND s.ip <> ''), '{}'),
			false
		FROM users u
		WHERE $1::text = ''
			OR u.username ILIKE '%' || $1::text || '%'
			OR u.email ILIKE '%' || $1::text || '%'
			OR u.register_ip = $1::text
			OR EXISTS (SELECT 1 FROM sessions s WHERE s.user_id = u.id AND s.ip = $1::text)
		ORDER BY u.created_at DESC
		LIMIT 50
	`, q)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	for i := range rows {
		rows[i].RateLimited = s.limits.Limited("user:" + rows[i].ID.String())
	}
	writeJSON(w, http.StatusOK, rows)
}

func (s *Server) adminIPBans(w http.ResponseWriter, r *http.Request) {
	rows, err := queryList[ipBanRow](r.Context(), s.db, `
		SELECT ip, reason, created_at FROM ip_bans ORDER BY created_at DESC
	`)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, rows)
}

func (s *Server) adminEndSession(w http.ResponseWriter, r *http.Request) {
	var req sessionIDRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if _, err := s.db.Exec(r.Context(), `DELETE FROM sessions WHERE id = $1`, req.ID); err != nil {
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) adminPurgeSessions(w http.ResponseWriter, r *http.Request) {
	if _, err := s.db.Exec(r.Context(), `DELETE FROM sessions`); err != nil {
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) adminKickUser(w http.ResponseWriter, r *http.Request) {
	var req usernameRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	_, err := s.db.Exec(r.Context(), `
		DELETE FROM sessions WHERE user_id IN (SELECT id FROM users WHERE username = $1)
	`, req.Username)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) adminBanUser(w http.ResponseWriter, r *http.Request) {
	var req usernameRequest
	if !decodeJSON(w, r, &req) {
		return
	}

	var n int
	err := s.db.QueryRow(r.Context(), `
		WITH u AS (
			UPDATE users SET banned_at = now() WHERE username = $1 RETURNING id
		), d AS (
			DELETE FROM sessions WHERE user_id IN (SELECT id FROM u)
		)
		SELECT count(*) FROM u
	`, req.Username).Scan(&n)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	if n == 0 {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) adminUnbanUser(w http.ResponseWriter, r *http.Request) {
	var req usernameRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	tag, err := s.db.Exec(r.Context(), `UPDATE users SET banned_at = NULL WHERE username = $1`, req.Username)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	if tag.RowsAffected() == 0 {
		writeError(w, http.StatusNotFound, "user not banned")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) adminResetRateLimit(w http.ResponseWriter, r *http.Request) {
	var req usernameRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	username := strings.TrimSpace(req.Username)
	if username == "" {
		writeError(w, http.StatusBadRequest, "username required")
		return
	}

	var id uuid.UUID
	err := s.db.QueryRow(r.Context(), `SELECT id FROM users WHERE username = $1`, username).Scan(&id)
	if err != nil {
		if err == pgx.ErrNoRows {
			writeError(w, http.StatusNotFound, "user not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"username": username,
		"buckets":  s.limits.Reset("user:" + id.String()),
	})
}

func (s *Server) adminBanIP(w http.ResponseWriter, r *http.Request) {
	var req ipRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	parsed := net.ParseIP(strings.TrimSpace(req.IP))
	if parsed == nil {
		writeError(w, http.StatusBadRequest, "invalid ip")
		return
	}
	ip := parsed.String()

	_, err := s.db.Exec(r.Context(), `
		WITH b AS (
			INSERT INTO ip_bans (ip, reason) VALUES ($1, $2)
			ON CONFLICT (ip) DO UPDATE SET reason = $2
		)
		DELETE FROM sessions WHERE ip = $1
	`, ip, strings.TrimSpace(req.Reason))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	s.bans.add(ip)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) adminUnbanIP(w http.ResponseWriter, r *http.Request) {
	var req ipRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	parsed := net.ParseIP(strings.TrimSpace(req.IP))
	if parsed == nil {
		writeError(w, http.StatusBadRequest, "invalid ip")
		return
	}
	ip := parsed.String()

	if _, err := s.db.Exec(r.Context(), `DELETE FROM ip_bans WHERE ip = $1`, ip); err != nil {
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	s.bans.remove(ip)
	w.WriteHeader(http.StatusNoContent)
}
