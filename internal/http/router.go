package http

import (
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Server struct {
	db         *pgxpool.Pool
	sessionTTL time.Duration
	limits     *RateLimiter
}

func NewRouter(db *pgxpool.Pool, sessionTTL time.Duration) http.Handler {
	s := &Server{
		db:         db,
		sessionTTL: sessionTTL,
		limits:     NewRateLimiter(),
	}

	r := chi.NewRouter()

	r.Use(corsMiddleware)

	r.Post("/login", s.login)
	r.Post("/logout", s.auth(s.logout))
	r.Post("/register", s.register)
	r.Delete("/me", s.auth(s.deleteMe))
	r.Get("/me", s.auth(s.getMe))
	r.Get("/keys", s.auth(s.listKeys))
	r.Put("/keys/{key_path}", s.auth(s.putKey))
	r.Get("/keys/{key_path}", s.auth(s.getKey))
	r.Delete("/keys/{key_path}", s.auth(s.deleteKey))

	return r
}

func corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
		w.Header().Set("Access-Control-Max-Age", "86400")

		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusOK)
			return
		}

		next.ServeHTTP(w, r)
	})
}

type RateLimiter struct {
	mu      sync.Mutex
	buckets map[string]*bucket
}

type bucket struct {
	start time.Time
	count int
}

func NewRateLimiter() *RateLimiter {
	return &RateLimiter{buckets: make(map[string]*bucket)}
}

func (l *RateLimiter) Allow(key string, limit int, window time.Duration) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := time.Now()
	b := l.buckets[key]

	if b == nil || now.Sub(b.start) >= window {
		l.buckets[key] = &bucket{start: now, count: 1}
		return true
	}

	if b.count >= limit {
		return false
	}

	b.count++
	return true
}

func clientIP(r *http.Request) string {
	host := r.RemoteAddr
	if i := strings.LastIndex(host, ":"); i >= 0 {
		return host[:i]
	}
	return host
}
