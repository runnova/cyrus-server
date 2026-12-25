package http

import (
	"context"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type RateLimiter struct {
	mu        sync.Mutex
	buckets   map[string]*bucket
	suspended map[string]bool
}

type bucket struct {
	subject       string
	start         time.Time
	count         int
	limit         int
	window        time.Duration
	cooldownUntil time.Time
	cooldown      time.Duration
	excess        int
}

func NewRateLimiter() *RateLimiter {
	l := &RateLimiter{
		buckets:   make(map[string]*bucket),
		suspended: make(map[string]bool),
	}
	go l.sweep()
	return l
}

func (l *RateLimiter) Allow(subject, key string, limit int, window time.Duration) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.suspended[subject] {
		return false
	}

	now := time.Now()
	b := l.buckets[key]

	if b == nil {
		l.buckets[key] = &bucket{subject: subject, start: now, count: 1, limit: limit, window: window}
		return true
	}

	if now.Before(b.cooldownUntil) {
		l.penalize(subject, b, window, now)
		return false
	}

	if now.Sub(b.start) >= b.window {
		b.start = now
		b.count = 1
		b.limit = limit
		b.window = window
		b.excess = 0
		b.cooldownUntil = time.Time{}
		return true
	}

	if b.count >= limit {
		l.penalize(subject, b, window, now)
		return false
	}

	b.count++
	b.limit = limit
	return true
}

func (l *RateLimiter) Limited(subject string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.suspended[subject] {
		return true
	}
	now := time.Now()
	for _, b := range l.buckets {
		if b.subject != subject {
			continue
		}
		if now.Before(b.cooldownUntil) || b.count >= b.limit {
			return true
		}
	}
	return false
}

func (l *RateLimiter) Reset(subject string) int {
	l.mu.Lock()
	defer l.mu.Unlock()

	removed := 0
	for k, b := range l.buckets {
		if b.subject == subject {
			delete(l.buckets, k)
			removed++
		}
	}
	delete(l.suspended, subject)
	return removed
}

func (l *RateLimiter) penalize(subject string, b *bucket, window time.Duration, now time.Time) {
	b.excess++
	minutes := int64(window / time.Minute)
	if minutes < 1 {
		minutes = 1
	}
	b.cooldown += time.Duration(minutes) * time.Duration(b.excess) * time.Second
	b.cooldownUntil = now.Add(b.cooldown)
	if b.cooldown > 12*time.Hour {
		l.suspended[subject] = true
	}
}

func (l *RateLimiter) sweep() {
	t := time.NewTicker(5 * time.Minute)
	for range t.C {
		now := time.Now()
		l.mu.Lock()
		for k, b := range l.buckets {
			if now.Sub(b.start) >= b.window && !now.Before(b.cooldownUntil) {
				delete(l.buckets, k)
			}
		}
		l.mu.Unlock()
	}
}

func New(db *pgxpool.Pool, sessionTTL time.Duration, adminToken string) (http.Handler, http.Handler, error) {
	s := &Server{
		db:         db,
		sessionTTL: sessionTTL,
		limits:     NewRateLimiter(),
		bans:       newIPBans(),
		hub:        newHub(),
	}

	if err := s.loadBans(context.Background()); err != nil {
		return nil, nil, err
	}

	return s.publicRouter(), s.adminRouter(adminToken), nil
}

func (s *Server) publicRouter() http.Handler {
	r := chi.NewRouter()

	r.Use(corsMiddleware)
	r.Use(s.gate)

	r.Post("/login", s.login)
	r.Post("/logout", s.auth(s.logout))
	r.Post("/register", s.register)
	r.Delete("/me", s.auth(s.deleteMe))
	r.Get("/me", s.auth(s.getMe))
	r.Get("/keys", s.auth(s.listKeys))
	r.Put("/keys/*", s.auth(s.putKey))
	r.Get("/keys/*", s.auth(s.getKey))
	r.Delete("/keys/*", s.auth(s.deleteKey))

	r.Get("/users/{username}", s.auth(s.getUser))
	r.Get("/users/{username}/*", s.auth(s.getUserKey))
	r.Post("/presence", s.auth(s.setPresence))

	r.Get("/authorized", s.auth(s.getAuthorized))
	r.Get("/blocked", s.auth(s.getBlocked))
	r.Post("/authorize/{username}", s.auth(s.authorizeUser))
	r.Delete("/authorize/{username}", s.auth(s.unauthorizeUser))
	r.Post("/block/{username}", s.auth(s.blockUser))
	r.Delete("/block/{username}", s.auth(s.unblockUser))

	r.Post("/connect/{username}", s.auth(s.connect))
	r.Post("/accept/{connection_id}", s.auth(s.acceptConnection))
	r.Post("/reject/{connection_id}", s.auth(s.rejectConnection))
	r.Delete("/connections/{connection_id}", s.auth(s.deleteConnection))
	r.Post("/signal", s.auth(s.signal))
	r.Get("/events", s.auth(s.events))

	return r
}

func keyPathParam(r *http.Request) string {
	path := strings.TrimPrefix(chi.URLParam(r, "*"), "/")
	if decoded, err := url.PathUnescape(path); err == nil {
		return decoded
	}
	return path
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.Printf("%s %s from %s", r.Method, r.URL.Path, r.RemoteAddr)

		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, ngrok-skip-browser-warning")
		w.Header().Set("Access-Control-Max-Age", "86400")

		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusOK)
			return
		}

		next.ServeHTTP(w, r)
	})
}
