package http

import (
	"context"
	"net/http"
	"strings"
	"time"

	"example.com/go-api/internal/auth"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

type contextKey string

const userIDKey contextKey = "user_id"

func (s *Server) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		header := r.Header.Get("Authorization")
		parts := strings.Fields(header)
		if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}

		hash := auth.HashToken(parts[1])
		var sessionID, userID uuid.UUID
		var expiresAt time.Time
		var banned bool

		err := s.db.QueryRow(r.Context(), `
			SELECT s.id, s.user_id, s.expires_at, u.banned_at IS NOT NULL
			FROM sessions s
			JOIN users u ON u.id = s.user_id
			WHERE s.token_hash = $1 AND s.expires_at > now()
		`, hash).Scan(&sessionID, &userID, &expiresAt, &banned)

		if err != nil {
			if err == pgx.ErrNoRows {
				writeError(w, http.StatusUnauthorized, "unauthorized")
				return
			}
			writeError(w, http.StatusInternalServerError, "internal server error")
			return
		}

		if banned {
			writeError(w, http.StatusForbidden, "account banned")
			return
		}

		_ = sessionID

		ctx := context.WithValue(r.Context(), userIDKey, userID)
		next(w, r.WithContext(ctx))
	}
}

func userID(r *http.Request) uuid.UUID {
	id, _ := r.Context().Value(userIDKey).(uuid.UUID)
	return id
}
