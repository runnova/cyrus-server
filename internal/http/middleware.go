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

		err := s.db.QueryRow(r.Context(), `
			SELECT id, user_id, expires_at
			FROM sessions
			WHERE token_hash = $1 AND expires_at > now()
		`, hash).Scan(&sessionID, &userID, &expiresAt)

		if err != nil {
			if err == pgx.ErrNoRows {
				writeError(w, http.StatusUnauthorized, "unauthorized")
				return
			}
			writeError(w, http.StatusInternalServerError, "internal server error")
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
