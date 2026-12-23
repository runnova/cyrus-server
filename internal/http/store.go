package http

import (
	"context"
	"encoding/json"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

func initUserData(ctx context.Context, tx pgx.Tx, id uuid.UUID, username string) error {
	displayName, err := json.Marshal(username)
	if err != nil {
		return err
	}

	entries := []struct {
		path  string
		value string
	}{
		{"profile/display_name", string(displayName)},
		{"presence", `{"status":"OFFLINE","text":null}`},
		{"user_lists/authorized", `[]`},
		{"user_lists/blocked", `[]`},
	}

	for _, entry := range entries {
		if _, err := tx.Exec(ctx, `
			INSERT INTO user_keys (user_id, key_path, value)
			VALUES ($1, $2, $3)
		`, id, entry.path, []byte(entry.value)); err != nil {
			return err
		}
	}

	return nil
}

func (s *Server) loadKeys(ctx context.Context, id uuid.UUID) (map[string]json.RawMessage, error) {
	rows, err := s.db.Query(ctx, `
		SELECT key_path, value
		FROM user_keys
		WHERE user_id = $1
		ORDER BY key_path
	`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	keys := make(map[string]json.RawMessage)
	for rows.Next() {
		var path string
		var value json.RawMessage
		if err := rows.Scan(&path, &value); err != nil {
			return nil, err
		}
		keys[path] = value
	}

	return keys, rows.Err()
}

func (s *Server) loadUserKey(ctx context.Context, id uuid.UUID, path string) (json.RawMessage, error) {
	var value json.RawMessage
	err := s.db.QueryRow(ctx, `
		SELECT value
		FROM user_keys
		WHERE user_id = $1 AND key_path = $2
	`, id, path).Scan(&value)
	return value, err
}
