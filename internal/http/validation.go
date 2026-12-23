package http

import (
	"strings"
	"unicode/utf8"
)

const (
	maxKeyPathBytes   = 250
	maxKeyValueBytes  = 500
	maxUserObjectSize = 6144
)

func validUsername(username string) bool {
	if len(username) < 2 || len(username) > 30 {
		return false
	}
	for _, ch := range username {
		switch {
		case ch >= 'a' && ch <= 'z':
		case ch >= 'A' && ch <= 'Z':
		case ch >= '0' && ch <= '9':
		case ch == '_' || ch == '-' || ch == '.':
		default:
			return false
		}
	}
	return true
}

func validEmail(email string) bool {
	if email == "" || len(email) > 100 || !utf8.ValidString(email) {
		return false
	}
	if strings.ContainsAny(email, " +\t\r\n") {
		return false
	}
	at := strings.LastIndex(email, "@")
	return at > 0 && at < len(email)-1 && !strings.Contains(email[at+1:], "@")
}

func validPassword(password string) bool {
	return len(password) >= 8 && len(password) <= 100
}

func validKeyPath(path string) bool {
	if path == "" || len(path) > maxKeyPathBytes {
		return false
	}
	if strings.HasPrefix(path, "/") || strings.HasSuffix(path, "/") {
		return false
	}

	for _, part := range strings.Split(path, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
		for _, ch := range part {
			if !allowedKeyChar(ch) {
				return false
			}
		}
	}

	return true
}

func allowedKeyChar(ch rune) bool {
	switch {
	case ch >= 'a' && ch <= 'z':
		return true
	case ch >= 'A' && ch <= 'Z':
		return true
	case ch >= '0' && ch <= '9':
		return true
	}
	return strings.ContainsRune("!@#$%^&*()_+|[]\\-=,;'", ch)
}

func readOnlyKey(path string) bool {
	return path == "user_lists/authorized" || path == "user_lists/blocked" || strings.HasPrefix(path, "user_lists/")
}

type presenceData struct {
	Status string  `json:"status"`
	Text   *string `json:"text"`
}

func validPresence(p presenceData) bool {
	return p.Status == "ONLINE" || p.Status == "OFFLINE" || p.Status == "AWAY"
}
