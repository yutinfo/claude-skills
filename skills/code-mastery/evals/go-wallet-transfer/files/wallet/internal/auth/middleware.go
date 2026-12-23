// Package auth authenticates API requests with bearer tokens.
package auth

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
)

var ErrInvalidToken = errors.New("auth: invalid token")

// Verifier resolves a bearer token to the id of the user it belongs to.
type Verifier interface {
	Verify(ctx context.Context, token string) (userID int64, err error)
}

// StaticVerifier resolves tokens from a fixed token -> user id table. It
// stands in for the identity service client until that integration lands.
type StaticVerifier map[string]int64

func (v StaticVerifier) Verify(_ context.Context, token string) (int64, error) {
	id, ok := v[token]
	if !ok {
		return 0, ErrInvalidToken
	}
	return id, nil
}

type userIDKey struct{}

// WithUserID returns a copy of ctx carrying the authenticated user id.
func WithUserID(ctx context.Context, userID int64) context.Context {
	return context.WithValue(ctx, userIDKey{}, userID)
}

// UserID returns the authenticated user id stored by Middleware.
func UserID(ctx context.Context) (int64, bool) {
	id, ok := ctx.Value(userIDKey{}).(int64)
	return id, ok
}

// Middleware rejects requests without a valid bearer token.
func Middleware(v Verifier) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			if !ok || token == "" {
				unauthorized(w)
				return
			}
			userID, err := v.Verify(r.Context(), token)
			if err != nil {
				unauthorized(w)
				return
			}
			next.ServeHTTP(w, r.WithContext(WithUserID(r.Context(), userID)))
		})
	}
}

func unauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Bearer realm="wallet"`)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = io.WriteString(w, `{"error":"unauthorized"}`+"\n")
}
