// Package httpapi holds the HTTP handlers of the wallet service.
package httpapi

import (
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/acme-pay/wallet/internal/auth"
	"github.com/acme-pay/wallet/internal/store"
)

type API struct {
	store *store.Store
}

func New(s *store.Store) *API {
	return &API{store: s}
}

// Routes registers the API handlers on mux.
func (a *API) Routes(mux *http.ServeMux) {
	mux.HandleFunc("/api/accounts/", a.handleGetAccount)
}

type accountResponse struct {
	ID           int64  `json:"id"`
	BalanceCents int64  `json:"balance_cents"`
	Currency     string `json:"currency"`
}

// handleGetAccount serves GET /api/accounts/{id}.
func (a *API) handleGetAccount(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	userID, ok := auth.UserID(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	id, err := strconv.ParseInt(strings.TrimPrefix(r.URL.Path, "/api/accounts/"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusNotFound, "account not found")
		return
	}

	acct, err := a.store.GetAccount(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) || (err == nil && acct.OwnerID != userID) {
		writeError(w, http.StatusNotFound, "account not found")
		return
	}
	if err != nil {
		slog.Error("get account", "account_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, accountResponse{ID: acct.ID, BalanceCents: acct.BalanceCents, Currency: acct.Currency})
}
