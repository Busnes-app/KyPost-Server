package api

import "net/http"

// handleAddressKeys is GET /api/addresses/keys: which ring member new hidden addresses' keys are
// calculated from, and the list of keys in use so far. The list only grows, and it is empty
// until addresses get keys. A client keeps what it has read when a later answer is shorter.
func (s *Server) handleAddressKeys(w http.ResponseWriter, r *http.Request) {
	ac, ok := authFromContext(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	u, err := s.users.Get(ac.UserID)
	if err != nil {
		writeUserStoreError(w, err)
		return
	}
	secret := ""
	if u.PGPKeyring != nil {
		secret = u.PGPKeyring.AddressSecret
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"addressSecret": secret, "records": []struct{}{}})
}
