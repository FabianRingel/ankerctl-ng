package web

import (
	"encoding/json"
	"net/http"
	"time"
)

// WSTicket handles GET /api/ws/ticket: it returns a short-lived ticket the
// dashboard passes as ?ticket= when opening a WebSocket. The route is in the
// auth middleware's protected list, so only authenticated callers (session
// cookie or X-Api-Key) receive one.
func (s *Server) WSTicket(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	sm := s.SessionManager()
	if sm == nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "session manager unavailable"})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]string{"ticket": sm.IssueWSTicket(time.Now())})
}
