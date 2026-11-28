package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	mw "github.com/django1982/ankerctl/internal/web/middleware"
)

func TestServer_WSTicket(t *testing.T) {
	s := NewServer(nil)
	s.sessionManager = mw.NewSessionManager([]byte("secret"))

	w := httptest.NewRecorder()
	s.WSTicket(w, httptest.NewRequest(http.MethodGet, "/api/ws/ticket", nil))

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	if cc := w.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", cc)
	}
	var body struct {
		Ticket string `json:"ticket"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !s.sessionManager.ValidWSTicket(body.Ticket, time.Now()) {
		t.Fatalf("issued ticket %q does not validate", body.Ticket)
	}
}

func TestServer_WSTicketWithoutSessionManager(t *testing.T) {
	s := NewServer(nil)
	w := httptest.NewRecorder()
	s.WSTicket(w, httptest.NewRequest(http.MethodGet, "/api/ws/ticket", nil))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", w.Code)
	}
}
