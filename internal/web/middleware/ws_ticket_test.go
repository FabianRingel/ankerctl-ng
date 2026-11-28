package middleware

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

func TestSessionManager_WSTicket(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	sm := NewSessionManager([]byte("secret"))
	other := NewSessionManager([]byte("other-secret"))
	valid := sm.IssueWSTicket(now)

	// A session cookie value must not work as a ticket.
	rec := httptest.NewRecorder()
	sm.SetAuthenticated(rec, httptest.NewRequest(http.MethodGet, "/", nil), true)
	cookieValue := rec.Result().Cookies()[0].Value

	tests := []struct {
		name   string
		sm     *SessionManager
		ticket string
		at     time.Time
		want   bool
	}{
		{"fresh ticket", sm, valid, now, true},
		{"still valid just before expiry", sm, valid, now.Add(wsTicketTTL), true},
		{"expired", sm, valid, now.Add(wsTicketTTL + time.Second), false},
		{"other secret", other, valid, now, false},
		{"tampered expiry", sm, "9999999999" + valid[len("1800000060"):], now, false},
		{"session cookie is not a ticket", sm, cookieValue, now, false},
		{"empty", sm, "", now, false},
		{"no separator", sm, "1800000060", now, false},
		{"bad signature encoding", sm, "1800000060.!!!", now, false},
		{"nil manager", nil, valid, now, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.sm.ValidWSTicket(tt.ticket, tt.at); got != tt.want {
				t.Fatalf("ValidWSTicket(%q) = %v, want %v", tt.ticket, got, tt.want)
			}
		})
	}
}

func TestAuth_WSTicket(t *testing.T) {
	const key = "test-api-key-1234"
	sm := NewSessionManager([]byte("secret"))
	state := &authTestState{apiKey: key, login: true, sm: sm}
	h := Auth(state)(okHandler())
	ticket := sm.IssueWSTicket(time.Now())
	expired := sm.IssueWSTicket(time.Now().Add(-2 * wsTicketTTL))

	tests := []struct {
		name      string
		path      string
		websocket bool
		ticket    string
		want      int
	}{
		{"websocket with valid ticket", "/ws/mqtt", true, ticket, http.StatusOK},
		{"websocket with expired ticket", "/ws/mqtt", true, expired, http.StatusUnauthorized},
		{"websocket with forged ticket", "/ws/ctrl", true, "1800000060.Zm9yZ2Vk", http.StatusUnauthorized},
		{"websocket without ticket", "/ws/ctrl", true, "", http.StatusUnauthorized},
		{"ticket does not authenticate plain HTTP", "/api/smart-socket/state", false, ticket, http.StatusUnauthorized},
		{"ticket endpoint requires auth", "/api/ws/ticket", false, "", http.StatusUnauthorized},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			target := tt.path
			if tt.ticket != "" {
				target += "?ticket=" + url.QueryEscape(tt.ticket)
			}
			r := httptest.NewRequest(http.MethodGet, target, nil)
			if tt.websocket {
				r.Header.Set("Upgrade", "websocket")
				r.Header.Set("Connection", "Upgrade")
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tt.want {
				t.Fatalf("status = %d, want %d", w.Code, tt.want)
			}
		})
	}
}
