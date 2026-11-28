package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestAuth_HeaderAuthIssuesSessionForWebSockets covers OrcaSlicer's device
// tab: it shows the web UI in an embedded browser and injects X-Api-Key into
// every fetch(), but cannot add headers to WebSocket handshakes. A valid
// header on a same-origin browser request must therefore yield a session
// cookie, which then authenticates the dashboard's WebSockets.
func TestAuth_HeaderAuthIssuesSessionForWebSockets(t *testing.T) {
	const key = "test-api-key-1234"
	tests := []struct {
		name          string
		header        string
		secFetchSite  string
		haveCookie    bool
		wantStatus    int
		wantSetCookie bool
	}{
		{"device tab fetch without cookie gets one", key, "same-origin", false, http.StatusOK, true},
		{"already authenticated browser gets no new cookie", key, "same-origin", true, http.StatusOK, false},
		{"non-browser client (upload, curl) gets no cookie", key, "", false, http.StatusOK, false},
		{"cross-site browser request gets no cookie", key, "cross-site", false, http.StatusOK, false},
		{"wrong key is rejected without cookie", "wrong-key-000000000", "same-origin", false, http.StatusUnauthorized, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sm := NewSessionManager([]byte("secret"))
			state := &authTestState{apiKey: key, login: true, sm: sm}
			h := Auth(state)(okHandler())

			r := httptest.NewRequest(http.MethodGet, "/api/print-monitor/status", nil)
			r.Header.Set("X-Api-Key", tt.header)
			if tt.secFetchSite != "" {
				r.Header.Set("Sec-Fetch-Site", tt.secFetchSite)
			}
			if tt.haveCookie {
				login := httptest.NewRecorder()
				sm.SetAuthenticated(login, r, true)
				for _, c := range login.Result().Cookies() {
					r.AddCookie(c)
				}
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)

			if w.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d", w.Code, tt.wantStatus)
			}
			var session *http.Cookie
			for _, c := range w.Result().Cookies() {
				if c.Name == sessionCookieName {
					session = c
				}
			}
			if (session != nil) != tt.wantSetCookie {
				t.Fatalf("session cookie set = %v, want %v", session != nil, tt.wantSetCookie)
			}
			if session == nil {
				return
			}

			// The issued cookie must open a WebSocket without any header.
			ws := httptest.NewRequest(http.MethodGet, "/ws/mqtt", nil)
			ws.Header.Set("Upgrade", "websocket")
			ws.Header.Set("Connection", "Upgrade")
			ws.AddCookie(session)
			wsRec := httptest.NewRecorder()
			h.ServeHTTP(wsRec, ws)
			if wsRec.Code != http.StatusOK {
				t.Fatalf("WebSocket with issued cookie: status = %d, want %d", wsRec.Code, http.StatusOK)
			}
		})
	}
}
