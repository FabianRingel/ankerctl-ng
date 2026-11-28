package middleware

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const sessionCookieName = "ankerctl_session"

// wsTicketTTL bounds how long a WebSocket ticket can be used; the dashboard
// fetches a fresh one before every (re)connect.
const wsTicketTTL = 60 * time.Second

// wsTicketPrefix separates ticket signatures from session cookie signatures,
// so neither can be passed off as the other.
const wsTicketPrefix = "ws-ticket:"

type sessionPayload struct {
	Authenticated bool `json:"authenticated"`
}

// SessionManager manages signed authentication cookies.
type SessionManager struct {
	secretKey  []byte
	cookieName string
}

// NewSessionManager creates a SessionManager from a secret key.
func NewSessionManager(secretKey []byte) *SessionManager {
	copied := make([]byte, len(secretKey))
	copy(copied, secretKey)
	return &SessionManager{
		secretKey:  copied,
		cookieName: sessionCookieName,
	}
}

// isSecureRequest reports whether the request was made over HTTPS, either
// directly (r.TLS != nil) or via a reverse proxy that sets X-Forwarded-Proto.
func isSecureRequest(r *http.Request) bool {
	return r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https"
}

// SetAuthenticated sets or clears the authenticated session cookie.
func (sm *SessionManager) SetAuthenticated(w http.ResponseWriter, r *http.Request, value bool) {
	if !value {
		http.SetCookie(w, &http.Cookie{
			Name:     sm.cookieName,
			Value:    "",
			Path:     "/",
			MaxAge:   -1,
			HttpOnly: true,
			SameSite: http.SameSiteStrictMode,
			Secure:   isSecureRequest(r),
		})
		return
	}

	payload := sessionPayload{Authenticated: true}
	valueStr, err := sm.encode(payload)
	if err != nil {
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     sm.cookieName,
		Value:    valueStr,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   isSecureRequest(r),
	})
}

// IsAuthenticated checks whether the request carries a valid authenticated session.
func (sm *SessionManager) IsAuthenticated(r *http.Request) bool {
	if sm == nil || len(sm.secretKey) == 0 {
		return false
	}
	cookie, err := r.Cookie(sm.cookieName)
	if err != nil {
		return false
	}
	payload, err := sm.decode(cookie.Value)
	if err != nil {
		return false
	}
	return payload.Authenticated
}

func (sm *SessionManager) encode(payload sessionPayload) (string, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("marshal payload: %w", err)
	}
	bodyEnc := base64.RawURLEncoding.EncodeToString(body)
	sig := sm.sign(bodyEnc)
	sigEnc := base64.RawURLEncoding.EncodeToString(sig)
	return bodyEnc + "." + sigEnc, nil
}

func (sm *SessionManager) decode(value string) (sessionPayload, error) {
	parts := strings.Split(value, ".")
	if len(parts) != 2 {
		return sessionPayload{}, errors.New("invalid cookie format")
	}
	bodyEnc := parts[0]
	sigEnc := parts[1]

	sig, err := base64.RawURLEncoding.DecodeString(sigEnc)
	if err != nil {
		return sessionPayload{}, errors.New("invalid signature encoding")
	}
	expectedSig := sm.sign(bodyEnc)
	if len(sig) != len(expectedSig) || subtle.ConstantTimeCompare(sig, expectedSig) != 1 {
		return sessionPayload{}, errors.New("signature mismatch")
	}

	body, err := base64.RawURLEncoding.DecodeString(bodyEnc)
	if err != nil {
		return sessionPayload{}, errors.New("invalid payload encoding")
	}

	var payload sessionPayload
	if err := json.Unmarshal(body, &payload); err != nil {
		return sessionPayload{}, errors.New("invalid payload JSON")
	}
	return payload, nil
}

// IssueWSTicket returns a short-lived signed ticket that authenticates a
// WebSocket handshake (see Auth). Some browsers, including Brave and the
// embedded browser in OrcaSlicer's device tab, do not send the session cookie
// on WebSocket handshakes, and handshakes cannot carry custom headers. The
// dashboard therefore fetches a ticket over authenticated HTTP and passes it
// as ?ticket= in the WebSocket URL.
func (sm *SessionManager) IssueWSTicket(now time.Time) string {
	exp := strconv.FormatInt(now.Add(wsTicketTTL).Unix(), 10)
	return exp + "." + base64.RawURLEncoding.EncodeToString(sm.sign(wsTicketPrefix+exp))
}

// ValidWSTicket reports whether ticket was issued by this session manager and
// has not expired at now.
func (sm *SessionManager) ValidWSTicket(ticket string, now time.Time) bool {
	if sm == nil || len(sm.secretKey) == 0 {
		return false
	}
	exp, sigEnc, ok := strings.Cut(ticket, ".")
	if !ok {
		return false
	}
	expUnix, err := strconv.ParseInt(exp, 10, 64)
	if err != nil || now.Unix() > expUnix {
		return false
	}
	sig, err := base64.RawURLEncoding.DecodeString(sigEnc)
	if err != nil {
		return false
	}
	return hmac.Equal(sig, sm.sign(wsTicketPrefix+exp))
}

func (sm *SessionManager) sign(bodyEnc string) []byte {
	mac := hmac.New(sha256.New, sm.secretKey)
	_, _ = mac.Write([]byte(bodyEnc))
	return mac.Sum(nil)
}
