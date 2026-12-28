package src

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/BlackDark/gatepost/src/config"
	"github.com/BlackDark/gatepost/src/session"
)

const (
	renewalTestTokenLifetime = time.Hour
	renewalTestDueAge        = 50 * time.Minute
	renewalTestExpiredAge    = 2 * time.Hour
)

type renewalHarness struct {
	t        *testing.T
	fixture  *validateFixture
	toa      *Gatepost
	renewals atomic.Int32
}

func newRenewalHarness(t *testing.T, tokenEndpoint http.HandlerFunc) *renewalHarness {
	t.Helper()

	h := &renewalHarness{t: t}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.renewals.Add(1)
		tokenEndpoint(w, r)
	}))
	t.Cleanup(server.Close)

	h.fixture = newValidateFixture(t, func(p *config.ProviderConfig) {
		p.TokenValidation = "IdToken"
		p.TokenRenewalThreshold = 0.75
	})
	h.toa = newRouteDispatchTestAuth(t)
	h.toa.Config.Provider = h.fixture.toa.Config.Provider
	h.toa.Jwks = h.fixture.toa.Jwks
	h.toa.httpClient = h.fixture.toa.httpClient
	h.toa.httpClient.CheckRedirect = checkProviderRedirect
	h.toa.SessionStorage = session.CreateCookieSessionStorage()
	h.toa.DiscoveryDocument.TokenEndpoint = server.URL
	h.toa.next = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	return h
}

func (h *renewalHarness) send(tokenAge time.Duration) *httptest.ResponseRecorder {
	h.t.Helper()

	issuedAt := time.Now().Add(-tokenAge)
	ticket, err := h.toa.SessionStorage.StoreSession(h.toa.logger, h.toa.Config, "s1", &session.SessionState{
		Id: "s1",
		IdToken: h.fixture.signRSA(h.t, jwt.MapClaims{
			"sub": "user",
			"iss": validateTestIssuer,
			"aud": validateTestAudience,
			"exp": issuedAt.Add(renewalTestTokenLifetime).Unix(),
		}),
		RefreshToken:   "refresh-token",
		RefreshedAt:    issuedAt,
		TokenExpiresIn: int(renewalTestTokenLifetime.Seconds()),
		IsAuthorized:   true,
	})
	if err != nil {
		h.t.Fatalf("StoreSession: %v", err)
	}

	rw := httptest.NewRecorder()
	h.toa.ServeHTTP(rw, newLogoutTestRequest("/app", getSessionCookieName(h.toa.Config), ticket))
	return rw
}

func (h *renewalHarness) assertKept(rw *httptest.ResponseRecorder, wantRenewals int32) {
	h.t.Helper()
	if got := h.renewals.Load(); rw.Code != http.StatusOK || got != wantRenewals {
		h.t.Fatalf("status=%d renewals=%d, want %d and %d", rw.Code, got, http.StatusOK, wantRenewals)
	}
}

func (h *renewalHarness) assertDropped(rw *httptest.ResponseRecorder, wantRenewals int32) {
	h.t.Helper()
	if got := h.renewals.Load(); rw.Code != http.StatusUnauthorized || got != wantRenewals {
		h.t.Fatalf("status=%d renewals=%d, want %d and %d", rw.Code, got, http.StatusUnauthorized, wantRenewals)
	}
	assertSessionCookieCleared(h.t, rw, getSessionCookieName(h.toa.Config))
}

func respondWithStatus(status int) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"error":"test"}`))
	}
}

func redirectToMoved(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/moved", http.StatusTemporaryRedirect)
}

func dropConnection(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }

func TestServeHTTP_RejectedRenewalDropsValidSession(t *testing.T) {
	h := newRenewalHarness(t, respondWithStatus(http.StatusBadRequest))
	h.assertDropped(h.send(renewalTestDueAge), 1)
}

func TestServeHTTP_UnavailableProviderKeepsSessionOnlyWhileTokenIsValid(t *testing.T) {
	for name, endpoint := range map[string]http.HandlerFunc{
		"5xx":                respondWithStatus(http.StatusServiceUnavailable),
		"redirect":           redirectToMoved,
		"connection failure": dropConnection,
	} {
		t.Run(name, func(t *testing.T) {
			h := newRenewalHarness(t, endpoint)

			h.assertKept(h.send(renewalTestDueAge), 1)
			h.assertKept(h.send(renewalTestDueAge), 1)
			h.assertDropped(h.send(renewalTestExpiredAge), 2)
		})
	}
}

func TestServeHTTP_TokenExpiringDuringFailedRenewalDropsSession(t *testing.T) {
	const remaining = 2 * time.Second
	h := newRenewalHarness(t, func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(remaining + 100*time.Millisecond)
		respondWithStatus(http.StatusServiceUnavailable)(w, r)
	})

	h.assertDropped(h.send(renewalTestTokenLifetime-remaining), 1)
}

func TestServeHTTP_RenewalResumesAfterPause(t *testing.T) {
	var status atomic.Int32
	status.Store(http.StatusServiceUnavailable)
	h := newRenewalHarness(t, func(w http.ResponseWriter, r *http.Request) {
		respondWithStatus(int(status.Load()))(w, r)
	})
	h.assertKept(h.send(renewalTestDueAge), 1)

	status.Store(http.StatusBadRequest)
	h.toa.renewalPause.until = time.Now().Add(-time.Second)

	h.assertDropped(h.send(renewalTestDueAge), 2)
}

func TestRenewalPause_LaterFailuresDoNotExtendIt(t *testing.T) {
	var pause renewalPause
	start := time.Now()

	pause.start(start)
	pause.start(start.Add(renewalPauseDuration / 2))

	if !pause.active(start.Add(renewalPauseDuration - time.Second)) {
		t.Fatal("pause ended early")
	}
	if pause.active(start.Add(renewalPauseDuration)) {
		t.Fatal("a later failure extended the pause")
	}
}
