package src

import (
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/BlackDark/gatepost/src/oidc"
	"github.com/BlackDark/gatepost/src/session"
)

// Access token sizes that make the sealed session need this many cookies.
const (
	oneCookie    = 16
	twoCookies   = 3000
	threeCookies = 5000
)

// sessionBrowser keeps cookies between requests the way a browser does.
type sessionBrowser struct {
	t   *testing.T
	jar *cookiejar.Jar
	url *url.URL
	toa *Gatepost
}

func newSessionBrowser(t *testing.T, toa *Gatepost) *sessionBrowser {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &sessionBrowser{t: t, jar: jar, toa: toa, url: &url.URL{Scheme: "https", Host: "app.example.com", Path: "/"}}
}

func (b *sessionBrowser) addCookies(req *http.Request) {
	for _, cookie := range b.jar.Cookies(b.url) {
		req.AddCookie(cookie)
	}
}

func (b *sessionBrowser) receive(rw *httptest.ResponseRecorder) {
	b.jar.SetCookies(b.url, rw.Result().Cookies())
}

func (b *sessionBrowser) store(state *session.SessionState) {
	b.t.Helper()
	ticket, err := b.toa.SessionStorage.StoreSession(b.toa.logger, b.toa.Config, state.Id, state)
	if err != nil {
		b.t.Fatalf("StoreSession: %v", err)
	}
	rw := httptest.NewRecorder()
	setChunkedCookies(b.toa.Config, rw, getSessionCookieName(b.toa.Config), ticket)
	b.receive(rw)
}

func (b *sessionBrowser) assertRefreshToken(want string) {
	b.t.Helper()
	req := httptest.NewRequest(http.MethodGet, b.url.String(), nil)
	b.addCookies(req)
	ticket, err := readChunkedCookie(req, getSessionCookieName(b.toa.Config))
	if err != nil {
		b.t.Fatalf("readChunkedCookie: %v", err)
	}
	state, err := b.toa.SessionStorage.TryGetSession(b.toa.logger, b.toa.Config, ticket)
	if err != nil {
		b.t.Fatalf("TryGetSession: %v", err)
	}
	if state.RefreshToken != want {
		b.t.Errorf("the next request uses refresh token %q, want %q", state.RefreshToken, want)
	}

	wantCookies := (len(ticket) + sessionCookieChunkSize - 1) / sessionCookieChunkSize
	if wantCookies > 1 {
		wantCookies++
	}
	if got := len(req.Cookies()); got != wantCookies {
		b.t.Errorf("browser holds %d session cookies, want %d: a replaced ticket was left behind", got, wantCookies)
	}
}

func TestServeHTTP_RenewedSessionReplacesOldCookies(t *testing.T) {
	for name, tc := range map[string]struct{ before, after int }{
		"three cookies to one": {threeCookies, oneCookie},
		"three cookies to two": {threeCookies, twoCookies},
		"one cookie to two":    {oneCookie, twoCookies},
	} {
		t.Run(name, func(t *testing.T) {
			var h *renewalHarness
			signIdToken := func(issuedAt time.Time) string {
				return h.fixture.signRSA(t, jwt.MapClaims{
					"sub": "user",
					"iss": validateTestIssuer,
					"aud": validateTestAudience,
					"exp": issuedAt.Add(renewalTestTokenLifetime).Unix(),
				})
			}
			h = newRenewalHarness(t, func(w http.ResponseWriter, _ *http.Request) {
				_ = json.NewEncoder(w).Encode(&oidc.OidcTokenResponse{
					AccessToken:  randomFixedLengthString(tc.after),
					IdToken:      signIdToken(time.Now()),
					RefreshToken: "renewed",
					ExpiresIn:    int(renewalTestTokenLifetime.Seconds()),
				})
			})
			browser := newSessionBrowser(t, h.toa)
			issuedAt := time.Now().Add(-renewalTestDueAge)
			browser.store(&session.SessionState{
				Id:             "s1",
				AccessToken:    randomFixedLengthString(tc.before),
				IdToken:        signIdToken(issuedAt),
				RefreshToken:   "old",
				RefreshedAt:    issuedAt,
				TokenExpiresIn: int(renewalTestTokenLifetime.Seconds()),
				IsAuthorized:   true,
			})

			req := newLogoutTestRequest("/app", "", "")
			browser.addCookies(req)
			rw := httptest.NewRecorder()
			h.toa.ServeHTTP(rw, req)
			browser.receive(rw)

			h.assertKept(rw, 1)
			browser.assertRefreshToken("renewed")
		})
	}
}

func TestHandleCallback_NewSessionReplacesOldCookies(t *testing.T) {
	h := newCallbackHarness(t, "Introspection")
	defer h.server.Close()
	h.toa.SessionStorage = session.CreateCookieSessionStorage()
	browser := newSessionBrowser(t, h.toa)
	browser.store(&session.SessionState{Id: "old", AccessToken: randomFixedLengthString(threeCookies), RefreshToken: "old"})

	h.cookies = browser.jar.Cookies(browser.url)
	browser.receive(h.do(t, &oidc.OidcState{Action: "Login", RedirectUrl: "https://app.example.com/"}))

	browser.assertRefreshToken("refresh-token-value")
}
