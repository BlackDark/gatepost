package src

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/BlackDark/gatepost/src/session"
)

func newLogoutWithoutSessionTestAuth(t *testing.T, unauthenticatedBehavior string) *Gatepost {
	t.Helper()
	toa := newRouteDispatchTestAuth(t)
	toa.Config.LoginUri = "/login"
	toa.Config.LogoutUri = "/logout"
	toa.Config.PostLogoutRedirectUri = "/bye"
	toa.Config.UnauthenticatedBehavior = unauthenticatedBehavior
	toa.SessionStorage = session.CreateCookieSessionStorage()
	toa.DiscoveryDocument.EndSessionEndpoint = "https://idp.example.com/logout"
	toa.next = http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		t.Errorf("request to %s was forwarded upstream", req.URL.RequestURI())
	})
	return toa
}

func newLogoutTestRequest(requestUri string, cookieName string, sessionCookie string) *http.Request {
	req := httptest.NewRequest(http.MethodGet, "https://app.example.com"+requestUri, nil)
	req.RequestURI = requestUri
	req.Header.Set("Accept", "text/html")
	if sessionCookie != "" {
		req.AddCookie(&http.Cookie{Name: cookieName, Value: sessionCookie})
	}
	return req
}

func assertSessionCookieCleared(t *testing.T, rw *httptest.ResponseRecorder, cookieName string) {
	t.Helper()
	for _, c := range rw.Result().Cookies() {
		if c.Name == cookieName && c.MaxAge < 0 {
			return
		}
	}
	t.Errorf("expected session cookie %q to be cleared, got Set-Cookie %v", cookieName, rw.Header().Values("Set-Cookie"))
}

func TestServeHTTP_LogoutWithoutSessionRedirectsToPostLogoutRedirectUri(t *testing.T) {
	for _, behavior := range []string{"Challenge", "Auto", "Unauthorized", "Forward"} {
		for _, cookie := range []string{"", "not-a-valid-session"} {
			t.Run(behavior+"/cookie="+cookie, func(t *testing.T) {
				toa := newLogoutWithoutSessionTestAuth(t, behavior)
				cookieName := getSessionCookieName(toa.Config)

				rw := httptest.NewRecorder()
				toa.ServeHTTP(rw, newLogoutTestRequest("/logout", cookieName, cookie))

				if rw.Code != http.StatusFound {
					t.Fatalf("status=%d, want %d (body=%s)", rw.Code, http.StatusFound, rw.Body.String())
				}
				if location := rw.Header().Get("Location"); location != "https://app.example.com/bye" {
					t.Fatalf("Location=%q, want %q", location, "https://app.example.com/bye")
				}
				assertSessionCookieCleared(t, rw, cookieName)
			})
		}
	}
}

func TestServeHTTP_LogoutWithoutSessionFollowsValidRedirectUri(t *testing.T) {
	for _, param := range []string{"redirect_uri", "post_logout_redirect_uri"} {
		t.Run(param, func(t *testing.T) {
			toa := newLogoutWithoutSessionTestAuth(t, "Challenge")
			toa.Config.ValidPostLogoutRedirectUris = []string{"https://app.example.com/goodbye"}
			cookieName := getSessionCookieName(toa.Config)

			rw := httptest.NewRecorder()
			toa.ServeHTTP(rw, newLogoutTestRequest("/logout?"+param+"=https://app.example.com/goodbye", cookieName, ""))

			if rw.Code != http.StatusFound {
				t.Fatalf("status=%d, want %d", rw.Code, http.StatusFound)
			}
			if location := rw.Header().Get("Location"); location != "https://app.example.com/goodbye" {
				t.Fatalf("Location=%q, want %q", location, "https://app.example.com/goodbye")
			}
		})
	}
}

func TestServeHTTP_LogoutWithoutSessionRejectsUnlistedRedirectUri(t *testing.T) {
	toa := newLogoutWithoutSessionTestAuth(t, "Challenge")
	toa.Config.ValidPostLogoutRedirectUris = []string{"https://app.example.com/goodbye"}
	cookieName := getSessionCookieName(toa.Config)

	rw := httptest.NewRecorder()
	toa.ServeHTTP(rw, newLogoutTestRequest("/logout?redirect_uri=https://evil.example.com/", cookieName, ""))

	if rw.Code != http.StatusBadRequest {
		t.Fatalf("status=%d Location=%q, want %d", rw.Code, rw.Header().Get("Location"), http.StatusBadRequest)
	}
}

func TestHandleLogout_EmptyEndSessionEndpointClearsCookieAndRedirectsLocally(t *testing.T) {
	toa := newLogoutWithoutSessionTestAuth(t, "Challenge")
	toa.DiscoveryDocument.EndSessionEndpoint = ""
	cookieName := getSessionCookieName(toa.Config)

	req := newLogoutTestRequest("/logout", cookieName, "sealed-cookie")
	rw := httptest.NewRecorder()
	toa.handleLogout(rw, req, &session.SessionState{
		Id:      "s1",
		IdToken: "secret-id-token-must-not-leak",
	})

	if rw.Code != http.StatusFound {
		t.Fatalf("status=%d, want %d", rw.Code, http.StatusFound)
	}
	location := rw.Header().Get("Location")
	if location != "https://app.example.com/bye" {
		t.Fatalf("Location=%q, want %q", location, "https://app.example.com/bye")
	}
	assertSessionCookieCleared(t, rw, cookieName)
}
