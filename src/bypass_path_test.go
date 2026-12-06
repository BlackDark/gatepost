package src

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/BlackDark/gatepost/src/rules"
)

func TestHasDotSegments(t *testing.T) {
	cases := map[string]bool{
		"/public/x":                    false,
		"/public/../admin":             true,
		"/public/..%2Fadmin":           true, // encoded separator, decoded once more on top of URL.Path
		"/public/%252e%252e/x":         true, // double-encoded dots
		"/public/%252e%252e%252fadmin": true,
		"/public/100%25/x":             false,
		"/public/..\\admin":            true,
		"/public/..;/admin":            true,
		"/public/..;jsessionid=x/x":    true,
		"/public/..%3b/admin":          true,
		"/public/..foo/x":              false,
		"/public/foo../x":              false,
		"/..":                          true,
		"/public/./x":                  false,
		"":                             false,
	}
	for path, want := range cases {
		if got := hasDotSegments(path); got != want {
			t.Errorf("hasDotSegments(%q)=%v want %v", path, got, want)
		}
	}
}

// A bypass rule that matches only because the path is uncleaned must not make
// the request public; a clean path under the same prefix still bypasses.
func TestServeHTTP_BypassRuleIgnoredForDotSegmentPaths(t *testing.T) {
	cases := []struct {
		target      string
		wantForward bool
	}{
		{"https://app.example.com/public/x", true},
		{"https://app.example.com/public/%2e%2e/admin", false},
		{"https://app.example.com/public/%2E%2E/admin", false},
		{"https://app.example.com/public/..%2Fadmin", false},
		{"https://app.example.com/public/../admin", false},
		{"https://app.example.com/public/%2e%2e%2fadmin", false},
		{"https://app.example.com/public/%252e%252e/admin", false},
		{"https://app.example.com/public/..%5cadmin", false},
		{"https://app.example.com/public/..;/admin", false},
		{"https://app.example.com/public/..%3b/admin", false},
		{"https://app.example.com/public/..;jsessionid=x/admin", false},
		{"https://app.example.com/public/./admin", false},
		{"https://app.example.com/public%2f..%2fadmin", false},
	}
	for _, tc := range cases {
		t.Run(tc.target, func(t *testing.T) {
			toa, closeServer := newForwardPathTestAuth(t)
			defer closeServer()
			toa.Config.UnauthenticatedBehavior = "Unauthorized"
			condition, err := rules.ParseRequestCondition("PathPrefix(`/public`)")
			if err != nil {
				t.Fatal(err)
			}
			toa.BypassAuthenticationRule = condition

			called := false
			toa.next = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				called = true
				w.WriteHeader(http.StatusOK)
			})
			rw := httptest.NewRecorder()
			toa.ServeHTTP(rw, httptest.NewRequest(http.MethodGet, tc.target, nil))

			if called != tc.wantForward {
				t.Fatalf("forwarded=%v want %v (status %d)", called, tc.wantForward, rw.Code)
			}
		})
	}
}

// Send raw, non-normalized HTTP/1.1 request lines over TCP to verify the
// middleware fails closed on ambiguous paths even when an upstream proxy does
// not sanitize the request path first.
func TestServeHTTP_BypassRuleRawHTTPRejectsAmbiguousPaths(t *testing.T) {
	toa, closeServer := newForwardPathTestAuth(t)
	defer closeServer()
	toa.Config.UnauthenticatedBehavior = "Unauthorized"

	condition, err := rules.ParseRequestCondition("PathPrefix(`/public/`)")
	if err != nil {
		t.Fatal(err)
	}
	toa.BypassAuthenticationRule = condition
	toa.next = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	srv := httptest.NewServer(toa)
	defer srv.Close()

	rawGet := func(rawPath string) int {
		t.Helper()
		conn, err := net.Dial("tcp", srv.Listener.Addr().String())
		if err != nil {
			t.Fatalf("dial failed: %v", err)
		}
		defer conn.Close()

		reqStr := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: app.example.com\r\nConnection: close\r\n\r\n", rawPath)
		if _, err := conn.Write([]byte(reqStr)); err != nil {
			t.Fatalf("write failed: %v", err)
		}

		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatalf("read response failed for %s: %v", rawPath, err)
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}

	if got := rawGet("/public/index.html"); got != http.StatusOK {
		t.Fatalf("canonical public path status=%d, want %d", got, http.StatusOK)
	}
	if got := rawGet("/admin/secret.txt"); got != http.StatusUnauthorized {
		t.Fatalf("protected path status=%d, want %d", got, http.StatusUnauthorized)
	}

	traversalPaths := []string{
		"/public/../admin/secret.txt",
		"/public/%2e%2e/admin/secret.txt",
		"/public/..;/admin/secret.txt",
		"/public/..%3b/admin/secret.txt",
		"/public/..;jsessionid=x/admin/secret.txt",
		"/public%2f..%2fadmin/secret.txt",
		"/public/..%5cadmin/secret.txt",
		"/public/%252e%252e/admin/secret.txt",
	}
	for _, p := range traversalPaths {
		if got := rawGet(p); got != http.StatusUnauthorized {
			t.Errorf("ambiguous path %q status=%d, want %d", p, got, http.StatusUnauthorized)
		}
	}
}
