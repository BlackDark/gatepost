package src

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/BlackDark/gatepost/src/config"
	"github.com/BlackDark/gatepost/src/logging"
	"github.com/BlackDark/gatepost/src/oidc"
)

func newErrorBodyTestAuth(t *testing.T) *Gatepost {
	t.Helper()

	return &Gatepost{
		logger: logging.CreateLogger(logging.LevelDebug),
		Config: &config.Config{
			Secret: "0123456789abcdef0123456789abcdef",
			Provider: &config.ProviderConfig{
				ClientId:                 "super-secret-client-id",
				ClientSecret:             "super-secret-client-secret",
				OidcTimeoutSeconds:       5,
				RevokeTokensOnLogoutBool: true,
			},
		},
	}
}

func TestCapIdcErrorBody_ScrubsClientSecretAndId(t *testing.T) {
	toa := newErrorBodyTestAuth(t)

	body := []byte(`{"error":"invalid_client","echo":"client_secret=super-secret-client-secret client_id=super-secret-client-id"}`)

	got := capIdcErrorBody(toa, body)

	if strings.Contains(got, "super-secret-client-secret") || strings.Contains(got, "super-secret-client-id") {
		t.Fatalf("credentials leaked into error body: %s", got)
	}
	if !strings.Contains(got, "[REDACTED]") {
		t.Fatalf("expected redaction marker, got %s", got)
	}
}

func TestCapIdcErrorBody_Truncates(t *testing.T) {
	toa := newErrorBodyTestAuth(t)

	got := capIdcErrorBody(toa, []byte(strings.Repeat("a", 5000)))

	if len(got) > maxIdcErrorBody+len("...(truncated)") {
		t.Fatalf("body not truncated: %d bytes", len(got))
	}
	if !strings.HasSuffix(got, "...(truncated)") {
		t.Fatal("expected truncation marker")
	}
}

func TestCapIdcErrorBody_ScrubsSecretKeyName(t *testing.T) {
	toa := newErrorBodyTestAuth(t)

	got := capIdcErrorBody(toa, []byte(`{"client_secret":"value-that-is-not-the-config-one"}`))

	if strings.Contains(got, "value-that-is-not-the-config-one") {
		t.Fatalf("unscubbed secret echo: %s", got)
	}
}

func TestIntrospectToken_InactiveReturnsFalseNilError(t *testing.T) {
	toa := newErrorBodyTestAuth(t)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"active":false}`))
	}))
	defer server.Close()

	toa.httpClient = server.Client()
	toa.DiscoveryDocument = &oidc.OidcDiscovery{IntrospectionEndpoint: server.URL}

	active, _, err := toa.introspectToken("some-token")
	if err != nil {
		t.Fatalf("inactive token must not be an error: %v", err)
	}
	if active {
		t.Fatal("active must be false")
	}
}

func TestIntrospectToken_MissingActiveIsError(t *testing.T) {
	toa := newErrorBodyTestAuth(t)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"scope":"openid"}`))
	}))
	defer server.Close()

	toa.httpClient = server.Client()
	toa.DiscoveryDocument = &oidc.OidcDiscovery{IntrospectionEndpoint: server.URL}

	active, claims, err := toa.introspectToken("some-token")
	if err == nil {
		t.Fatal("missing active must be an error")
	}
	if active || claims != nil {
		t.Fatal("no claims may be returned alongside an error")
	}
}

func TestIntrospectToken_NonOKIsError(t *testing.T) {
	toa := newErrorBodyTestAuth(t)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte(`{"active":true}`))
	}))
	defer server.Close()

	toa.httpClient = server.Client()
	toa.DiscoveryDocument = &oidc.OidcDiscovery{IntrospectionEndpoint: server.URL}

	active, claims, err := toa.introspectToken("some-token")
	if err == nil {
		t.Fatal("non-200 must be an error")
	}
	if active || claims != nil {
		t.Fatal("a failing introspection must never look active")
	}
}

func TestRevokeToken_PostsRefreshTokenWithClientSecret(t *testing.T) {
	toa := newErrorBodyTestAuth(t)

	var got url.Values

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		got = r.PostForm
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	toa.httpClient = server.Client()
	toa.DiscoveryDocument = &oidc.OidcDiscovery{RevocationEndpoint: server.URL}

	if err := toa.revokeToken(context.Background(), "refresh-token-value"); err != nil {
		t.Fatalf("revokeToken: %v", err)
	}

	if got.Get("token") != "refresh-token-value" {
		t.Fatalf("token=%q", got.Get("token"))
	}
	if got.Get("token_type_hint") != "refresh_token" {
		t.Fatalf("token_type_hint=%q", got.Get("token_type_hint"))
	}
	if got.Get("client_secret") != toa.Config.Provider.ClientSecret {
		t.Fatal("client_secret must be sent")
	}
}

func TestRevokeToken_PublicClientSendsClientIdWithoutSecret(t *testing.T) {
	toa := newErrorBodyTestAuth(t)
	toa.Config.Provider.ClientSecret = ""

	var got url.Values
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		got = r.PostForm
	}))
	defer server.Close()

	toa.httpClient = server.Client()
	toa.DiscoveryDocument = &oidc.OidcDiscovery{RevocationEndpoint: server.URL}

	if err := toa.revokeToken(context.Background(), "refresh-token-value"); err != nil {
		t.Fatalf("revokeToken: %v", err)
	}

	if got.Get("token") != "refresh-token-value" || got.Get("client_id") != toa.Config.Provider.ClientId {
		t.Fatal("token and client_id must be sent")
	}
	if got.Has("client_secret") {
		t.Fatal("a public client must not send client_secret")
	}
}

func TestRevokeToken_ErrorDoesNotLeakEchoedToken(t *testing.T) {
	const refreshToken = "refresh+token/value="

	for name, echo := range map[string]string{
		"decoded":  refreshToken,
		"raw form": url.Values{"token": {refreshToken}}.Encode(),
	} {
		t.Run(name, func(t *testing.T) {
			toa := newErrorBodyTestAuth(t)

			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(echo))
			}))
			defer server.Close()

			toa.httpClient = server.Client()
			toa.DiscoveryDocument = &oidc.OidcDiscovery{RevocationEndpoint: server.URL}

			err := toa.revokeToken(context.Background(), refreshToken)
			if err == nil {
				t.Fatal("a rejected revocation must be an error")
			}
			if strings.Contains(err.Error(), echo) {
				t.Fatalf("refresh token leaked into the error: %s", err)
			}
		})
	}
}

func TestRevokeToken_NoOpCases(t *testing.T) {
	toa := newErrorBodyTestAuth(t)

	// Revocation disabled.
	toa.Config.Provider.RevokeTokensOnLogoutBool = false
	toa.DiscoveryDocument = &oidc.OidcDiscovery{RevocationEndpoint: "http://127.0.0.1:1/"}
	if err := toa.revokeToken(context.Background(), "rt"); err != nil {
		t.Fatalf("disabled revocation must be a no-op, got %v", err)
	}

	// No endpoint.
	toa.Config.Provider.RevokeTokensOnLogoutBool = true
	toa.DiscoveryDocument = &oidc.OidcDiscovery{}
	if err := toa.revokeToken(context.Background(), "rt"); err != nil {
		t.Fatalf("missing endpoint must be a no-op, got %v", err)
	}

	// Empty refresh token.
	toa.DiscoveryDocument = &oidc.OidcDiscovery{RevocationEndpoint: "http://127.0.0.1:1/"}
	if err := toa.revokeToken(context.Background(), ""); err != nil {
		t.Fatalf("empty refresh token must be a no-op, got %v", err)
	}
}

func TestAuthParamsForChallenge(t *testing.T) {
	toa := newErrorBodyTestAuth(t)

	if params := toa.authParamsForChallenge(true); params != nil {
		t.Fatalf("max_age must be absent when disabled, got %v", params)
	}

	toa.Config.Provider.MaxAuthAgeSeconds = 300

	if params := toa.authParamsForChallenge(false); params != nil {
		t.Fatalf("must be nil outside a challenge, got %v", params)
	}

	params := toa.authParamsForChallenge(true)
	if params["max_age"] != "300" {
		t.Fatalf("max_age=%q", params["max_age"])
	}
}

func TestAuthTimeIsFresh(t *testing.T) {
	toa := newErrorBodyTestAuth(t)

	now := time.Now()

	// Disabled: always fresh.
	if !toa.authTimeIsFresh(nil, now) {
		t.Fatal("feature disabled must always be fresh")
	}

	toa.Config.Provider.MaxAuthAgeSeconds = 300

	if toa.authTimeIsFresh(nil, now) {
		t.Fatal("missing auth_time must not be fresh when step-up is enabled")
	}
	if toa.authTimeIsFresh(map[string]any{}, now) {
		t.Fatal("missing auth_time must not be fresh when step-up is enabled")
	}

	nowUnix := float64(now.Add(-1 * time.Minute).Unix())
	if !toa.authTimeIsFresh(map[string]any{"auth_time": nowUnix}, now) {
		t.Fatal("recent auth_time must be fresh")
	}
	if !toa.authTimeIsFresh(map[string]any{"auth_time": now.Add(-1 * time.Minute).Format(time.RFC3339)}, now) {
		t.Fatal("RFC3339 auth_time must be accepted")
	}
	if toa.authTimeIsFresh(map[string]any{"auth_time": float64(now.Add(-time.Hour).Unix())}, now) {
		t.Fatal("stale auth_time must not be fresh")
	}
	if toa.authTimeIsFresh(map[string]any{"auth_time": "not-a-time"}, now) {
		t.Fatal("unparseable auth_time must not be fresh")
	}
}

func TestAuthTimeFromClaims_JSONNumber(t *testing.T) {
	claims := map[string]any{"auth_time": json.Number("1700000000")}

	got, ok := authTimeFromClaims(claims)
	if !ok || got.Unix() != 1700000000 {
		t.Fatalf("auth_time=%v ok=%v", got, ok)
	}
}

func TestCapIdcErrorBody_ScrubsTokenParameters(t *testing.T) {
	toa := newErrorBodyTestAuth(t)

	body := []byte(`{"error":"invalid_grant","refresh_token":"rt-secret-123","access_token":"at-secret-456","id_token":"idt-secret-789","code_verifier":"pkce-secret-000"}`)

	got := capIdcErrorBody(toa, body)

	for _, leaked := range []string{"rt-secret-123", "at-secret-456", "idt-secret-789", "pkce-secret-000"} {
		if strings.Contains(got, leaked) {
			t.Fatalf("token material %q leaked into error body: %s", leaked, got)
		}
	}
}

func TestGetClientAssertionJwtToken_IncludesUniqueJti(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	toa := newErrorBodyTestAuth(t)
	toa.ClientJwtPrivateKey = key
	toa.Config.Provider.Url = "https://idp.example.com"
	toa.Config.Provider.ClientJwtPrivateKeyId = "kid-1"

	tok1, err := toa.getClientAssertionJwtToken()
	if err != nil {
		t.Fatalf("first assertion: %v", err)
	}
	tok2, err := toa.getClientAssertionJwtToken()
	if err != nil {
		t.Fatalf("second assertion: %v", err)
	}

	parseJti := func(raw string) string {
		claims := jwt.MapClaims{}
		parsed, err := jwt.ParseWithClaims(raw, claims, func(_ *jwt.Token) (any, error) {
			return &key.PublicKey, nil
		})
		if err != nil || !parsed.Valid {
			t.Fatalf("parse assertion: %v", err)
		}
		jti, _ := claims["jti"].(string)
		return jti
	}

	jti1 := parseJti(tok1)
	jti2 := parseJti(tok2)
	if jti1 == "" || jti2 == "" {
		t.Fatalf("expected non-empty jti claims, got %q and %q", jti1, jti2)
	}
	if jti1 == jti2 {
		t.Fatalf("expected unique jti per assertion, got duplicate %q", jti1)
	}
}

func TestIntrospectToken_PrivateKeyJwtOmitsBasicAuth(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	var gotAuthHeader string
	var gotAssertionType string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuthHeader = r.Header.Get("Authorization")
		if err := r.ParseForm(); err == nil {
			gotAssertionType = r.Form.Get("client_assertion_type")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"active":true}`))
	}))
	defer srv.Close()

	toa := newErrorBodyTestAuth(t)
	toa.httpClient = srv.Client()
	toa.ClientJwtPrivateKey = key
	toa.Config.Provider.Url = srv.URL
	toa.Config.Provider.ClientJwtPrivateKeyId = "kid-1"
	toa.DiscoveryDocument = &oidc.OidcDiscovery{IntrospectionEndpoint: srv.URL}

	active, _, err := toa.introspectToken("tok")
	if err != nil || !active {
		t.Fatalf("active=%v err=%v", active, err)
	}
	if gotAuthHeader != "" {
		t.Fatalf("expected no Basic Authorization header when using private_key_jwt, got %q", gotAuthHeader)
	}
	if gotAssertionType != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" {
		t.Fatalf("client_assertion_type=%q", gotAssertionType)
	}
}

func TestRenewToken_SendsResourceParameter(t *testing.T) {
	var gotResources []string
	var gotPlural []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err == nil {
			gotResources = r.Form["resource"]
			gotPlural = r.Form["resources"]
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"new-at","expires_in":300}`))
	}))
	defer srv.Close()

	toa := newErrorBodyTestAuth(t)
	toa.httpClient = srv.Client()
	toa.Config.Scopes = []string{"openid"}
	toa.Config.RequestedResources = []string{"https://api.example.com"}
	toa.DiscoveryDocument = &oidc.OidcDiscovery{TokenEndpoint: srv.URL}

	if _, err := toa.renewToken("refresh-1"); err != nil {
		t.Fatalf("renewToken: %v", err)
	}
	if len(gotResources) != 1 || gotResources[0] != "https://api.example.com" {
		t.Fatalf("resource=%v, want [https://api.example.com]", gotResources)
	}
	if len(gotPlural) != 0 {
		t.Fatalf("unexpected typo parameter resources=%v", gotPlural)
	}
}

func TestProviderRequests_PostIsNotReplayedToRedirectTarget(t *testing.T) {
	for _, status := range []int{http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var received, redirected atomic.Int32
			target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				redirected.Add(1)
			}))
			defer target.Close()
			provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost {
					received.Add(1)
				}
				http.Redirect(w, r, target.URL, status)
			}))
			defer provider.Close()

			toa := newPluginForProvider(t, provider.URL)
			toa.DiscoveryDocument = &oidc.OidcDiscovery{
				TokenEndpoint:         provider.URL,
				IntrospectionEndpoint: provider.URL,
				RevocationEndpoint:    provider.URL,
			}

			if _, err := toa.renewToken("refresh-token-value"); err == nil {
				t.Error("a redirected renewal must fail")
			}
			if _, _, err := toa.introspectToken("access-token-value"); err == nil {
				t.Error("a redirected introspection must fail")
			}
			if err := toa.revokeToken(context.Background(), "refresh-token-value"); err == nil {
				t.Error("a redirected revocation must fail")
			}
			if got := received.Load(); got != 3 {
				t.Errorf("provider received %d POST requests, want 3", got)
			}
			if got := redirected.Load(); got != 0 {
				t.Errorf("redirect target received %d requests", got)
			}
		})
	}
}

func TestProviderRequests_DiscoveryFollowsRedirects(t *testing.T) {
	mux := http.NewServeMux()
	provider := httptest.NewServer(mux)
	defer provider.Close()
	mux.Handle("/.well-known/openid-configuration", http.RedirectHandler("/moved", http.StatusMovedPermanently))
	mux.HandleFunc("/moved", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"issuer":"https://issuer.example"}`))
	})

	toa := newPluginForProvider(t, provider.URL)
	providerURL, err := url.Parse(provider.URL)
	if err != nil {
		t.Fatal(err)
	}

	document, err := GetOidcDiscoveryContext(context.Background(), toa.logger, toa.httpClient, providerURL)
	if err != nil {
		t.Fatalf("GetOidcDiscoveryContext: %v", err)
	}
	if document.Issuer != "https://issuer.example" {
		t.Fatalf("issuer=%q", document.Issuer)
	}
}

func TestGetUserInfo_RedirectNeverLeavesHTTPS(t *testing.T) {
	const accessToken = "access-token"
	var received atomic.Value
	userInfo := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received.Store(r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"sub":"subject"}`))
	})
	plain := httptest.NewServer(userInfo)
	defer plain.Close()

	mux := http.NewServeMux()
	mux.Handle("/final", userInfo)
	mux.Handle("/to-https", http.RedirectHandler("/final", http.StatusTemporaryRedirect))
	mux.Handle("/to-https-then-http", http.RedirectHandler("/to-http", http.StatusTemporaryRedirect))
	mux.Handle("/to-http", http.RedirectHandler(plain.URL, http.StatusTemporaryRedirect))
	provider := httptest.NewTLSServer(mux)
	defer provider.Close()

	for path, want := range map[string]string{
		"/to-https":           "Bearer " + accessToken,
		"/to-http":            "",
		"/to-https-then-http": "",
	} {
		t.Run(path, func(t *testing.T) {
			received.Store("")
			toa := newPluginForProvider(t, provider.URL)
			toa.httpClient.Transport = provider.Client().Transport
			toa.DiscoveryDocument = &oidc.OidcDiscovery{UserinfoEndpoint: provider.URL + path}

			_, err := toa.getUserInfo(accessToken, "subject")

			if (err == nil) != (want != "") {
				t.Errorf("getUserInfo error = %v", err)
			}
			if got := received.Load(); got != want {
				t.Errorf("redirect target received Authorization %q, want %q", got, want)
			}
		})
	}
}

func newPluginForProvider(t *testing.T, providerURL string) *Gatepost {
	t.Helper()

	cfg := CreateConfig()
	cfg.Secret = "0123456789abcdef0123456789abcdef"
	cfg.Provider.Url = providerURL
	cfg.Provider.ClientId = "client-id"
	cfg.Provider.ClientSecret = "client-secret"
	cfg.Provider.RevokeTokensOnLogout = "true"

	handler, err := New(context.Background(), nil, cfg, "test")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return handler.(*Gatepost)
}

func TestProviderErrors_DoNotLeakSentSecrets(t *testing.T) {
	const secret = "sent+secret/value= end"

	for name, echo := range map[string]string{
		"decoded":           secret,
		"form encoded":      url.QueryEscape(secret),
		"lowercase percent": "sent%2bsecret%2fvalue%3d%20end",
		"JSON slash":        `sent+secret\/value= end`,
		"JSON unicode":      `sent\u002Bsecret\u002fvalue\u003d\u0020end`,
	} {
		for _, status := range []int{http.StatusBadRequest, http.StatusTemporaryRedirect} {
			t.Run(name+" "+http.StatusText(status), func(t *testing.T) {
				provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Location", "/elsewhere")
					w.WriteHeader(status)
					_, _ = w.Write([]byte("rejected " + echo))
				}))
				defer provider.Close()

				toa := newPluginForProvider(t, provider.URL)
				toa.DiscoveryDocument = &oidc.OidcDiscovery{
					TokenEndpoint:         provider.URL,
					IntrospectionEndpoint: provider.URL,
					RevocationEndpoint:    provider.URL,
				}

				var revokeErr error
				output := captureStdout(t, func() {
					_, _ = toa.renewToken(secret)
					_, _, _ = toa.introspectToken(secret)
					revokeErr = toa.revokeToken(context.Background(), secret)
				})
				if revokeErr == nil {
					t.Fatal("a rejected revocation must be an error")
				}
				output += revokeErr.Error()

				if got := strings.Count(output, "rejected [REDACTED]"); got != 3 {
					t.Errorf("redacted %d of 3 provider errors: %s", got, output)
				}
				if strings.Contains(output, echo) {
					t.Errorf("secret leaked: %s", output)
				}
			})
		}
	}
}

func TestExchangeAuthCode_RejectedLongCodeDoesNotLeak(t *testing.T) {
	code := strings.Repeat("long-code/", 1<<17)
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// PostFormValue is empty for a body that did not arrive in full.
		echo := url.QueryEscape(r.PostFormValue("code"))
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte("rejected " + echo))
	}))
	defer provider.Close()

	toa := newPluginForProvider(t, provider.URL)
	toa.Config.Provider.UsePkceBool = false
	toa.DiscoveryDocument = &oidc.OidcDiscovery{TokenEndpoint: provider.URL}

	var err error
	output := captureStdout(t, func() {
		_, err = exchangeAuthCode(toa, httptest.NewRequest(http.MethodGet, "/oidc/callback", nil), code, "")
	})

	if err == nil {
		t.Fatal("a rejected exchange must fail")
	}
	if !strings.Contains(output, "rejected [REDACTED]...(truncated)") || strings.Contains(output, "long-code") {
		t.Fatalf("code not redacted: %.700s", output)
	}
}

func TestIntrospectToken_ErrorDoesNotLeakBasicCredentials(t *testing.T) {
	var credentials string
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		credentials = strings.TrimPrefix(r.Header.Get("Authorization"), "Basic ")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("rejected " + credentials))
	}))
	defer provider.Close()

	toa := newPluginForProvider(t, provider.URL)
	toa.Config.Provider.ClientId = "client"
	toa.Config.Provider.ClientSecret = "client-secret"
	toa.DiscoveryDocument = &oidc.OidcDiscovery{IntrospectionEndpoint: provider.URL}

	output := captureStdout(t, func() { _, _, _ = toa.introspectToken("access-token") })

	if credentials == "" || !strings.Contains(output, "rejected [REDACTED]") || strings.Contains(output, credentials) {
		t.Fatalf("Basic credentials not redacted: %s", output)
	}
}

func TestCapIdcErrorBody_RedactsEveryEchoedForm(t *testing.T) {
	padding := strings.Repeat("-", maxIdcErrorBody-len("abc"))

	for name, tc := range map[string]struct {
		body    string
		secrets []string
		want    string
	}{
		"shorter secret first":             {"token abcdef.", []string{"abc", "abcdef"}, "token [REDACTED]."},
		"partly overlapping secrets":       {"token abcdef.", []string{"abcd", "cdef"}, "token [REDACTED]."},
		"JSON short escapes":               {`x\ty\nz\"."`, []string{"x\ty\nz\""}, `[REDACTED]."`},
		"JSON surrogate pair":              {`s\ud83d\uDE00e.`, []string{"s\U0001F600e"}, "[REDACTED]."},
		"JSON escaped non-ASCII":           {`s\u00e9e.`, []string{"s\u00e9e"}, "[REDACTED]."},
		"percent-encoded non-ASCII":        {"s%c3%A9e.", []string{"s\u00e9e"}, "[REDACTED]."},
		"plus in a form-encoded secret":    {"a+b%2Bc.", []string{"a b+c"}, "[REDACTED]."},
		"literal escape characters":        {`a\tb%41c.`, []string{`a\tb%41c`}, "[REDACTED]."},
		"literal repeated backslashes":     {`a\\b.`, []string{`a\\b`}, "[REDACTED]."},
		"literal escape after decoded":     {`a\/%25x.`, []string{"a/%25x"}, "[REDACTED]."},
		"decoded escape after literal":     {`%25a%2525b.`, []string{"%25a%25b"}, "[REDACTED]."},
		"literal percent then cut":         {padding + "a%25xyz", []string{"a%x"}, padding + "[REDACTED]...(truncated)"},
		"literal prefix of its encoding":   {"%2525.", []string{"%25"}, "[REDACTED]."},
		"line breaks and controls":         {"<p>\r\n\tbad\x1b[31m\u0085</p>", nil, "<p>   bad [31m </p>"},
		"unrelated escape near the cut":    {padding[:len(padding)-5] + `\"ab%20cd`, []string{"xyz"}, padding[:len(padding)-5] + `\"ab%20c...(truncated)`},
		"surrogate pair cut by truncation": {padding[:len(padding)-6] + `s\ud83d\ude00`, []string{"s\U0001F600"}, padding[:len(padding)-6] + "[REDACTED]...(truncated)"},
		"JSON-escaped percent sign":        {`a\u00252Fb.`, []string{"a/b"}, "[REDACTED]."},
		"literal percent escaped as JSON":  {`a\u00252Fb.`, []string{"a%2Fb"}, "[REDACTED]."},
		"JSON-escaped percent sign cut":    {padding[:len(padding)-5] + `a\u00252Fb`, []string{"a/b"}, padding[:len(padding)-5] + "[REDACTED]...(truncated)"},
		"lone surrogate near the cut":      {padding[:len(padding)-6] + `\ud83d abc`, []string{"xyz"}, padding[:len(padding)-6] + `\ud83d ab...(truncated)`},
		"lone low surrogate at the cut":    {padding[:len(padding)-3] + `\ude00abc`, []string{"xyz"}, padding[:len(padding)-3] + `\ude00...(truncated)`},
		"unrelated text":                   {"invalid_grant 100% a+b", []string{"a b c", "xyz"}, "invalid_grant 100% a+b"},
		"secret cut by truncation":         {padding + "abcdef", []string{"abcdef"}, padding + "[REDACTED]...(truncated)"},
		"escape cut by truncation":         {padding + "ab%2Fdef", []string{"ab/def"}, padding + "[REDACTED]...(truncated)"},
		"much longer secret":               {"code " + strings.Repeat("a", 5000), []string{strings.Repeat("a", 1<<20)}, "code [REDACTED]...(truncated)"},
	} {
		t.Run(name, func(t *testing.T) {
			if got := capIdcErrorBody(nil, []byte(tc.body), tc.secrets...); got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestGetUserInfo_ErrorDoesNotLeakAccessToken(t *testing.T) {
	const accessToken = "access+token/value="
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte("rejected " + accessToken))
	}))
	defer provider.Close()

	toa := newPluginForProvider(t, provider.URL)
	toa.DiscoveryDocument = &oidc.OidcDiscovery{UserinfoEndpoint: provider.URL}

	output := captureStdout(t, func() { _, _ = toa.getUserInfo(accessToken, "subject") })

	if !strings.Contains(output, "rejected [REDACTED]") || strings.Contains(output, accessToken) {
		t.Fatalf("access token not redacted: %s", output)
	}
}
