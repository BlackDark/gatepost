package main

import (
	"context"
	"net/http"
	"slices"
	"testing"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"

	src "github.com/BlackDark/gatepost/src"
)

func newCheckRequest(method, scheme, host, path string, headers map[string]string) *authv3.CheckRequest {
	return &authv3.CheckRequest{
		Attributes: &authv3.AttributeContext{
			Request: &authv3.AttributeContext_Request{
				Http: &authv3.AttributeContext_HttpRequest{
					Method:  method,
					Scheme:  scheme,
					Host:    host,
					Path:    path,
					Headers: headers,
				},
			},
		},
	}
}

func TestBuildHTTPRequest_ReconstructsFromAttributes(t *testing.T) {
	req := newCheckRequest("GET", "https", "app.example.com", "/oidc/callback?state=abc", map[string]string{
		"cookie":     "a=1",
		"x-custom":   "v1,v2",
		":method":    "GET",
		":path":      "/oidc/callback?state=abc",
		":scheme":    "https",
		":authority": "app.example.com",
	})

	httpReq, err := buildHTTPRequest(context.Background(), req)
	if err != nil {
		t.Fatalf("buildHTTPRequest: %v", err)
	}

	if httpReq.Method != http.MethodGet {
		t.Fatalf("Method=%q", httpReq.Method)
	}
	if httpReq.URL.Path != "/oidc/callback" {
		t.Fatalf("Path=%q", httpReq.URL.Path)
	}
	if httpReq.URL.RawQuery != "state=abc" {
		t.Fatalf("RawQuery=%q", httpReq.URL.RawQuery)
	}
	if httpReq.Host != "app.example.com" {
		t.Fatalf("Host=%q", httpReq.Host)
	}
	if got := httpReq.Header.Get("Cookie"); got != "a=1" {
		t.Fatalf("Cookie=%q", got)
	}
	if got := httpReq.Header.Values("X-Custom"); len(got) != 1 || got[0] != "v1,v2" {
		t.Fatalf("X-Custom=%q", got)
	}
	// pseudo-headers must not leak into the reconstructed request headers
	if httpReq.Header.Get(":method") != "" {
		t.Fatal("pseudo-header :method leaked into headers")
	}
}

func TestBuildHTTPRequest_KeepsCommasInValues(t *testing.T) {
	headers := map[string]string{
		"user-agent":        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko)",
		"if-modified-since": "Wed, 21 Oct 2015 07:28:00 GMT",
		"cookie":            "prefs=a,b; theme=dark",
	}

	httpReq, err := buildHTTPRequest(context.Background(), newCheckRequest("GET", "https", "app.example.com", "/", headers))
	if err != nil {
		t.Fatalf("buildHTTPRequest: %v", err)
	}

	for name, want := range headers {
		if got := httpReq.Header.Values(name); len(got) != 1 || got[0] != want {
			t.Errorf("%s=%q, want one value %q", name, got, want)
		}
	}
	if cookie, err := httpReq.Cookie("prefs"); err != nil || cookie.Value != "a,b" {
		t.Errorf("prefs cookie=%v, %v", cookie, err)
	}
}

func TestCheck_AllowReturnsOkResponseWithHeaders(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set("X-Auth-Sub", "user-123")
		allowRequest(w, r)
	})
	srv := &grpcAuthServer{next: next}

	resp, err := srv.Check(context.Background(), newCheckRequest("GET", "https", "app.example.com", "/", nil))
	if err != nil {
		t.Fatalf("Check: %v", err)
	}

	ok, isOk := resp.GetHttpResponse().(*authv3.CheckResponse_OkResponse)
	if !isOk {
		t.Fatalf("expected OkResponse, got %T", resp.GetHttpResponse())
	}

	found := false
	for _, h := range ok.OkResponse.GetHeaders() {
		if h.GetHeader().GetKey() == "X-Auth-Sub" && h.GetHeader().GetValue() == "user-123" {
			found = true
		}
	}
	if !found {
		t.Fatalf("X-Auth-Sub header missing from OkResponse: %+v", ok.OkResponse.GetHeaders())
	}
}

// TestCheck_DenyPreservesLocationAndSetCookie is the regression test for the
// bug this gRPC mode exists to avoid: HTTP-mode ext_authz on Envoy Gateway
// silently drops Location/Set-Cookie on denied (redirect) responses because
// there's no allowed_client_headers field in the SecurityPolicy API. gRPC
// mode's DeniedHttpResponse.Headers is the explicit, full response, so
// nothing should be dropped here.
func TestCheck_DenyPreservesLocationAndSetCookie(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Set-Cookie", "a=1; Path=/")
		w.Header().Add("Set-Cookie", "b=2; Path=/")
		w.Header().Set("Location", "https://idp.example.com/authorize")
		w.WriteHeader(http.StatusFound)
	})
	srv := &grpcAuthServer{next: next}

	resp, err := srv.Check(context.Background(), newCheckRequest("GET", "https", "app.example.com", "/", nil))
	if err != nil {
		t.Fatalf("Check: %v", err)
	}

	denied, isDenied := resp.GetHttpResponse().(*authv3.CheckResponse_DeniedResponse)
	if !isDenied {
		t.Fatalf("expected DeniedResponse, got %T", resp.GetHttpResponse())
	}

	if got := denied.DeniedResponse.GetStatus().GetCode(); int32(got) != http.StatusFound {
		t.Fatalf("status=%v want 302", got)
	}

	var location string
	var cookies []string
	for _, h := range denied.DeniedResponse.GetHeaders() {
		switch h.GetHeader().GetKey() {
		case "Location":
			location = h.GetHeader().GetValue()
		case "Set-Cookie":
			cookies = append(cookies, h.GetHeader().GetValue())
			if h.GetAppendAction() != corev3.HeaderValueOption_APPEND_IF_EXISTS_OR_ADD {
				t.Fatalf("Set-Cookie append action=%v want APPEND_IF_EXISTS_OR_ADD (would clobber second cookie otherwise)", h.GetAppendAction())
			}
		}
	}

	if location != "https://idp.example.com/authorize" {
		t.Fatalf("Location=%q", location)
	}
	if len(cookies) != 2 {
		t.Fatalf("Set-Cookie count=%d want 2, got %v", len(cookies), cookies)
	}
}

func TestCheck_InvalidRequestReturnsBadRequest(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("next must not be called for a malformed CheckRequest")
	})
	srv := &grpcAuthServer{next: next}

	// Missing Http attributes entirely -> buildHTTPRequest still succeeds
	// (empty method/host/path), but an invalid scheme+host+path combination
	// that fails url construction should be rejected before calling next.
	req := newCheckRequest("GET", "https", "\x7f", "/", nil)

	resp, err := srv.Check(context.Background(), req)
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	denied, isDenied := resp.GetHttpResponse().(*authv3.CheckResponse_DeniedResponse)
	if !isDenied {
		t.Fatalf("expected DeniedResponse for invalid request, got %T", resp.GetHttpResponse())
	}
	if got := denied.DeniedResponse.GetStatus().GetCode(); int32(got) != http.StatusBadRequest {
		t.Fatalf("status=%v want 400", got)
	}
}

// TestCheck_AllowThroughRealAllowStub exercises the actual "allow" handler
// used in main.go (copies req.Header, mutated by attachHeaders, onto the
// ResponseWriter) through the gRPC Check() path, not a hand-rolled stub.
func TestCheck_AllowThroughRealAllowStub(t *testing.T) {
	// Simulates what Gatepost.ServeHTTP does before calling next on
	// an authorized public route: it mutates req.Header via attachHeaders,
	// then invokes next.ServeHTTP(rw, req) with the same req.
	wrapped := http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		r.Header.Set("X-Auth-Sub", "user-123")
		allowRequest(rw, r)
	})

	srv := &grpcAuthServer{next: wrapped}
	resp, err := srv.Check(context.Background(), newCheckRequest("GET", "https", "app.example.com", "/", nil))
	if err != nil {
		t.Fatalf("Check: %v", err)
	}

	ok, isOk := resp.GetHttpResponse().(*authv3.CheckResponse_OkResponse)
	if !isOk {
		t.Fatalf("expected OkResponse, got %T", resp.GetHttpResponse())
	}
	found := false
	for _, h := range ok.OkResponse.GetHeaders() {
		if h.GetHeader().GetKey() == "X-Auth-Sub" && h.GetHeader().GetValue() == "user-123" {
			found = true
		}
	}
	if !found {
		t.Fatalf("X-Auth-Sub missing: %+v", ok.OkResponse.GetHeaders())
	}
}

// TestRecoveryInterceptor_ConvertsPanicToError is the regression test for the panic
// isolation this gRPC server relies on: grpc-go's default behavior (unlike
// net/http) is to crash the whole process on a handler panic, which would
// take the entire auth service down on any single malformed/unexpected
// request. Check() must not be the entrypoint used to test this directly
// (the recovery lives in the UnaryServerInterceptor wired in runGRPCServer,
// not in Check itself), so this exercises the interceptor.
func TestRecoveryInterceptor_ConvertsPanicToError(t *testing.T) {
	panicking := func(ctx context.Context, req any) (any, error) {
		panic("boom")
	}

	_, err := recoveryInterceptor(context.Background(), nil, &grpc.UnaryServerInfo{FullMethod: "/test"}, panicking)
	if err == nil {
		t.Fatal("expected error after recovering panic, got nil")
	}
}

func TestCheck_OkResponseIsADiffAgainstTheOriginalRequest(t *testing.T) {
	// Behaves like Gatepost in front of the terminal handler: strips an identity
	// header and an alias spelling, sets the verified identity, keeps the rest.
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Del("X-Forwarded-Email")
		delete(r.Header, "X_forwarded_user")
		r.Header.Set("X-Forwarded-User", "verified")
		allowRequest(w, r)
	})
	srv := &grpcAuthServer{next: next}

	resp, err := srv.Check(context.Background(), newCheckRequest("GET", "https", "app.example.com", "/", map[string]string{
		"x-forwarded-user":  "attacker",
		"x-forwarded-email": "attacker@example.com",
		"x_forwarded_user":  "attacker",
		"x-keep":            "unchanged",
	}))
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	ok, isOk := resp.GetHttpResponse().(*authv3.CheckResponse_OkResponse)
	if !isOk {
		t.Fatalf("expected OkResponse, got %T", resp.GetHttpResponse())
	}

	remove := ok.OkResponse.GetHeadersToRemove()
	if len(remove) != 2 || remove[0] != "X-Forwarded-Email" || remove[1] != "X_forwarded_user" {
		t.Errorf("headers_to_remove=%v, want [X-Forwarded-Email X_forwarded_user]", remove)
	}

	set := ok.OkResponse.GetHeaders()
	if len(set) != 1 {
		t.Fatalf("headers=%+v, want exactly the changed X-Forwarded-User", set)
	}
	h := set[0]
	if h.GetHeader().GetKey() != "X-Forwarded-User" || h.GetHeader().GetValue() != "verified" {
		t.Errorf("header=%+v", h)
	}
	if h.GetAppendAction() != corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD {
		t.Errorf("append action=%v, want OVERWRITE_IF_EXISTS_OR_ADD so the client value is replaced", h.GetAppendAction())
	}
}

func TestCheck_AllowSendsResponseHeadersToTheClient(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Set-Cookie", "session.0=new; Path=/")
		w.Header().Add("Set-Cookie", "session.1=new; Path=/")
		allowRequest(w, r)
	})
	srv := &grpcAuthServer{next: next}

	resp, err := srv.Check(context.Background(), newCheckRequest("GET", "https", "app.example.com", "/", map[string]string{
		"set-cookie": "client=value",
	}))
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	ok, isOk := resp.GetHttpResponse().(*authv3.CheckResponse_OkResponse)
	if !isOk {
		t.Fatalf("expected OkResponse, got %T", resp.GetHttpResponse())
	}

	if upstream := ok.OkResponse.GetHeaders(); len(upstream) != 0 {
		t.Errorf("upstream request headers=%+v, want none: the backend must not receive the session cookie", upstream)
	}

	var cookies []string
	for _, h := range ok.OkResponse.GetResponseHeadersToAdd() {
		if h.GetHeader().GetKey() != "Set-Cookie" {
			t.Errorf("unexpected response header %+v", h)
			continue
		}
		if h.GetAppendAction() != corev3.HeaderValueOption_APPEND_IF_EXISTS_OR_ADD {
			t.Errorf("append action=%v, want APPEND_IF_EXISTS_OR_ADD so cookies from the backend survive", h.GetAppendAction())
		}
		cookies = append(cookies, h.GetHeader().GetValue())
	}
	if !slices.Equal(cookies, []string{"session.0=new; Path=/", "session.1=new; Path=/"}) {
		t.Errorf("Set-Cookie=%q, want both session cookies and no client-sent value", cookies)
	}
}

func TestCheck_FrontChannelLogoutPageIsNotForwardedToTheBackend(t *testing.T) {
	cfg, err := parseMultiConfigFile(writeYAML(t, `
clients:
  - id: app
    hosts: [app.example.com]
    secret: "0123456789abcdef0123456789abcdef"
    provider:
      url: `+idpURL(t)+`
      clientId: client
      clientSecret: client-secret
    cookieNamePrefix: app
`))
	if err != nil {
		t.Fatal(err)
	}
	hosts, err := buildHostMap(context.Background(), cfg, http.HandlerFunc(allowRequest), handlerFactory(src.New))
	if err != nil {
		t.Fatal(err)
	}
	router := newHostRouter()
	router.swap(hosts)
	srv := &grpcAuthServer{next: router}

	resp, err := srv.Check(context.Background(), newCheckRequest("GET", "https", "app.example.com", "/frontchannel-logout", nil))
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	denied, isDenied := resp.GetHttpResponse().(*authv3.CheckResponse_DeniedResponse)
	if !isDenied {
		t.Fatalf("expected DeniedResponse carrying the logout page, got %T", resp.GetHttpResponse())
	}
	if got := codes.Code(resp.GetStatus().GetCode()); got == codes.OK { //nolint:gosec // gRPC codes are small and non-negative
		t.Error("gRPC status is OK, which lets the request through to the backend")
	}
	if got := int32(denied.DeniedResponse.GetStatus().GetCode()); got != http.StatusOK {
		t.Errorf("status=%d, want 200", got)
	}
	if denied.DeniedResponse.GetBody() == "" {
		t.Error("logout page body is empty")
	}
}

func TestBuildHTTPRequest_SetsTLSFromSchemeAndValidatesPath(t *testing.T) {
	httpsReq, err := buildHTTPRequest(context.Background(), newCheckRequest("GET", "https", "app.example.com", "/app", nil))
	if err != nil {
		t.Fatalf("https buildHTTPRequest: %v", err)
	}
	if httpsReq.TLS == nil {
		t.Fatal("expected non-nil TLS for https scheme")
	}

	httpReq, err := buildHTTPRequest(context.Background(), newCheckRequest("GET", "http", "app.example.com", "/app", nil))
	if err != nil {
		t.Fatalf("http buildHTTPRequest: %v", err)
	}
	if httpReq.TLS != nil {
		t.Fatal("expected nil TLS for http scheme")
	}

	if _, err := buildHTTPRequest(context.Background(), newCheckRequest("GET", "https", "app.example.com", "@evil.example.com/steal", nil)); err == nil {
		t.Fatal("expected error for path without leading slash")
	}

	if _, err := buildHTTPRequest(context.Background(), newCheckRequest("GET", "javascript", "app.example.com", "/app", nil)); err == nil {
		t.Fatal("expected error for unsupported scheme")
	}
}
