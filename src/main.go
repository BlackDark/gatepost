package src

import (
	"bytes"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"text/template"
	"time"

	"github.com/BlackDark/gatepost/src/config"
	"github.com/BlackDark/gatepost/src/errorPages"
	"github.com/BlackDark/gatepost/src/rules"

	"github.com/BlackDark/gatepost/src/logging"
	"github.com/BlackDark/gatepost/src/oidc"
	"github.com/BlackDark/gatepost/src/session"
	"github.com/BlackDark/gatepost/src/utils"
)

// Client-settable headers that backends treat as proof of authentication.
// Removed on every path; attachHeaders re-sets them from a verified session.
var clientIdentityHeaders = []string{
	"X-Forwarded-User",
	"X-Forwarded-Groups",
	"X-Forwarded-Email",
	"X-Auth-Request-User",
	"X-Auth-Request-Email",
	"X-Auth-Request-Groups",
	"X-Auth-Request-Preferred-Username",
	"Remote-User",
	"Remote-Groups",
	"X-Auth-Request-Access-Token",
	"X-Auth-Request-Token",
	"X-Forwarded-Access-Token",
}

type Gatepost struct {
	logger                      *logging.Logger
	next                        http.Handler
	httpClient                  *http.Client
	ProviderURL                 *url.URL
	ClientJwtPrivateKey         *rsa.PrivateKey
	CallbackURL                 *url.URL
	Config                      *config.Config
	SessionStorage              session.SessionStorage
	DiscoveryDocument           *oidc.OidcDiscovery
	Jwks                        *oidc.JwksHandler
	Lock                        sync.RWMutex
	BypassAuthenticationRule    *rules.RequestCondition
	RedirectUriWildcardsEnabled bool

	// Discovery defaults, set once under Lock. Also copied into the config because
	// validateTokenLocally reads it directly.
	validIssuer   string
	validAudience string

	// See sessionIdleRefreshDue.
	sessionWrites sessionWriteTracker

	renewalPause renewalPause
}

// EnsureOidcDiscovery fetches the discovery document once. Jwks and the issuer
// defaults are set before DiscoveryDocument becomes visible. Failures are not
// cached, so an unreachable IdP recovers on the next request.
func (toa *Gatepost) EnsureOidcDiscovery() error {
	// Unsynchronised reads of DiscoveryDocument would race the initialisation below.
	toa.Lock.RLock()
	ready := toa.DiscoveryDocument != nil
	toa.Lock.RUnlock()

	if ready {
		return nil
	}

	toa.Lock.Lock()
	defer toa.Lock.Unlock()

	if toa.DiscoveryDocument != nil {
		return nil
	}

	parsedURL := toa.ProviderURL

	jwks := &oidc.JwksHandler{}
	toa.Jwks = jwks
	toa.logger.Log(logging.LevelDebug, "Fetching OIDC discovery document...")

	discoveryCtx, cancel := toa.oidcContext()
	defer cancel()

	oidcDiscoveryDocument, err := GetOidcDiscoveryContext(discoveryCtx, toa.logger, toa.httpClient, parsedURL)
	if err != nil {
		toa.logger.Log(logging.LevelError, "Error while retrieving discovery document: %s", err.Error())
		return err
	}

	validIssuer := toa.Config.Provider.ValidIssuer
	if validIssuer == "" {
		validIssuer = oidcDiscoveryDocument.Issuer
	}
	validAudience := toa.Config.Provider.ValidAudience
	if validAudience == "" {
		validAudience = toa.Config.Provider.ClientId
	}

	toa.logger.Log(logging.LevelInfo, "OIDC discovery ok issuer=%s auth=%s",
		oidcDiscoveryDocument.Issuer, oidcDiscoveryDocument.AuthorizationEndpoint)

	jwks.Url = oidcDiscoveryDocument.JWKSURI
	toa.validIssuer = validIssuer
	toa.validAudience = validAudience

	// validateTokenLocally reads the config values directly. Nothing mutates the
	// shared config after this point.
	toa.Config.Provider.ValidIssuer = validIssuer
	toa.Config.Provider.ValidAudience = validAudience

	toa.DiscoveryDocument = oidcDiscoveryDocument

	return nil
}

// Falls back to the configured value for a middleware built without discovery
// (tests, the Traefik catalog hack).
func (toa *Gatepost) effectiveValidIssuer() string {
	toa.Lock.RLock()
	value := toa.validIssuer
	toa.Lock.RUnlock()

	if value != "" {
		return value
	}

	if toa.Config == nil || toa.Config.Provider == nil {
		return ""
	}

	return toa.Config.Provider.ValidIssuer
}

// X-Forwarded-Proto is attacker-controlled: honoured only from a trusted proxy
// and only for schemes we are willing to put into a URL.
func (toa *Gatepost) requestScheme(req *http.Request) string {
	if toa.requestFromTrustedProxy(req) {
		if proto := lastForwardedValue(req.Header.Get("X-Forwarded-Proto")); proto != "" {
			if validForwardedProto(proto) {
				return proto
			}

			toa.logger.Log(logging.LevelWarn, "Ignoring X-Forwarded-Proto %q from a trusted proxy: not one of http, https, ws, wss", proto)
		}
	}

	if req.TLS != nil {
		return "https"
	}

	return "http"
}

// Same trusted-proxy gating as requestScheme.
func (toa *Gatepost) requestHost(req *http.Request) string {
	if toa.requestFromTrustedProxy(req) {
		// Never fall back to a client-supplied leftmost entry; use req.Host instead.
		if host := lastForwardedValue(req.Header.Get("X-Forwarded-Host")); host != "" {
			return host
		}
	}

	return req.Host
}

func (toa *Gatepost) fullHost(req *http.Request) string {
	return toa.requestScheme(req) + "://" + toa.requestHost(req)
}

func (toa *Gatepost) ensureAbsoluteUrl(req *http.Request, rawUrl string) string {
	if strings.HasPrefix(rawUrl, "http://") || strings.HasPrefix(rawUrl, "https://") {
		return rawUrl
	}

	if !strings.HasPrefix(rawUrl, "/") {
		rawUrl = "/" + rawUrl
	}

	return toa.fullHost(req) + rawUrl
}

// An empty trusted_proxies list trusts nothing.
func (toa *Gatepost) requestFromTrustedProxy(req *http.Request) bool {
	if toa.Config == nil || len(toa.Config.TrustedProxyNets) == 0 {
		return false
	}

	ip := peerIP(req.RemoteAddr)
	if ip == nil {
		return false
	}

	for _, network := range toa.Config.TrustedProxyNets {
		if network != nil && network.Contains(ip) {
			return true
		}
	}

	return false
}

// RemoteAddr may carry a port, be a bare IP, or be a bracketed IPv6 with zone.
func peerIP(remoteAddr string) net.IP {
	if remoteAddr == "" {
		return nil
	}

	if host, _, err := net.SplitHostPort(remoteAddr); err == nil {
		remoteAddr = host
	}

	remoteAddr = strings.TrimSuffix(strings.TrimPrefix(remoteAddr, "["), "]")

	if zone := strings.LastIndex(remoteAddr, "%"); zone > 0 {
		remoteAddr = remoteAddr[:zone]
	}

	return net.ParseIP(remoteAddr)
}

func validForwardedProto(proto string) bool {
	switch proto {
	case "http", "https", "ws", "wss":
		return true
	}

	return false
}

// Returns the RIGHTMOST entry: it is appended by the closest (trusted) hop.
// Everything to its left, the leftmost especially, may be client-supplied and
// would end up in redirect_uri. A replacing proxy emits a single entry, so it
// is still honoured. Returns "" when there is no usable value.
func lastForwardedValue(value string) string {
	value = strings.TrimSpace(value)
	if index := strings.LastIndex(value, ","); index >= 0 {
		value = strings.TrimSpace(value[index+1:])
	}

	return value
}

// Always a copy, so callers may modify it.
func (toa *Gatepost) GetAbsoluteCallbackURL(req *http.Request) *url.URL {
	abs := *toa.CallbackURL
	if !utils.UrlIsAbsolute(&abs) {
		abs.Scheme = toa.requestScheme(req)
		abs.Host = toa.requestHost(req)
	}
	return &abs
}

func (toa *Gatepost) isCallbackRequest(req *http.Request) bool {
	// Match the decoded path; never mutate req.URL.
	if !pathMatchesRoute(req.URL.Path, toa.CallbackURL.Path) {
		return false
	}

	if utils.UrlIsAbsolute(toa.CallbackURL) &&
		!originsMatch(toa.requestScheme(req), toa.requestHost(req), toa.CallbackURL.Scheme, toa.CallbackURL.Host) {
		return false
	}

	return true
}

// Exact match or a sub-path, never a bare prefix: /logout must not match
// /logout-history.
func pathMatchesRoute(requestPath, route string) bool {
	if route == "" {
		return false
	}

	trimmed := strings.TrimSuffix(route, "/")
	if trimmed == "" {
		trimmed = "/"
	}

	if requestPath == route || requestPath == trimmed {
		return true
	}

	if trimmed == "/" {
		return false
	}

	return strings.HasPrefix(requestPath, trimmed+"/")
}

// Uses the decoded path, deliberately not the raw RequestURI.
func (toa *Gatepost) pathMatchesConfiguredRoute(req *http.Request, route string) bool {
	return pathMatchesRoute(req.URL.Path, route)
}

func (toa *Gatepost) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	isPublic := false
	if toa.BypassAuthenticationRule != nil {
		if toa.BypassAuthenticationRule.Match(toa.logger, req) {
			if hasDotSegments(req.URL.Path) {
				// The rule matched the uncleaned path, but the backend may resolve it
				// to a different, protected path. Fail closed.
				toa.logger.Log(logging.LevelWarn, "BypassAuthenticationRule matched a path with dot segments. Requiring authentication.")
			} else {
				toa.logger.Log(logging.LevelDebug, "BypassAuthenticationRule matched. Forwarding request without authentication.")
				isPublic = true
			}
		} else {
			toa.logger.Log(logging.LevelDebug, "BypassAuthenticationRule not matched. Requiring authentication.")
		}
	}

	if toa.isCallbackRequest(req) {
		if err := toa.EnsureOidcDiscovery(); err != nil {
			toa.internalError(rw, "Authentication is temporarily unavailable", "getting oidc discovery", err)
			return
		}

		toa.handleCallback(rw, req)
		return
	}

	// An IdP outage must not break public routes, so skip discovery when there is
	// no session material to validate.
	if isPublic && !toa.hasSessionMaterial(req) {
		toa.forwardToUpstream(rw, req)
		return
	}

	err := toa.EnsureOidcDiscovery()
	if err != nil {
		toa.internalError(rw, "Authentication is temporarily unavailable", "getting oidc discovery", err)
		return
	}

	if toa.pathMatchesConfiguredRoute(req, toa.Config.LoginUri) {
		toa.handleLogin(rw, req, false, "")
		return
	}

	sess, updateSession, claims, err := toa.getSessionForRequest(req)

	if err == nil && sess != nil {
		if toa.pathMatchesConfiguredRoute(req, toa.Config.LogoutUri) {
			toa.handleLogout(rw, req, sess)
			return
		}

		if toa.pathMatchesConfiguredRoute(req, toa.Config.FrontChannelLogoutUri) {
			toa.handleFrontchannelLogout(rw, req, sess, claims)
			return
		}

		// External header/cookie authentication has no login step, so authorize every request.
		if sess.Id == "AuthorizationHeader" || sess.Id == "AuthorizationCookie" || toa.Config.Authorization.CheckOnEveryRequest {
			sess.IsAuthorized = isAuthorized(toa.logger, toa.Config.Authorization, claims)
		}

		if !sess.IsAuthorized && toa.Config.UnauthorizedBehavior != "Forward" {
			toa.handleUnauthorized(rw, req, sess, "")
			return
		}

		// Sanitizing removes the session cookies from the request.
		browserCookies := req.Cookies()

		// Sanitize first, then attach, so configured identity headers come from the session.
		toa.sanitizeForUpstream(req)

		err = toa.attachHeaders(req, sess, claims, isPublic, sess.IsAuthorized)
		if err != nil {
			toa.internalError(rw, "Authentication is temporarily unavailable", "attaching headers", err)
			return
		}

		if toa.sessionStoreDue(sess.Id, updateSession) {
			// The 500 is already written; forwarding would splice the backend body onto it.
			if toa.storeSessionAndAttachCookie(sess, rw, browserCookies) != nil {
				return
			}
			toa.sessionWrites.mark(sess.Id)
		}

		toa.next.ServeHTTP(rw, req)
		return
	}

	if isPublic {
		toa.forwardToUpstream(rw, req)
		return
	}

	if toa.pathMatchesConfiguredRoute(req, toa.Config.FrontChannelLogoutUri) {
		// Idempotent: no session is already logged out. Do not clear cookies or require auth.
		toa.writeSuccessfulLogout(rw, req)
		return
	}

	// Missing/invalid session is the normal path for first visits and expired cookies.
	if err != nil {
		toa.logger.Log(logging.LevelDebug, "session unavailable host=%s path=%s: %s", req.Host, req.URL.Path, err.Error())
	} else {
		toa.logger.Log(logging.LevelDebug, "session unavailable host=%s path=%s", req.Host, req.URL.Path)
	}

	_ = clearChunkedCookie(toa.Config, rw, req, getSessionCookieName(toa.Config))

	// Avoid handleUnauthenticated triggering a login that returns straight to LogoutUri.
	if toa.pathMatchesConfiguredRoute(req, toa.Config.LogoutUri) {
		toa.handleLogoutWithoutSession(rw, req)
		return
	}

	toa.handleUnauthenticated(rw, req)
}

// Session cookie (including chunks) or external Authorization header/cookie.
func (toa *Gatepost) hasSessionMaterial(req *http.Request) bool {
	if ticket, err := readChunkedCookie(req, getSessionCookieName(toa.Config)); err == nil && ticket != "" {
		return true
	}

	if toa.Config.AuthorizationHeader != nil && toa.Config.AuthorizationHeader.Name != "" {
		if req.Header.Get(toa.Config.AuthorizationHeader.Name) != "" {
			return true
		}
	}

	if toa.Config.AuthorizationCookie != nil && toa.Config.AuthorizationCookie.Name != "" {
		if cookie, err := req.Cookie(toa.Config.AuthorizationCookie.Name); err == nil && cookie.Value != "" {
			return true
		}
	}

	return false
}

// Only for paths without a verified identity (bypass rule, Forward behaviours).
// No configured header is attached: without claims templates render "<no value>",
// and a backend trusting the mere presence of an identity header would accept it.
func (toa *Gatepost) forwardToUpstream(rw http.ResponseWriter, req *http.Request) {
	toa.sanitizeForUpstream(req)

	toa.next.ServeHTTP(rw, req)
}

func (toa *Gatepost) sanitizeForUpstream(req *http.Request) {
	keepCookies := make([]*http.Cookie, 0)

	for _, c := range req.Cookies() {
		if !strings.HasPrefix(c.Name, toa.Config.CookieNamePrefix) {
			keepCookies = append(keepCookies, c)
		}
	}

	req.Header.Del("Cookie")

	for _, c := range keepCookies {
		req.AddCookie(c)
	}

	// Configured header names are identity headers too: attachHeaders skips closed
	// includeWhen gates, which would leave the client's copy in place.
	// '-' and '_' compare equal because CGI/WSGI-style backends cannot tell them apart.
	configured := make(map[string]struct{}, len(toa.Config.Headers))
	for index := range toa.Config.Headers {
		configured[normalizeHeaderName(toa.Config.Headers[index].Name)] = struct{}{}
	}

	for name := range req.Header {
		key := normalizeHeaderName(name)
		_, isWellKnown := wellKnownIdentityHeaders[key]
		_, isConfigured := configured[key]
		if isWellKnown || isConfigured {
			delete(req.Header, name)
		}
	}
}

var wellKnownIdentityHeaders = func() map[string]struct{} {
	out := make(map[string]struct{}, len(clientIdentityHeaders))
	for _, name := range clientIdentityHeaders {
		out[normalizeHeaderName(name)] = struct{}{}
	}
	return out
}()

func normalizeHeaderName(name string) string {
	return strings.ToUpper(strings.ReplaceAll(name, "-", "_"))
}

// Reports ".." segments (also "..;" and multiply percent-encoded ones). Go decodes
// %2e and %2f in URL.Path without cleaning it, so /public/..%2Fadmin matches a
// /public prefix while a normalizing backend resolves it to /admin. Some
// backends treat backslash like '/'.
func hasDotSegments(path string) bool {
	for depth := 0; depth < 3; depth++ {
		for _, segment := range strings.FieldsFunc(path, func(r rune) bool { return r == '/' || r == '\\' }) {
			if i := strings.IndexByte(segment, ';'); i >= 0 {
				segment = segment[:i]
			}
			if segment == ".." {
				return true
			}
		}

		decoded, err := url.PathUnescape(path)
		if err != nil || decoded == path {
			return false
		}
		path = decoded
	}

	return false
}

// Per session id, when this process last emitted a session ticket.
type sessionWriteTracker struct {
	lock sync.Mutex
	last map[string]time.Time
}

// Dropping the whole map when full is safe: a missing entry only means writing
// a ticket again sooner.
const maxTrackedSessions = 20000

func (t *sessionWriteTracker) lastWrite(sessionId string) (time.Time, bool) {
	t.lock.Lock()
	defer t.lock.Unlock()

	seen, ok := t.last[sessionId]
	return seen, ok
}

func (t *sessionWriteTracker) mark(sessionId string) {
	t.lock.Lock()
	defer t.lock.Unlock()

	_, tracked := t.last[sessionId]
	if t.last == nil || (!tracked && len(t.last) >= maxTrackedSessions) {
		t.last = make(map[string]time.Time)
	}

	t.last[sessionId] = time.Now()
}

// LastUsedAt only survives when the ticket is rewritten. To avoid a Set-Cookie
// per request it is rewritten after a quarter of the idle bound (max 60s), so a
// session can outlive the bound by at most that interval.
func (toa *Gatepost) sessionIdleRefreshDue(sessionId string) bool {
	// Header/cookie pseudo-sessions have no cookie; storing one would mint a session
	// cookie out of a header value.
	if sessionId == "" || sessionId == "AuthorizationHeader" || sessionId == "AuthorizationCookie" {
		return false
	}

	idle := 0
	if toa.Config != nil {
		idle = toa.Config.SessionIdleTimeoutSeconds
	}

	if idle <= 0 {
		return false
	}

	interval := idle / 4
	if interval > 60 {
		interval = 60
	}
	if interval <= 0 {
		interval = 1
	}

	lastWrite, ok := toa.sessionWrites.lastWrite(sessionId)
	if !ok {
		// First sight in this process: write once so a real LastUsedAt exists.
		return true
	}

	return time.Since(lastWrite) >= time.Duration(interval)*time.Second
}

// The single decision point for re-sealing a ticket on an authenticated request.
func (toa *Gatepost) sessionStoreDue(sessionId string, updatedSession bool) bool {
	return updatedSession ||
		toa.sessionIdleRefreshDue(sessionId) ||
		toa.sessionLifetimeStampDue(sessionId)
}

// Tickets sealed before the lifetime bounds existed carry no CreatedAt, and the
// backfill in TryGetSession is in-memory only. A stateless cookie cannot be asked
// whether it is stamped, so re-store once per session this process has not
// written yet, only when an absolute bound is configured. Pseudo-sessions are
// excluded as in sessionIdleRefreshDue.
func (toa *Gatepost) sessionLifetimeStampDue(sessionId string) bool {
	if toa.Config == nil || toa.Config.MaxSessionLifetimeSeconds <= 0 {
		return false
	}

	if sessionId == "" || sessionId == "AuthorizationHeader" || sessionId == "AuthorizationCookie" {
		return false
	}

	_, writtenBefore := toa.sessionWrites.lastWrite(sessionId)

	return !writtenBefore
}

func withSuffixPrefix(suffixPrefix string, values any, format string) any {
	var result []string
	valueOf := reflect.ValueOf(values)
	if valueOf.Kind() == reflect.Array || valueOf.Kind() == reflect.Slice {
		for i := 0; i < valueOf.Len(); i++ {
			result = append(result, fmt.Sprintf(format, fmt.Sprint(valueOf.Index(i)), suffixPrefix))
		}
		return result
	}
	return fmt.Sprintf(format, fmt.Sprint(valueOf), suffixPrefix)
}

var headerTemplateFuncs = template.FuncMap{
	"withPrefix": func(prefix string, values any) any {
		return withSuffixPrefix(prefix, values, "%[2]s%[1]s")
	},
	"withSuffix": func(suffix string, values any) any {
		return withSuffixPrefix(suffix, values, "%[1]s%[2]s")
	},
	"mapToJsonArray": func(values any) string {
		valueOf := reflect.ValueOf(values)
		var builder strings.Builder
		builder.WriteRune('[')
		if valueOf.Kind() == reflect.Array || valueOf.Kind() == reflect.Slice {
			for i := 0; i < valueOf.Len(); i++ {
				if i > 0 {
					builder.WriteRune(',')
				}
				builder.WriteRune('"')
				template.JSEscape(&builder, []byte(fmt.Sprint(valueOf.Index(i))))
				builder.WriteRune('"')
			}
		} else {
			builder.WriteRune('"')
			template.JSEscape(&builder, []byte(fmt.Sprint(valueOf)))
			builder.WriteRune('"')
		}
		builder.WriteRune(']')
		return builder.String()
	},
}

func newTemplate() *template.Template {
	return template.New("").Funcs(headerTemplateFuncs)
}

func (toa *Gatepost) attachHeaders(req *http.Request, session *session.SessionState, claims map[string]interface{}, isPublicRoute bool, isAuthorized bool) error {
	if toa.Config.Headers != nil {
		evalContext := make(map[string]interface{})

		evalContext["claims"] = claims
		evalContext["accessToken"] = session.AccessToken
		evalContext["idToken"] = session.IdToken
		evalContext["refreshToken"] = session.RefreshToken

		// Iterate by index: ranging would copy each HeaderConfig and its parsed template.
		for index := range toa.Config.Headers {
			header := &toa.Config.Headers[index]

			if isPublicRoute && header.IncludeWhen != "Always" && header.IncludeWhen != "Public" {
				continue
			}

			if !isAuthorized && header.IncludeWhen != "Always" && header.IncludeWhen != "Forward" {
				continue
			}

			if header.Value != "" {
				// Compiled in New(); caching here would race. Nil only for a header added later.
				tpl := header.Template
				if tpl == nil {
					parsed, err := newTemplate().Parse(header.Value)
					if err != nil {
						return err
					}

					tpl = parsed
				}

				var renderedValue bytes.Buffer
				err := tpl.Execute(&renderedValue, evalContext)

				if err == nil {
					req.Header.Set(header.Name, renderedValue.String())
				} else {
					req.Header.Set(header.Name, err.Error())
				}
			} else if header.Values != "" {
				tpl := header.Template
				if tpl == nil {
					parsed, err := newTemplate().Parse(header.Values)
					if err != nil {
						return err
					}

					tpl = parsed
				}

				var renderedValue bytes.Buffer
				if err := tpl.Execute(&renderedValue, evalContext); err != nil {
					toa.logger.Log(logging.LevelWarn, "Failed to render Values template for header %q: %s", header.Name, err.Error())
					req.Header.Del(header.Name)
					continue
				}

				var values []string
				if err := json.Unmarshal(renderedValue.Bytes(), &values); err != nil {
					toa.logger.Log(logging.LevelWarn, "Failed to decode Values JSON for header %q: %s", header.Name, err.Error())
					req.Header.Del(header.Name)
					continue
				}

				if len(values) > 0 {
					for i, value := range values {
						if i == 0 {
							req.Header.Set(header.Name, value)
						} else {
							req.Header.Add(header.Name, value)
						}
					}
				} else {
					req.Header.Del(header.Name)
				}
			} else {
				req.Header.Set(header.Name, "")
			}
		}
	}

	return nil
}

// Internal error text carries IdP endpoints and config detail, so callers only
// get publicMessage.
func (toa *Gatepost) internalError(rw http.ResponseWriter, publicMessage string, context string, err error) {
	if err != nil {
		toa.logger.Log(logging.LevelError, "%s: %s", context, err.Error())
	} else {
		toa.logger.Log(logging.LevelError, "%s", context)
	}

	http.Error(rw, publicMessage, http.StatusInternalServerError)
}

func (toa *Gatepost) handleCallback(rw http.ResponseWriter, req *http.Request) {
	base64State := req.URL.Query().Get("state")
	if base64State == "" {
		toa.logger.Log(logging.LevelWarn, "State on callback request is missing.")
		http.Error(rw, "State is missing", http.StatusBadRequest)
		return
	}

	state, err := oidc.UnsealState(base64State, toa.Config.Secret)
	if err != nil {
		if errors.Is(err, oidc.ErrStateExpired) {
			// An expired state is not an internal error: tell the user to start again.
			toa.logger.Log(logging.LevelInfo, "OIDC login state expired (%v), the user has to start the login again", err.Error())
			http.Error(rw, "Your login request expired. Please start again.", http.StatusUnauthorized)
			return
		}

		toa.logger.Log(logging.LevelWarn, "State on callback request is invalid: %s", err.Error())
		http.Error(rw, "State is invalid", http.StatusBadRequest)
		return
	}

	redirectUrl := state.RedirectUrl
	if redirectUrl != "" && !toa.allowedCallbackRedirect(req, state.Action, redirectUrl) {
		toa.logger.Log(logging.LevelWarn, "Rejecting redirect destination from OIDC state")
		http.Error(rw, "Invalid redirect", http.StatusBadRequest)
		return
	}

	switch state.Action {
	case "Login":
		if err := validateLoginCsrf(toa.Config, req, state.Csrf); err != nil {
			toa.logger.Log(logging.LevelWarn, "Login CSRF validation failed: %s", err.Error())
			clearLoginCsrfCookie(toa.Config, rw, toa.CallbackURL, state.Csrf)
			http.Error(rw, "Invalid login state", http.StatusForbidden)
			return
		}
		clearLoginCsrfCookie(toa.Config, rw, toa.CallbackURL, state.Csrf)

		authCode := req.URL.Query().Get("code")
		if authCode == "" {
			toa.logger.Log(logging.LevelWarn, "The identity provider didn't return a code.")
			http.Error(rw, "Code is missing", http.StatusBadRequest)
			return
		}

		token, err := exchangeAuthCode(toa, req, authCode, state.CodeVerifierEnc)
		if err != nil {
			toa.logger.Log(logging.LevelError, "Exchange Auth Code: %s", err.Error())
			http.Error(rw, "Failed to exchange auth code", http.StatusInternalServerError)
			return
		}

		claims, err := toa.validateCallbackToken(rw, token, state)
		if err != nil {
			return
		}

		// max_age is only sent on challenge requests, so only those may require a fresh
		// auth_time. Enforcing it on plain logins would lock everyone out (introspection
		// claims carry no auth_time at all).
		if state.IsChallenge && !toa.authTimeIsFresh(claims, time.Now()) {
			toa.logger.Log(logging.LevelWarn, "Rejecting login: the IDP authentication is older than provider.max_auth_age_seconds")
			toa.writeUnauthorizedError(rw, req)
			return
		}

		sess, err := toa.establishSession(rw, req, token, claims, state)
		if err != nil {
			return
		}

		sub, _ := claims["sub"].(string)
		toa.logger.Log(logging.LevelInfo, "login ok host=%s sub=%s authorized=%t",
			req.Host, sub, sess.IsAuthorized)

		if toa.Config.Provider.UsePkceBool {
			clearLegacyCodeVerifierCookies(toa.Config, rw, req, toa.CallbackURL)
		}

		if redirectUrl == "" {
			redirectUrl = toa.Config.PostLoginRedirectUri
		}
		redirectUrl = toa.ensureAbsoluteUrl(req, redirectUrl)

		if !sess.IsAuthorized {
			// req is the callback URL — pass original destination for Challenge re-login.
			toa.handleUnauthorized(rw, req, sess, redirectUrl)
			return
		}
	case "Logout":
		toa.logger.Log(logging.LevelDebug, "Post logout. Clearing cookie.")

		_ = clearChunkedCookie(toa.Config, rw, req, getSessionCookieName(toa.Config))
	case "RedirectThenLogin":
		toa.redirectToProvider(rw, req, redirectUrl, state.IsChallenge)
		return
	}

	toa.logger.Log(logging.LevelDebug, "post-login redirect host=%s to=%s", req.Host, redirectUrl)

	http.Redirect(rw, req, redirectUrl, http.StatusFound)
}

// Writes the error response itself when it returns an error. An inactive
// introspection result must not produce a session.
func (toa *Gatepost) validateCallbackToken(rw http.ResponseWriter, token *oidc.OidcTokenResponse, state *oidc.OidcState) (map[string]interface{}, error) {
	tokenValidation := toa.Config.Provider.TokenValidation

	var usedToken string

	switch tokenValidation {
	case "AccessToken":
		usedToken = token.AccessToken
	case "IdToken":
		usedToken = token.IdToken
	case "Introspection":
		usedToken = token.AccessToken
	default:
		// New() rejects this; defence in depth for a config that bypasses it.
		toa.logger.Log(logging.LevelError, "Invalid value '%s' for verification_token", tokenValidation)
		http.Error(rw, "Authentication is temporarily unavailable", http.StatusInternalServerError)
		return nil, errors.New("invalid verification_token")
	}

	var (
		claims map[string]interface{}
		err    error
		active bool
	)

	if tokenValidation == "Introspection" {
		active, claims, err = toa.introspectToken(usedToken)
		if err != nil {
			toa.logger.Log(logging.LevelError, "Introspection failed: %s", err.Error())
			http.Error(rw, "Returned token is not valid", http.StatusUnauthorized)
			return nil, err
		}

		if !active {
			toa.logger.Log(logging.LevelError, "Introspection reported the access token as inactive (revoked or expired)")
			http.Error(rw, "Returned token is not valid", http.StatusUnauthorized)
			return nil, errors.New("introspection reported an inactive token")
		}
	} else {
		active, claims, err = toa.validateTokenLocally(usedToken, state.Nonce)
		if err != nil || !active {
			if err == nil {
				err = errors.New("token is not valid")
			}
			toa.logger.Log(logging.LevelError, "Returned token is not valid: %s", err.Error())
			http.Error(rw, "Returned token is not valid", http.StatusUnauthorized)
			return nil, err
		}
	}

	if toa.Config.Provider.UseClaimsFromUserInfoBool {
		subClaim, ok := claims["sub"].(string)
		if !ok {
			toa.logger.Log(logging.LevelError, "failed to fetch UserInfo: 'sub' claim is not a string or missing")
			http.Error(rw, "Failed to fetch UserInfo", http.StatusInternalServerError)
			return nil, errors.New("userinfo 'sub' claim missing")
		}

		userInfoClaims, err := toa.getUserInfo(token.AccessToken, subClaim)
		if err != nil {
			toa.logger.Log(logging.LevelError, "failed to fetch UserInfo: %s", err.Error())
			http.Error(rw, "Failed to fetch UserInfo", http.StatusInternalServerError)
			return nil, err
		}

		claims = mergeClaims(claims, userInfoClaims)
	}

	// Never log any part of the token: even a truncated opaque token is a
	// meaningful, replayable prefix.
	toa.logger.Log(logging.LevelInfo, "Exchange Auth Code completed, validated a %s", tokenValidation)

	return claims, nil
}

// A non-nil error means the session could not be sealed and a 500 has already
// been written.
func (toa *Gatepost) establishSession(rw http.ResponseWriter, req *http.Request, token *oidc.OidcTokenResponse, claims map[string]interface{}, state *oidc.OidcState) (*session.SessionState, error) {
	isAuthorized := isAuthorized(toa.logger, toa.Config.Authorization, claims)

	sess := &session.SessionState{
		Id:                 session.GenerateSessionId(),
		RefreshedAt:        time.Now(),
		AccessToken:        token.AccessToken,
		IdToken:            token.IdToken,
		RefreshToken:       token.RefreshToken,
		IsAuthorized:       isAuthorized,
		TokenExpiresIn:     token.ExpiresIn,
		ChallengeAttempted: state.IsChallenge,
	}

	if err := toa.storeSessionAndAttachCookie(sess, rw, req.Cookies()); err != nil {
		return nil, err
	}
	toa.sessionWrites.mark(sess.Id)

	return sess, nil
}

func (toa *Gatepost) handleLogout(rw http.ResponseWriter, req *http.Request, session *session.SessionState) {
	sessionId := ""
	if session != nil {
		sessionId = session.Id
	}
	toa.logger.Log(logging.LevelInfo, "logout host=%s session=%s", req.Host, sessionId)

	// https://openid.net/specs/openid-connect-rpinitiated-1_0.html

	// Revoke first, but a failure must never keep the user in the session.
	if err := toa.revokeToken(req.Context(), session.RefreshToken); err != nil {
		toa.logger.Log(logging.LevelWarn, "Token revocation failed, continuing with logout: %s", err.Error())
	}

	redirectUri, err := toa.getPostLogoutRedirectUri(req)
	if err != nil {
		toa.logger.Log(logging.LevelError, "Post-logout redirect rejected: %s", err.Error())
		http.Error(rw, "Invalid redirect", http.StatusBadRequest)
		return
	}

	if toa.DiscoveryDocument == nil || toa.DiscoveryDocument.EndSessionEndpoint == "" {
		toa.logger.Log(logging.LevelInfo, "Provider has no end_session_endpoint; clearing local session only.")
		_ = clearChunkedCookie(toa.Config, rw, req, getSessionCookieName(toa.Config))
		http.Redirect(rw, req, redirectUri, http.StatusFound)
		return
	}

	endSessionURL, err := url.Parse(toa.DiscoveryDocument.EndSessionEndpoint)
	if err != nil {
		toa.logger.Log(logging.LevelError, "Error while parsing the end_session_endpoint: %s", err.Error())
		toa.internalError(rw, "Logout is temporarily unavailable", "parsing the end_session_endpoint", err)
		return
	}

	callbackUri := toa.GetAbsoluteCallbackURL(req).String()

	state := &oidc.OidcState{
		Action:      "Logout",
		RedirectUrl: redirectUri,
	}

	base64State, err := oidc.SealState(state, toa.Config.Secret)
	if err != nil {
		toa.logger.Log(logging.LevelError, "Failed to serialize state: %s", err.Error())
		toa.internalError(rw, "Logout is temporarily unavailable", "serializing the logout state", err)
		return
	}

	endSessionURL.RawQuery = url.Values{
		"client_id":                {toa.Config.Provider.ClientId},
		"post_logout_redirect_uri": {callbackUri},
		"state":                    {base64State},
		"id_token_hint":            {session.IdToken},
	}.Encode()

	http.Redirect(rw, req, endSessionURL.String(), http.StatusFound)
}

// No id_token_hint exists to end a provider session; caller already cleared the session cookie.
func (toa *Gatepost) handleLogoutWithoutSession(rw http.ResponseWriter, req *http.Request) {
	toa.logger.Log(logging.LevelInfo, "Logout requested without a valid session. Skipping logout at the provider.")

	redirectUri, err := toa.getPostLogoutRedirectUri(req)
	if err != nil {
		toa.logger.Log(logging.LevelError, "Post-logout redirect rejected: %s", err.Error())
		http.Error(rw, "Invalid redirect", http.StatusBadRequest)
		return
	}

	http.Redirect(rw, req, redirectUri, http.StatusFound)
}

func (toa *Gatepost) getPostLogoutRedirectUri(req *http.Request) (string, error) {
	redirectUriFromQuery := req.URL.Query().Get("redirect_uri")
	if redirectUriFromQuery == "" {
		redirectUriFromQuery = req.URL.Query().Get("post_logout_redirect_uri")
	}

	if redirectUriFromQuery != "" {
		validatedUri, err := utils.ValidateRedirectUri(redirectUriFromQuery, toa.Config.ValidPostLogoutRedirectUris, toa.RedirectUriWildcardsEnabled)
		if err != nil {
			return "", err
		}

		if validatedUri != "" {
			return toa.ensureAbsoluteUrl(req, validatedUri), nil
		}
	}

	return toa.ensureAbsoluteUrl(req, toa.Config.PostLogoutRedirectUri), nil
}

func secureStringEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// OIDC Front-Channel Logout 1.0. iss is the same for every user, so sid or
// id_token_hint is also required (constant-time compare); otherwise any <img>
// tag could log visitors out. Rejected notifications keep the cookie.
func (toa *Gatepost) handleFrontchannelLogout(rw http.ResponseWriter, req *http.Request, sess *session.SessionState, claims map[string]interface{}) {
	iss := req.URL.Query().Get("iss")
	if iss == "" {
		toa.logger.Log(logging.LevelWarn, "Frontchannel logout rejected: iss is missing")
		http.Error(rw, "iss is missing", http.StatusBadRequest)
		return
	}

	claimIss, ok := claims["iss"].(string)
	if !ok || !secureStringEqual(iss, claimIss) {
		toa.logger.Log(logging.LevelWarn, "Frontchannel logout rejected: iss does not match")
		http.Error(rw, "iss does not match", http.StatusBadRequest)
		return
	}

	validIssuer := toa.effectiveValidIssuer()
	if toa.Config.Provider.ValidateIssuerBool && validIssuer != "" {
		if !secureStringEqual(iss, validIssuer) {
			toa.logger.Log(logging.LevelWarn, "Frontchannel logout rejected: iss does not match the expected issuer")
			http.Error(rw, "iss does not match", http.StatusBadRequest)
			return
		}
	}

	sid := req.URL.Query().Get("sid")
	idTokenHint := req.URL.Query().Get("id_token_hint")

	if sid == "" && idTokenHint == "" {
		toa.logger.Log(logging.LevelWarn, "Frontchannel logout rejected: neither sid nor id_token_hint was supplied")
		http.Error(rw, "sid or id_token_hint is required", http.StatusBadRequest)
		return
	}

	if sid != "" {
		claimSid, ok := claims["sid"].(string)
		if !ok {
			toa.logger.Log(logging.LevelWarn, "Frontchannel logout rejected: sid provided but claims lack sid")
			http.Error(rw, "sid does not match", http.StatusBadRequest)
			return
		}
		if !secureStringEqual(sid, claimSid) {
			toa.logger.Log(logging.LevelWarn, "Frontchannel logout rejected: sid does not match")
			http.Error(rw, "sid does not match", http.StatusBadRequest)
			return
		}
	} else if !secureStringEqual(idTokenHint, sess.IdToken) || sess.IdToken == "" {
		toa.logger.Log(logging.LevelWarn, "Frontchannel logout rejected: id_token_hint does not match the session id token")
		http.Error(rw, "id_token_hint does not match", http.StatusBadRequest)
		return
	}

	// Best effort: revocation must never block the logout.
	if err := toa.revokeToken(req.Context(), sess.RefreshToken); err != nil {
		toa.logger.Log(logging.LevelWarn, "Token revocation failed, continuing with frontchannel logout: %s", err.Error())
	}

	toa.logger.Log(logging.LevelInfo, "frontchannel logout ok host=%s iss=%s sid_present=%t",
		req.Host, iss, req.URL.Query().Get("sid") != "")
	_ = clearChunkedCookie(toa.Config, rw, req, getSessionCookieName(toa.Config))
	toa.writeSuccessfulLogout(rw, req)
}

func (toa *Gatepost) writeSuccessfulLogout(rw http.ResponseWriter, req *http.Request) {
	rw.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")

	data := make(map[string]interface{})
	data["statusType"] = "about:blank"
	data["statusCode"] = http.StatusOK
	data["statusName"] = "Logged out"
	data["description"] = "You have been logged out successfully."

	if toa.Config.LoginUri != "" {
		data["primaryButtonText"] = "Log back in"
		data["primaryButtonUrl"] = toa.ensureAbsoluteUrl(req, toa.Config.LoginUri)
	}

	errorPages.WriteError(toa.logger, &errorPages.ErrorPageConfig{}, rw, req, data)
}

func (toa *Gatepost) handleUnauthenticated(rw http.ResponseWriter, req *http.Request) {
	switch toa.Config.UnauthenticatedBehavior {
	case "Challenge":
		toa.handleLogin(rw, req, false, "")
	case "Unauthorized":
		toa.writeUnauthenticatedError(rw, req)
	case "Forward":
		toa.forwardToUpstream(rw, req)
	case "Auto":
		if utils.IsHtmlRequest(req) {
			toa.handleLogin(rw, req, false, "")
		} else {
			toa.writeUnauthenticatedError(rw, req)
		}
	default:
		toa.writeUnauthenticatedError(rw, req)
	}
}

func (toa *Gatepost) writeUnauthenticatedError(rw http.ResponseWriter, req *http.Request) {
	data := make(map[string]interface{})

	data["statusType"] = "https://tools.ietf.org/html/rfc9110#section-15.5.2"
	data["statusCode"] = http.StatusUnauthorized
	data["statusName"] = "Unauthorized"
	data["description"] = "You're not authorized to access this resource. Please log in to continue."

	if toa.Config.LoginUri != "" {
		data["primaryButtonText"] = "Login"
		data["primaryButtonUrl"] = toa.ensureAbsoluteUrl(req, toa.Config.LoginUri)
	}

	errorPages.WriteError(toa.logger, toa.Config.ErrorPages.Unauthenticated, rw, req, data)
}

// handleUnauthorized handles a valid session that fails Authorization rules.
// redirectUrlOverride is empty on normal requests; from handleCallback it is the original destination.
func (toa *Gatepost) handleUnauthorized(rw http.ResponseWriter, req *http.Request, session *session.SessionState, redirectUrlOverride string) {
	switch toa.Config.UnauthorizedBehavior {
	case "Challenge":
		if !session.ChallengeAttempted && utils.IsHtmlRequest(req) {
			toa.handleLogin(rw, req, true, redirectUrlOverride)
		} else {
			toa.writeUnauthorizedError(rw, req)
		}
	case "Unauthorized":
		toa.writeUnauthorizedError(rw, req)
	case "Forward":
		// Never forward the OAuth callback URL (code/state leak). Redirect to app instead.
		if redirectUrlOverride != "" {
			http.Redirect(rw, req, redirectUrlOverride, http.StatusFound)
			return
		}
		toa.forwardToUpstream(rw, req)
	default:
		toa.writeUnauthorizedError(rw, req)
	}
}

func (toa *Gatepost) writeUnauthorizedError(rw http.ResponseWriter, req *http.Request) {
	data := make(map[string]interface{})

	data["statusType"] = "https://tools.ietf.org/html/rfc9110#section-15.5.4"
	data["statusCode"] = http.StatusForbidden
	data["statusName"] = "Forbidden"
	data["description"] = "It seems like your account is not allowed to access this resource.\nTry to log in using a different account or log out by using one of the options below."

	if toa.Config.LoginUri != "" {
		data["primaryButtonText"] = "Login with a different account"
		data["primaryButtonUrl"] = toa.ensureAbsoluteUrl(req, toa.Config.LoginUri) + "?prompt=login"
	}

	data["secondaryButtonText"] = "Logout"
	data["secondaryButtonUrl"] = toa.ensureAbsoluteUrl(req, toa.Config.LogoutUri)

	errorPages.WriteError(toa.logger, toa.Config.ErrorPages.Unauthorized, rw, req, data)
}

// handleLogin starts the OIDC login flow. Non-empty redirectUrlOverride wins over request-derived targets
// (used when re-challenging from handleCallback where req is the callback URL).
func (toa *Gatepost) handleLogin(rw http.ResponseWriter, req *http.Request, isChallenge bool, redirectUrlOverride string) {
	toa.logger.Log(logging.LevelInfo, "login start challenge=%t host=%s method=%s path=%s",
		isChallenge, req.Host, req.Method, req.URL.Path)
	var redirectUrl string

	if redirectUrlOverride != "" {
		redirectUrl = redirectUrlOverride
	} else {
		redirectUriFromQuery, err := utils.ValidateRedirectUri(req.URL.Query().Get("redirect_uri"), toa.Config.ValidPostLoginRedirectUris, toa.RedirectUriWildcardsEnabled)
		if err != nil {
			toa.logger.Log(logging.LevelError, "Login redirect rejected: %s", err.Error())
			http.Error(rw, "Invalid redirect", http.StatusBadRequest)
			return
		}

		isLoginRequest := toa.pathMatchesConfiguredRoute(req, toa.Config.LoginUri)

		if isLoginRequest && redirectUriFromQuery != "" {
			redirectUrl = redirectUriFromQuery
		} else if toa.Config.PostLoginRedirectUri != "" {
			redirectUrl = toa.ensureAbsoluteUrl(req, toa.Config.PostLoginRedirectUri)
		} else {
			host := toa.fullHost(req)
			redirectUrl = fmt.Sprintf("%s%s", host, req.URL.RequestURI())

			// Special case: If someone just calls /login but doesn't provide a redirect_uri, we go to / instead of /login again.
			if isLoginRequest {
				redirectUrl = host
			}
		}
	}

	if toa.needsDoubleRedirect(req) {
		toa.doubleRedirectToProvider(rw, req, redirectUrl, isChallenge)
	} else {
		toa.redirectToProvider(rw, req, redirectUrl, isChallenge)
	}
}

// needsDoubleRedirect reports whether login must bounce through the callback
// URL before the IdP redirect.
//
// The LoginCsrf cookie is host-only and set on the hop to the IdP, so that hop
// must be on the callback origin. Required with or without PKCE (ADR 0003).
func (toa *Gatepost) needsDoubleRedirect(req *http.Request) bool {
	callback := toa.GetAbsoluteCallbackURL(req)
	if originsMatch(toa.requestScheme(req), toa.requestHost(req), callback.Scheme, callback.Host) {
		return false
	}

	// Already bounced to this host but the origin still differs (TLS termination
	// with empty trustedProxies, or a proxy appending :443): redirecting again
	// would loop.
	if pathMatchesRoute(req.URL.Path, callback.Path) &&
		hostsLooselyMatch(toa.requestHost(req), callback.Host) &&
		requestHasBounceState(toa, req) {
		return false
	}

	return true
}

// requestHasBounceState reports whether this request carries a sealed
// RedirectThenLogin state this process issued. Garbage and other actions
// return false.
func requestHasBounceState(toa *Gatepost, req *http.Request) bool {
	if toa == nil || toa.Config == nil || req == nil || req.URL == nil {
		return false
	}

	raw := req.URL.Query().Get("state")
	if raw == "" {
		return false
	}

	state, err := oidc.UnsealState(raw, toa.Config.Secret)
	if err != nil {
		return false
	}

	return state.Action == "RedirectThenLogin"
}

// allowedCallbackRedirect checks destinations before callback actions can reuse
// them. A sealed state authenticates the value, but its origin may have come
// from a forwarded header on a different request.
func (toa *Gatepost) allowedCallbackRedirect(req *http.Request, action, destination string) bool {
	if strings.Contains(destination, "\\") || strings.HasPrefix(destination, "//") {
		return false
	}
	target, err := url.Parse(destination)
	if err != nil || target.User != nil || target.Opaque != "" {
		return false
	}
	relative := target.Scheme == "" && target.Host == "" && strings.HasPrefix(destination, "/")
	absolute := (target.Scheme == "https" || target.Scheme == "http") && target.Hostname() != ""
	if !relative && !absolute {
		return false
	}

	configured := toa.Config.PostLoginRedirectUri
	allowlist := toa.Config.ValidPostLoginRedirectUris
	if action == "Logout" {
		configured = toa.Config.PostLogoutRedirectUri
		allowlist = toa.Config.ValidPostLogoutRedirectUris
	}
	if configured != "" && (destination == configured || destination == toa.ensureAbsoluteUrl(req, configured)) {
		return true
	}

	// A configured login allowlist also constrains same-origin login returns.
	if (action != "Login" || len(allowlist) == 0) &&
		(relative || originsMatch(target.Scheme, target.Host, toa.requestScheme(req), toa.requestHost(req))) {
		return true
	}
	_, err = utils.ValidateRedirectUri(destination, allowlist, toa.RedirectUriWildcardsEnabled)
	return err == nil
}

// originsMatch reports whether two scheme/host pairs are the same origin.
// Host comparison is case-insensitive, ignores brackets around IPv6, and
// ignores the scheme's default port. It is not a string prefix, so
// app.example.com is not app.example.com.evil.test.
func originsMatch(schemeA, hostA, schemeB, hostB string) bool {
	if !strings.EqualFold(schemeA, schemeB) {
		return false
	}

	return canonicalHost(schemeA, hostA) == canonicalHost(schemeB, hostB)
}

// hostsLooselyMatch compares hosts while ignoring case, IPv6 brackets, and
// ports 80 and 443. Scheme is not consulted: a proxy may present the https
// callback as http with an explicit :443. It does not fold punycode.
func hostsLooselyMatch(a, b string) bool {
	return looseHost(a) == looseHost(b)
}

func looseHost(hostport string) string {
	host, port := splitHostPortLoose(hostport)
	host = strings.ToLower(host)
	if port == "" || port == "80" || port == "443" {
		return host
	}

	return host + ":" + port
}

func canonicalHost(scheme, hostport string) string {
	host, port := splitHostPortLoose(hostport)
	host = strings.ToLower(host)
	if port == "" || port == defaultPort(scheme) {
		return host
	}

	return host + ":" + port
}

func defaultPort(scheme string) string {
	switch strings.ToLower(scheme) {
	case "https", "wss":
		return "443"
	case "http", "ws":
		return "80"
	default:
		return ""
	}
}

// splitHostPortLoose accepts host, host:port, and [ipv6]:port. A value with
// no port is returned unchanged apart from surrounding IPv6 brackets.
func splitHostPortLoose(hostport string) (string, string) {
	hostport = strings.TrimSpace(hostport)
	if hostport == "" {
		return "", ""
	}

	if host, port, err := net.SplitHostPort(hostport); err == nil {
		return strings.Trim(host, "[]"), port
	}

	return strings.Trim(hostport, "[]"), ""
}

// Protocol-critical parameters that AuthorizationParams must not be allowed to override.
var reservedAuthorizationParams = map[string]bool{
	"response_type":         true,
	"client_id":             true,
	"redirect_uri":          true,
	"state":                 true,
	"scope":                 true,
	"resource":              true,
	"code_challenge":        true,
	"code_challenge_method": true,
	"nonce":                 true,
}

// isOverridableParam reports whether an incoming request may replace the
// configured value of this authorizationParams key. The default - an empty
// allowlist - means nothing is overridable.
func (toa *Gatepost) isOverridableParam(key string) bool {
	for _, allowed := range toa.Config.AuthorizationParamsOverridable {
		if allowed == key {
			return true
		}
	}

	return false
}

// applyAuthorizationParamOverrides writes the configured authorizationParams into
// urlValues, letting an incoming request override a key only when that key is
// listed in authorization_params_overridable.
func (toa *Gatepost) applyAuthorizationParamOverrides(urlValues url.Values, req *http.Request) {
	for key, value := range toa.Config.AuthorizationParams {
		// src.New rejects reserved keys at startup. Skipping them here is
		// defence in depth for a config that bypasses New.
		if reservedAuthorizationParams[key] {
			continue
		}

		override := req.URL.Query().Get(key)
		if override != "" {
			if toa.isOverridableParam(key) {
				value = override
			} else {
				toa.logger.Log(logging.LevelDebug, "Ignoring request-supplied authorization parameter %q: it is not in authorization_params_overridable", key)
			}
		}

		urlValues.Set(key, value)
	}

	// prompt is only honoured per-request when explicitly allowlisted, because
	// ?prompt=none satisfies a login without any user interaction.
	if toa.isOverridableParam("prompt") {
		if prompt := req.URL.Query().Get("prompt"); prompt != "" {
			urlValues.Set("prompt", prompt)
		}
	}
}

func (toa *Gatepost) redirectToProvider(rw http.ResponseWriter, req *http.Request, redirectUrl string, isChallenge bool) {
	toa.logger.Log(logging.LevelDebug, "redirect to IdP host=%s clientId=%s returnTo=%s",
		req.Host, toa.Config.Provider.ClientId, redirectUrl)

	callbackUrl := toa.GetAbsoluteCallbackURL(req).String()

	state := oidc.OidcState{
		Action:      "Login",
		RedirectUrl: redirectUrl,
		IsChallenge: isChallenge,
	}

	csrf, err := randomBytesInHex(16)
	if err != nil {
		toa.internalError(rw, "Authentication is temporarily unavailable", "generating the login CSRF token", err)
		return
	}
	state.Csrf = csrf
	setLoginCsrfCookie(toa.Config, rw, toa.CallbackURL, csrf)

	nonce, err := randomBytesInHex(16)
	if err != nil {
		toa.internalError(rw, "Authentication is temporarily unavailable", "generating the login nonce", err)
		return
	}
	state.Nonce = nonce

	toa.logger.Log(logging.LevelDebug, "AuthorizationEndPoint: %s", toa.DiscoveryDocument.AuthorizationEndpoint)

	authorizationEndpointUrl, err := url.Parse(toa.DiscoveryDocument.AuthorizationEndpoint)
	if err != nil {
		toa.internalError(rw, "Authentication is temporarily unavailable", "parsing the authorization endpoint", err)
		return
	}

	urlValues := url.Values{
		"response_type": {"code"},
		"scope":         {strings.Join(toa.Config.Scopes, " ")},
		"client_id":     {toa.Config.Provider.ClientId},
		"redirect_uri":  {callbackUrl},
		"resource":      toa.Config.RequestedResources,
	}

	toa.applyAuthorizationParamOverrides(urlValues, req)

	// Step-up: max_age is what makes the IdP re-authenticate instead of
	// silently reusing its own session.
	for k, v := range toa.authParamsForChallenge(isChallenge) {
		urlValues.Set(k, v)
	}

	urlValues.Set("nonce", state.Nonce)

	if toa.Config.Provider.UsePkceBool {
		codeVerifier, err := randomBytesInHex(32)
		if err != nil {
			toa.internalError(rw, "Authentication is temporarily unavailable", "generating the PKCE code verifier", err)
			return
		}

		sha2 := sha256.New()
		if _, writeErr := io.WriteString(sha2, codeVerifier); writeErr != nil {
			toa.internalError(rw, "Authentication is temporarily unavailable", "hashing the PKCE code verifier", writeErr)
			return
		}
		codeChallenge := base64.RawURLEncoding.EncodeToString(sha2.Sum(nil))

		urlValues.Set("code_challenge_method", "S256")
		urlValues.Set("code_challenge", codeChallenge)

		encryptedCodeVerifier, err := utils.Encrypt(codeVerifier, toa.Config.Secret)
		if err != nil {
			toa.internalError(rw, "Authentication is temporarily unavailable", "encrypting the PKCE code verifier", err)
			return
		}
		state.CodeVerifierEnc = encryptedCodeVerifier

		clearLegacyCodeVerifierCookies(toa.Config, rw, req, toa.CallbackURL)
	}

	stateBase64, err := oidc.SealState(&state, toa.Config.Secret)
	if err != nil {
		toa.internalError(rw, "Authentication is temporarily unavailable", "serializing the login state", err)
		return
	}
	urlValues.Set("state", stateBase64)

	authorizationEndpointUrl.RawQuery = urlValues.Encode()

	http.Redirect(rw, req, authorizationEndpointUrl.String(), http.StatusFound)
}

func (toa *Gatepost) doubleRedirectToProvider(rw http.ResponseWriter, req *http.Request, redirectUrl string, isChallenge bool) {
	toa.logger.Log(logging.LevelDebug, "double-redirect to IdP via callback host=%s returnTo=%s", req.Host, redirectUrl)

	callbackURL := toa.GetAbsoluteCallbackURL(req)

	state := oidc.OidcState{
		Action:      "RedirectThenLogin",
		RedirectUrl: redirectUrl,
		IsChallenge: isChallenge,
	}

	stateBase64, err := oidc.SealState(&state, toa.Config.Secret)
	if err != nil {
		toa.internalError(rw, "Authentication is temporarily unavailable", "serializing the login state", err)
		return
	}

	urlValues := url.Values{
		"state": {stateBase64},
	}

	// Only overrides travel here; configured params are applied by redirectToProvider.
	for key := range toa.Config.AuthorizationParams {
		if reservedAuthorizationParams[key] {
			continue
		}
		if !toa.isOverridableParam(key) {
			if req.URL.Query().Get(key) != "" {
				toa.logger.Log(logging.LevelDebug, "Ignoring request-supplied authorization parameter %q: it is not in authorization_params_overridable", key)
			}
			continue
		}
		if override := req.URL.Query().Get(key); override != "" {
			urlValues.Add(key, override)
		}
	}

	if toa.isOverridableParam("prompt") {
		if prompt := req.URL.Query().Get("prompt"); prompt != "" {
			urlValues.Add("prompt", prompt)
		}
	}

	for k, v := range toa.authParamsForChallenge(isChallenge) {
		urlValues.Add(k, v)
	}

	callbackURL.RawQuery = urlValues.Encode()
	callbackURL.Fragment = ""

	http.Redirect(rw, req, callbackURL.String(), http.StatusFound)
}
