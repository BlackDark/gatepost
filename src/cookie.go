package src

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/BlackDark/gatepost/src/config"
	"github.com/BlackDark/gatepost/src/session"
	"github.com/BlackDark/gatepost/src/utils"
)

const (
	// SessionCookieChunkSize is the payload size of a single chunk cookie.
	SessionCookieChunkSize = session.ChunkSize
	// MaxSessionCookieChunks bounds how many chunk cookies the middleware will ever
	// read or emit. Without it, a single unauthenticated request carrying an
	// attacker-chosen "<name>.Chunks=2000000000" cookie made us emit (or iterate)
	// billions of Set-Cookie headers, exhausting memory in the proxy.
	MaxSessionCookieChunks = session.MaxChunks
	// MaxSessionCookieSize is the largest session ticket that can be stored.
	MaxSessionCookieSize = session.MaxTicketSize
)

// sessionCookieChunkSize is the internal alias kept so the cookie code reads uniformly.
const sessionCookieChunkSize = SessionCookieChunkSize

// ErrSessionTooLarge is returned when an encrypted session ticket cannot fit in the
// cookie budget.
var ErrSessionTooLarge = session.ErrSessionTooLarge

func setChunkedCookies(config *config.Config, rw http.ResponseWriter, cookieName string, cookieValue string) {
	cookieChunks := utils.ChunkString(cookieValue, sessionCookieChunkSize)

	// Defensive: never emit more headers than a reader will accept back. Callers are
	// expected to reject an oversized ticket via ErrSessionTooLarge before getting here,
	// because a truncated cookie is unusable rather than merely inconvenient.
	if len(cookieChunks) > MaxSessionCookieChunks {
		cookieChunks = cookieChunks[:MaxSessionCookieChunks]
	}

	baseCookie := createSessionCookie(config)
	baseCookie.Name = cookieName

	if len(cookieChunks) == 1 {
		c := baseCookie
		c.Value = cookieValue
		http.SetCookie(rw, c)
	} else {
		c := baseCookie
		c.Name = cookieName + ".Chunks"
		c.Value = strconv.Itoa(len(cookieChunks))
		http.SetCookie(rw, c)

		for index, chunk := range cookieChunks {
			c.Name = fmt.Sprintf("%s.%d", cookieName, index+1)
			c.Value = chunk
			http.SetCookie(rw, c)
		}
	}
}

// expireReplacedCookies expires the session cookies of the previous ticket that the new one
// does not overwrite. A leftover ".Chunks" cookie would make the next request read the old
// ticket.
func expireReplacedCookies(config *config.Config, rw http.ResponseWriter, cookieName string, cookieValue string, previous []*http.Cookie) {
	held := make(map[string]bool, len(previous))
	for _, cookie := range previous {
		held[cookie.Name] = true
	}

	var replaced []string
	chunkCount := len(utils.ChunkString(cookieValue, sessionCookieChunkSize))
	if chunkCount == 1 {
		chunkCount = 0
		replaced = append(replaced, cookieName+".Chunks")
	} else {
		replaced = append(replaced, cookieName)
	}
	for i := chunkCount; i < MaxSessionCookieChunks; i++ {
		replaced = append(replaced, fmt.Sprintf("%s.%d", cookieName, i+1))
	}

	for _, name := range replaced {
		if held[name] {
			c := makeCookieExpireImmediately(createSessionCookie(config))
			c.Name = name
			http.SetCookie(rw, c)
		}
	}
}

func readChunkedCookie(req *http.Request, cookieName string) (string, error) {
	chunkCount, err := getChunkedCookieCount(req, cookieName)
	if err != nil {
		// Fail closed: a chunk count we refuse to trust is never turned into a loop.
		return "", err
	}

	if chunkCount == 0 {
		cookie, err := req.Cookie(cookieName)
		if err != nil {
			return "", err
		}

		return cookie.Value, nil
	}

	var value strings.Builder
	for i := 0; i < chunkCount; i++ {
		cookie, err := req.Cookie(fmt.Sprintf("%s.%d", cookieName, i+1))
		if err != nil {
			return "", err
		}

		value.WriteString(cookie.Value)
	}

	return value.String(), nil
}

func getChunkedCookieCount(req *http.Request, cookieName string) (int, error) {
	chunksCookie, err := req.Cookie(cookieName + ".Chunks")
	if err != nil {
		if errors.Is(err, http.ErrNoCookie) {
			return 0, nil
		}
		return 0, err
	}

	chunkCount, err := strconv.Atoi(chunksCookie.Value)
	if err != nil {
		return 0, fmt.Errorf("invalid chunk count cookie %s: %w", chunksCookie.Name, err)
	}

	// The count comes straight off the wire, so it is untrusted input: bounds-check
	// it before any caller uses it as a loop bound or header multiplier.
	if chunkCount < 0 || chunkCount > MaxSessionCookieChunks {
		return 0, fmt.Errorf("chunk count cookie %s out of range: %d (allowed 0-%d)",
			chunksCookie.Name, chunkCount, MaxSessionCookieChunks)
	}

	return chunkCount, nil
}

func clearChunkedCookie(config *config.Config, rw http.ResponseWriter, req *http.Request, cookieName string) error {
	chunkCount, err := getChunkedCookieCount(req, cookieName)

	baseCookie := createSessionCookie(config)
	baseCookie.Name = cookieName
	baseCookie.Value = ""
	makeCookieExpireImmediately(baseCookie)

	// Always expire the base cookie so a session that grew from single-cookie to
	// chunked cannot leave an older base ticket behind after logout.
	http.SetCookie(rw, baseCookie)

	// An unreadable or hostile chunk count is treated as "no chunks": we still expire
	// the count cookie (a bounded two headers) so a rejected session does not linger,
	// and never widen the loop below with untrusted input.
	if chunkCount == 0 {
		if err != nil {
			c := *baseCookie
			c.Name = cookieName + ".Chunks"
			http.SetCookie(rw, &c)
		}
		return err
	}

	c := *baseCookie
	c.Name = cookieName + ".Chunks"
	http.SetCookie(rw, &c)

	for i := 0; i < chunkCount; i++ {
		c.Name = fmt.Sprintf("%s.%d", cookieName, i+1)
		http.SetCookie(rw, &c)
	}

	return err
}

// parseCookieSameSiteChecked maps a configured value to a SameSite mode. An
// unrecognised value returns an error and Lax: never SameSiteDefaultMode, which
// serialises to no SameSite attribute at all and silently relies on the browser
// default.
func parseCookieSameSiteChecked(sameSite string) (http.SameSite, error) {
	switch sameSite {
	case "none":
		return http.SameSiteNoneMode, nil
	case "lax":
		return http.SameSiteLaxMode, nil
	case "strict":
		return http.SameSiteStrictMode, nil
	case "", "default":
		// Historically accepted: empty config means "let Go decide".
		return http.SameSiteDefaultMode, nil
	default:
		return http.SameSiteLaxMode, fmt.Errorf("unknown session cookie same_site value %q, expected one of none, lax, strict", sameSite)
	}
}

func makeCookieExpireImmediately(cookie *http.Cookie) *http.Cookie {
	cookie.Expires = time.Now().Add(-24 * time.Hour)
	cookie.MaxAge = -1
	return cookie
}

func getCodeVerifierCookieName(config *config.Config) string {
	return makeCookieName(config, "CodeVerifier")
}

func getLoginCsrfCookieName(config *config.Config, csrf string) string {
	return makeCookieName(config, "LoginCsrf."+csrf)
}

func getSessionCookieName(config *config.Config) string {
	return makeCookieName(config, "Session")
}

func makeCookieName(config *config.Config, name string) string {
	return fmt.Sprintf("%s.%s", config.CookieNamePrefix, name)
}

// Bounds the request-supplied legacy PKCE cookie names echoed back as expired, so
// an oversized Cookie header cannot be amplified into a large response.
const maxLegacyCookiesToExpire = 32

// clearLegacyCodeVerifierCookies expires PKCE cookies from older versions, for
// Hostname() and host-only (empty Domain; net/http rejects a Domain with a port).
func clearLegacyCodeVerifierCookies(config *config.Config, rw http.ResponseWriter, req *http.Request, callbackURL *url.URL) {
	if callbackURL == nil {
		return
	}

	prefix := getCodeVerifierCookieName(config)
	seen := map[string]struct{}{}

	expire := func(name string, cookieDomain string) {
		key := name + "\x00" + cookieDomain
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		http.SetCookie(rw, makeCookieExpireImmediately(&http.Cookie{
			Name:     name,
			Value:    "",
			Secure:   true,
			HttpOnly: true,
			Path:     callbackURL.Path,
			Domain:   cookieDomain,
			SameSite: http.SameSiteLaxMode,
		}))
	}

	expireVariants := func(name string) {
		if host := callbackURL.Hostname(); host != "" {
			expire(name, host)
		}
		expire(name, "")
	}

	expireVariants(prefix)
	expired := 0
	for _, c := range req.Cookies() {
		if expired >= maxLegacyCookiesToExpire {
			break
		}
		if c.Name == prefix || strings.HasPrefix(c.Name, prefix+".") {
			expireVariants(c.Name)
			expired++
		}
	}
}

const loginCsrfMaxAge = 600

// csrfCookieSecure mirrors the session cookie's Secure flag. Fails closed (true)
// when the session cookie config is absent, so a misconfigured deployment never
// downgrades the CSRF cookie to plaintext.
func csrfCookieSecure(config *config.Config) bool {
	if config == nil || config.SessionCookie == nil {
		return true
	}
	return config.SessionCookie.Secure
}

func setLoginCsrfCookie(config *config.Config, rw http.ResponseWriter, callbackURL *url.URL, csrf string) {
	if callbackURL == nil || csrf == "" {
		return
	}
	http.SetCookie(rw, &http.Cookie{
		Name:     getLoginCsrfCookieName(config, csrf),
		Value:    csrf,
		MaxAge:   loginCsrfMaxAge,
		Secure:   csrfCookieSecure(config),
		HttpOnly: true,
		Path:     callbackURL.Path,
		Domain:   "", // host-only, same as session cookie default
		SameSite: http.SameSiteLaxMode,
	})
}

func clearLoginCsrfCookie(config *config.Config, rw http.ResponseWriter, callbackURL *url.URL, csrf string) {
	if callbackURL == nil || csrf == "" {
		return
	}
	http.SetCookie(rw, makeCookieExpireImmediately(&http.Cookie{
		Name:     getLoginCsrfCookieName(config, csrf),
		Value:    "",
		Secure:   csrfCookieSecure(config),
		HttpOnly: true,
		Path:     callbackURL.Path,
		Domain:   "",
		SameSite: http.SameSiteLaxMode,
	}))
}

// validateLoginCsrf checks the LoginCsrf cookie against sealed state. Returns nil on success.
func validateLoginCsrf(config *config.Config, req *http.Request, csrf string) error {
	if csrf == "" {
		return errors.New("missing CSRF in state")
	}
	c, err := req.Cookie(getLoginCsrfCookieName(config, csrf))
	if err != nil {
		return errors.New("missing CSRF cookie")
	}
	if subtle.ConstantTimeCompare([]byte(c.Value), []byte(csrf)) != 1 {
		return errors.New("CSRF cookie mismatch")
	}
	return nil
}
