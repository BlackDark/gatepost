package src

import (
	"errors"
	"fmt"
	"math"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/BlackDark/gatepost/src/config"
	"github.com/BlackDark/gatepost/src/logging"
	"github.com/BlackDark/gatepost/src/session"
)

func (toa *Gatepost) getSessionForRequest(req *http.Request) (*session.SessionState, bool, map[string]interface{}, error) {
	if toa.Config.AuthorizationHeader != nil && toa.Config.AuthorizationHeader.Name != "" {
		authHeader := req.Header.Get(toa.Config.AuthorizationHeader.Name)

		if authHeader != "" {
			if toa.Config.AuthorizationHeader.Name == "Authorization" {
				authHeader = strings.TrimPrefix(authHeader, "Bearer ")
			}

			return toa.getSessionFromToken("AuthorizationHeader", authHeader)
		}
	}

	if toa.Config.AuthorizationCookie != nil && toa.Config.AuthorizationCookie.Name != "" {
		authCookie, err := req.Cookie(toa.Config.AuthorizationCookie.Name)

		if authCookie != nil && err == nil && authCookie.Value != "" {
			return toa.getSessionFromToken("AuthorizationCookie", authCookie.Value)
		}
	}

	sessionTicket, err := readChunkedCookie(req, getSessionCookieName(toa.Config))
	if err != nil {
		return nil, false, nil, fmt.Errorf("unable to read session cookie: %s", strings.TrimPrefix(err.Error(), "http: "))
	}
	if sessionTicket == "" {
		return nil, false, nil, errors.New("no session cookie is present")
	}

	session, claims, updatedSession, err := validateSessionTicket(toa, sessionTicket)
	if err != nil {
		return nil, false, claims, fmt.Errorf("failed to validate session ticket: %s", err.Error())
	}

	if toa.logger.MinLevel == logging.LevelDebug && session != nil {
		tokenExpiresText := ""
		if session.TokenExpiresIn > 0 {
			tokenExpiresText = fmt.Sprintf("The IDP token expires in %ds.", int(math.Round(time.Until(session.RefreshedAt.Add(time.Duration(session.TokenExpiresIn)*time.Second)).Seconds())))
		}

		toa.logger.Log(logging.LevelDebug, "A session is present for the request. %s", tokenExpiresText)
	}

	return session, updatedSession != nil, claims, nil
}

// getSessionFromToken validates a token the client sent directly. source names where
// it came from and doubles as the id of the resulting pseudo-session.
func (toa *Gatepost) getSessionFromToken(source string, token string) (*session.SessionState, bool, map[string]interface{}, error) {
	toa.logger.Log(logging.LevelDebug, "Custom %s is present on the request and will be used.", source)

	session := &session.SessionState{
		Id:          source,
		AccessToken: token,
	}

	ok, claims, err := toa.validateToken(session)

	if ok {
		return session, false, claims, err
	}
	// err may be nil while ok is false: Introspection reports an inactive token
	// with a nil error. Synthesise one instead of dereferencing it.
	if err == nil {
		err = errors.New("token is not valid")
	}
	return nil, false, nil, fmt.Errorf("failed to validate token from %s: %s", source, err.Error())
}

func validateSessionTicket(toa *Gatepost, sessionTicket string) (*session.SessionState, map[string]interface{}, *session.SessionState, error) {
	session, err := toa.SessionStorage.TryGetSession(toa.logger, toa.Config, sessionTicket)
	if err != nil {
		toa.logger.Log(logging.LevelError, "Reading session failed: %v", err.Error())
		return nil, nil, nil, err
	}
	if session == nil {
		toa.logger.Log(logging.LevelDebug, "No session found")
		return nil, nil, nil, nil
	}

	if err := checkSessionBounds(toa, session); err != nil {
		// Returning an error here is the plugin's normal "no usable session" convention:
		// ServeHTTP clears the cookie and falls through to the unauthenticated handling.
		return nil, nil, nil, err
	}

	success, claims, err := toa.validateToken(session)

	idpTokenExpiresSoon := false
	if success {
		idpTokenExpiresSoon = checkIdpTokenExpiresSoon(toa, session) && !toa.renewalPause.active(time.Now())
	}

	if !success || err != nil || idpTokenExpiresSoon {
		if session.RefreshToken != "" {
			toa.logger.Log(logging.LevelDebug, "renewing tokens session=%s", session.Id)

			newTokens, renewErr := toa.renewToken(session.RefreshToken)
			if renewErr != nil {
				currentTokenValid := success && err == nil
				if currentTokenValid && errors.Is(renewErr, errProviderUnavailable) {
					toa.renewalPause.start(time.Now())

					// A hung IDP can hold the renewal past the expiry of the current token.
					success, claims, err = toa.validateToken(session)
					if success && err == nil {
						toa.logger.Log(logging.LevelWarn, "Token renewal failed, keeping the session while its current token is valid: %s", renewErr.Error())
						return session, claims, nil, nil
					}
				}
				return nil, nil, nil, renewErr
			}

			session.AccessToken = newTokens.AccessToken

			if newTokens.RefreshToken != "" {
				session.RefreshToken = newTokens.RefreshToken
			} else {
				toa.logger.Log(logging.LevelDebug, "The auth provider didn't return a new RefreshToken. Still keeping the old one.")
			}

			// Some providers do not return a new ID token on renewal, hence the log.
			if newTokens.IdToken != "" {
				session.IdToken = newTokens.IdToken
			} else {
				if toa.Config.Provider.TokenValidation == "IdToken" {
					toa.logger.Log(logging.LevelWarn, "The auth provider didn't return a new IdToken. Still keeping the old one.")
				} else {
					toa.logger.Log(logging.LevelDebug, "The auth provider didn't return a new IdToken. Still keeping the old one.")
				}
			}

			success, claims, err = toa.validateToken(session)

			if !success || err != nil {
				toa.logger.Log(logging.LevelError, "Failed to validate renewed session: %v", err)
				return nil, nil, session, err
			}

			session.RefreshedAt = time.Now()
			session.TokenExpiresIn = newTokens.ExpiresIn

			toa.logger.Log(logging.LevelInfo, "session renewed id=%s expiresIn=%d", session.Id, newTokens.ExpiresIn)

			return session, claims, session, err
		}
		if err == nil {
			err = errors.New("no refresh_token available")
		}
		return nil, nil, nil, err
	}

	// Counts towards the idle bound once the session is stored again.
	session.LastUsedAt = time.Now().UTC()

	return session, claims, nil, nil
}

const renewalPauseDuration = 30 * time.Second

// renewalPause stops early renewals for a while after the IDP was unavailable. Without
// it, every request with a still valid token waits for the full timeout of a hung IDP.
type renewalPause struct {
	lock  sync.Mutex
	until time.Time
}

func (p *renewalPause) start(now time.Time) {
	p.lock.Lock()
	defer p.lock.Unlock()

	// Requests that were already waiting on a hung IDP must not extend a running pause.
	if now.Before(p.until) {
		return
	}

	p.until = now.Add(renewalPauseDuration)
}

func (p *renewalPause) active(now time.Time) bool {
	p.lock.Lock()
	defer p.lock.Unlock()

	return now.Before(p.until)
}

// errSessionExpired is returned when a session exceeded a configured lifetime bound. It
// deliberately carries no session id, cookie or ciphertext so it stays safe to surface.
var errSessionExpired = errors.New("session expired")

// checkSessionBounds enforces the configured session lifetime bounds. The session state
// lives in a sealed client-side cookie, so these two timestamps are the only way to end a
// session: logout only clears the browser copy and a captured cookie otherwise renews for
// as long as the IDP honours the refresh token.
// A 0 bound disables the check, matching src.New's config validation.
func checkSessionBounds(toa *Gatepost, state *session.SessionState) error {
	if toa.Config == nil {
		return nil
	}

	if maxLifetime := toa.Config.MaxSessionLifetimeSeconds; maxLifetime > 0 && !state.CreatedAt.IsZero() {
		if time.Since(state.CreatedAt) > time.Duration(maxLifetime)*time.Second {
			// No identifiers in this log: session ids and cookies must not reach the log.
			toa.logger.Log(logging.LevelInfo, "Session exceeded the configured max lifetime, rejecting it")
			return errSessionExpired
		}
	}

	if idle := toa.Config.SessionIdleTimeoutSeconds; idle > 0 && !state.LastUsedAt.IsZero() {
		if time.Since(state.LastUsedAt) > time.Duration(idle)*time.Second {
			toa.logger.Log(logging.LevelInfo, "Session exceeded the configured idle timeout, rejecting it")
			return errSessionExpired
		}
	}

	return nil
}

func checkIdpTokenExpiresSoon(toa *Gatepost, session *session.SessionState) bool {
	if session.TokenExpiresIn > 0 {
		pastDuration := time.Since(session.RefreshedAt)

		halfMaxAge := float64(session.TokenExpiresIn) * toa.Config.Provider.TokenRenewalThreshold

		if pastDuration.Seconds() > halfMaxAge {
			toa.logger.Log(logging.LevelDebug, "The IDP token reached %d%% of its lifetime.", int32(toa.Config.Provider.TokenRenewalThreshold*100))
			return true
		}
	}

	return false
}

func (toa *Gatepost) validateToken(session *session.SessionState) (bool, map[string]interface{}, error) {
	var token string

	// External Authorization header/cookie sessions only carry an access token.
	if session.Id == "AuthorizationHeader" || session.Id == "AuthorizationCookie" {
		token = session.AccessToken
	} else {
		switch toa.Config.Provider.TokenValidation {
		case "AccessToken", "Introspection":
			token = session.AccessToken
		case "IdToken":
			token = session.IdToken
		default:
			return false, nil, fmt.Errorf("invalid value '%s' for TokenValidation", toa.Config.Provider.TokenValidation)
		}
	}

	if toa.Config.Provider.TokenValidation == "Introspection" {
		return toa.introspectToken(token)
	}

	ok, claims, err := toa.validateTokenLocally(token, "")

	if !ok {
		return ok, claims, err
	}

	if toa.Config.Provider.UseClaimsFromUserInfoBool {
		subClaim, ok := claims["sub"].(string)
		if !ok {
			return false, nil, errors.New("failed to fetch UserInfo: 'sub' claim is not a string or missing")
		}

		userInfoClaims, err := toa.getUserInfo(session.AccessToken, subClaim)
		if err != nil {
			return false, nil, fmt.Errorf("failed to fetch UserInfo: %s", err.Error())
		}

		claims = mergeClaims(claims, userInfoClaims)
	}

	return ok, claims, err
}

// storeSessionAndAttachCookie seals the session and emits the session cookie. previous
// holds the cookies the browser sent, so that those of the replaced session are expired.
//
// On failure it writes the 500 itself and returns a non-nil error. The response is
// then committed, so EVERY caller must return immediately on a non-nil error and
// must not forward the request upstream or redirect: a superseded WriteHeader is
// silently dropped, the body would be spliced onto the error, and the backend would
// serve a request whose session this middleware just declared unpersistable.
func (toa *Gatepost) storeSessionAndAttachCookie(session *session.SessionState, rw http.ResponseWriter, previous []*http.Cookie) error {
	sessionTicket, err := toa.SessionStorage.StoreSession(toa.logger, toa.Config, session.Id, session)
	if err != nil {
		toa.logger.Log(logging.LevelError, "Failed to store session: %s", err.Error())
		// Do not echo err.Error(): ErrSessionTooLarge and marshal failures describe
		// internal limits and configuration, which is not the caller's business.
		http.Error(rw, "Failed to store session", http.StatusInternalServerError)
		return err
	}

	toa.logger.Log(logging.LevelDebug, "Session stored. Id %s", session.Id)

	cookieName := getSessionCookieName(toa.Config)
	setChunkedCookies(toa.Config, rw, cookieName, sessionTicket)
	expireReplacedCookies(toa.Config, rw, cookieName, sessionTicket, previous)

	return nil
}

// warnedSameSites tracks the invalid same_site values already reported. src.New rejects
// them outright, so this path is only reachable when a config bypasses New; warn, but do
// not turn every request into a log line.
var warnedSameSites sync.Map

func createSessionCookie(config *config.Config) *http.Cookie {
	sameSite, err := parseCookieSameSiteChecked(config.SessionCookie.SameSite)
	if err != nil {
		if _, alreadyWarned := warnedSameSites.LoadOrStore(config.SessionCookie.SameSite, true); !alreadyWarned {
			logging.CreateLogger(config.LogLevel).Log(
				logging.LevelWarn,
				"Invalid sessionCookie.sameSite %q, falling back to \"lax\": %s",
				config.SessionCookie.SameSite,
				err.Error(),
			)
		}
	}

	return &http.Cookie{
		Name:     getSessionCookieName(config),
		Value:    "",
		Secure:   config.SessionCookie.Secure,
		HttpOnly: config.SessionCookie.HttpOnly,
		Path:     config.SessionCookie.Path,
		Domain:   config.SessionCookie.Domain,
		SameSite: sameSite,
		MaxAge:   config.SessionCookie.MaxAge,
	}
}
