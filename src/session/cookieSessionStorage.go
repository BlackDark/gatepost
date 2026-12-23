package session

import (
	"encoding/json"
	"time"

	"github.com/BlackDark/gatepost/src/config"
	"github.com/BlackDark/gatepost/src/logging"
	"github.com/BlackDark/gatepost/src/utils"
)

type CookieSessionStorage struct{}

func CreateCookieSessionStorage() *CookieSessionStorage {
	storage := new(CookieSessionStorage)
	return storage
}

func (storage *CookieSessionStorage) StoreSession(logger *logging.Logger, config *config.Config, sessionId string, state *SessionState) (string, error) {
	now := time.Now().UTC()
	if state.CreatedAt.IsZero() {
		// Only stamped on first write: re-stamping on every renewal would make the
		// absolute lifetime bound unenforceable.
		state.CreatedAt = now
	}
	state.LastUsedAt = now

	stateJson, err := json.Marshal(*state)
	if err != nil {
		logger.Log(logging.LevelError, "Failed to marshal session state: %v", err.Error())
		return "", err
	}

	encryptedSessionTicket, err := utils.EncryptWithPurpose(string(stateJson), config.Secret, utils.PurposeSession)
	if err != nil {
		logger.Log(logging.LevelError, "Failed to encrypt session state: %s", err.Error())
		return "", err
	}

	// A ticket over the cookie budget would be truncated on the way out and could never be
	// read back, which presents as a silent re-login loop with nothing useful in the log.
	// Fail here with a message an operator can act on instead: the usual cause is an IDP
	// returning an oversized claim set (group overages, a fat userinfo response).
	if len(encryptedSessionTicket) > MaxTicketSize {
		logger.Log(logging.LevelError, "Session state is %d bytes, over the %d byte cookie limit. Reduce what is stored in the session (assert_claims, scopes) or the IDP's claim size.", len(encryptedSessionTicket), MaxTicketSize)
		return "", ErrSessionTooLarge
	}

	return encryptedSessionTicket, nil
}

func (storage *CookieSessionStorage) TryGetSession(logger *logging.Logger, config *config.Config, sessionTicket string) (*SessionState, error) {
	plainSessionTicket, err := utils.DecryptWithPurpose(sessionTicket, config.Secret, utils.PurposeSession)
	if err != nil {
		// Legacy fallback for cookies sealed before purpose binding, so a rolling upgrade
		// does not log everyone out. Re-sealed with the session purpose on next store.
		legacyPlain, legacyErr := utils.Decrypt(sessionTicket, config.Secret)
		if legacyErr != nil {
			logger.Log(logging.LevelError, "Failed to decrypt session ticket: %v", err.Error())
			return nil, err
		}
		plainSessionTicket = legacyPlain
		logger.Log(logging.LevelInfo, "Accepted a pre-upgrade session ticket. It will be re-sealed with the session purpose on renewal.")
	}

	state := &SessionState{}

	if err := json.Unmarshal([]byte(plainSessionTicket), state); err != nil {
		return nil, err
	}

	if state.CreatedAt.IsZero() {
		// Backfill for tickets sealed before the lifetime bounds. In-memory only: it
		// relies on sessionLifetimeStampDue (src/main.go) to re-store the ticket.
		state.CreatedAt = state.LastUsedAt
		if state.CreatedAt.IsZero() {
			state.CreatedAt = time.Now().UTC()
		}
	}
	if state.LastUsedAt.IsZero() {
		state.LastUsedAt = state.CreatedAt
	}

	return state, nil
}
