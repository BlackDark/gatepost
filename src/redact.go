package src

import (
	"regexp"
	"strconv"
	"strings"
	"unicode/utf16"
)

const (
	redactedPlaceholder = "[REDACTED]"

	// longestEscape is a JSON surrogate pair such as \ud83d\ude00.
	longestEscape = 12
)

// secretValuePattern matches the JSON shape `client_secret": "value"` (and the
// assertion equivalent). Providers commonly echo the whole request back in their
// error body, so the configured secret is scrubbed by value and any other value
// under these keys is scrubbed by key.
var secretValuePattern = regexp.MustCompile(`(?i)("?(?:client_secret|client_assertion|client_assertion_type|refresh_token|access_token|id_token|code_verifier)"?\s*[:=]\s*"?)([^"&,\s}]+)`)

// capIdcErrorBody truncates and scrubs an IDP error body so it can be logged
// safely. Providers routinely echo the request parameters back in the error,
// which would put the client secret into the log file.
func capIdcErrorBody(toa *Gatepost, body []byte, sentSecrets ...string) string {
	secrets := append([]string{}, sentSecrets...)
	if toa != nil && toa.Config != nil && toa.Config.Provider != nil {
		secrets = append(secrets, toa.Config.Provider.ClientSecret, toa.Config.Provider.ClientId)
	}

	// Truncating first bounds the work: a login code can be as long as the caller likes.
	truncated := len(body) > maxIdcErrorBody
	if truncated {
		body = body[:maxIdcErrorBody]
	}

	text := redactSecrets(string(body), truncated, secrets)
	text = secretValuePattern.ReplaceAllString(text, "${1}"+redactedPlaceholder)
	if truncated {
		text += "...(truncated)"
	}

	return text
}

// redactSecrets replaces every occurrence of the secrets in text. All matches are found
// in the original text, so secrets that overlap are removed completely.
func redactSecrets(text string, truncated bool, secrets []string) string {
	secretUntil := make([]int, len(text))
	for _, secret := range secrets {
		if secret == "" {
			continue
		}
		for start := range secretUntil {
			if end := matchSecret(text, start, truncated, secret); end > secretUntil[start] {
				secretUntil[start] = end
			}
		}
	}

	var out strings.Builder
	redactedTo := 0
	for i := 0; i < len(text); i++ {
		if secretUntil[i] > i && i >= redactedTo {
			out.WriteString(redactedPlaceholder)
		}
		if secretUntil[i] > redactedTo {
			redactedTo = secretUntil[i]
		}
		if i >= redactedTo {
			out.WriteByte(text[i])
		}
	}

	return out.String()
}

// matchSecret returns the end of the secret that begins at start, or 0. The text may hold
// it literally, percent- or form-encoded, or JSON-escaped, in any mix. A secret cut off by
// truncation matches up to the end.
func matchSecret(text string, start int, truncated bool, secret string) int {
	rest := text[start:]
	if strings.HasPrefix(rest, secret) {
		return start + len(secret)
	}
	if truncated && strings.HasPrefix(secret, rest) {
		return len(text)
	}

	matched := 0
	i := start
	for matched < len(secret) {
		if i >= len(text) {
			if truncated {
				return len(text)
			}
			return 0
		}

		char := text[i]
		escape := char == '\\' || char == '%'
		if escape {
			decoded, size := decodeEscape(text[i:])
			if size > 0 && strings.HasPrefix(secret[matched:], decoded) {
				matched += len(decoded)
				i += size
				continue
			}
		}

		// Yaegi 0.16.1 misses this when it is a switch case with several conditions.
		if char == secret[matched] || (char == '+' && secret[matched] == ' ') {
			matched++
			i++
			continue
		}

		if truncated && escape && len(text)-i < longestEscape {
			return len(text)
		}
		return 0
	}

	return i
}

// decodeEscape decodes the percent or JSON escape at the start of text and returns its
// length, or 0 when there is none.
func decodeEscape(text string) (string, int) {
	if len(text) < 2 {
		return "", 0
	}

	if text[0] == '%' {
		if len(text) < 3 {
			return "", 0
		}
		octet, err := strconv.ParseUint(text[1:3], 16, 8)
		if err != nil {
			return "", 0
		}
		return string([]byte{byte(octet)}), 3
	}

	if text[0] != '\\' {
		return "", 0
	}

	switch text[1] {
	case 'b':
		return "\b", 2
	case 'f':
		return "\f", 2
	case 'n':
		return "\n", 2
	case 'r':
		return "\r", 2
	case 't':
		return "\t", 2
	case 'u':
		unit, ok := decodeUTF16Unit(text)
		if !ok {
			return "", 0
		}
		if low, ok := decodeUTF16Unit(text[6:]); ok && utf16.IsSurrogate(unit) {
			return string(utf16.DecodeRune(unit, low)), longestEscape
		}
		return string(unit), 6
	default:
		return text[1:2], 2
	}
}

func decodeUTF16Unit(text string) (rune, bool) {
	if len(text) < 6 || text[0] != '\\' || text[1] != 'u' {
		return 0, false
	}
	unit, err := strconv.ParseUint(text[2:6], 16, 16)
	return rune(unit), err == nil
}
