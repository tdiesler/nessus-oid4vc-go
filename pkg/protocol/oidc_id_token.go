package protocol

import (
	"time"

	"github.com/go-jose/go-jose/v4/jwt"
)

// IdTokenClaims =======================================================================================================

// IdTokenClaims is the claim set of an OpenID Connect ID Token (OIDC Core
// §2) — iss, sub, aud, exp, and iat — plus the preferred_username standard
// claim (OIDC Core §5.1), carried when the profile scope was granted.
type IdTokenClaims struct {
	jwt.Claims
	PreferredUsername string `json:"preferred_username,omitempty"`
}

// NewIdTokenClaims constructs IdTokenClaims issued now by issuer for
// subject, audienced to clientId and expiring after ttl.
func NewIdTokenClaims(issuer, subject, clientId string, ttl time.Duration) IdTokenClaims {
	now := time.Now()
	return IdTokenClaims{
		Claims: jwt.Claims{
			Issuer:   issuer,
			Subject:  subject,
			Audience: jwt.Audience{clientId},
			IssuedAt: jwt.NewNumericDate(now),
			Expiry:   jwt.NewNumericDate(now.Add(ttl)),
		},
	}
}
