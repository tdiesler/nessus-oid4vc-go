package oid4vci

import (
	co "github.com/tdiesler/nessus-oid4vc-go/pkg/common"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/protocol"
)

// supportedCryptographicBindingMethods, supportedCredentialSigningAlgValues,
// and supportedProofTypes describe this issuer's actual, fixed signing and
// proof-of-possession capabilities — every credential configuration shares
// them, since there's only one signer (Vault Transit, ES256) and one proof
// scheme (an ES256-signed JWT proof) behind all of them.
var (
	supportedCryptographicBindingMethods = []string{"jwk"}
	supportedCredentialSigningAlgValues  = []string{"ES256"}
	supportedProofTypes                  = map[string]protocol.ProofTypeSupported{
		"jwt": protocol.NewProofTypeSupported("ES256"),
	}
)

// Functions ---------------------------------------------------------------------------------------------------------

// authorizationServerMetadata builds this authorization server's own
// discovery document for issuer, its base URL, with ScopesSupported
// listing "openid", "profile", and cfg's configured scopes (see
// pkg/common.ScopeConfig) — this server's own scopes, not Vault's
// unrelated OIDC provider scopes (see pkg/oauth).
func authorizationServerMetadata(issuer string, cfg *co.AppConfig) *protocol.AuthorizationServerMetadata {
	scopesSupported := make([]string, 0, len(cfg.Scopes)+2)
	scopesSupported = append(scopesSupported, "openid", "profile")
	for _, scope := range cfg.Scopes {
		scopesSupported = append(scopesSupported, scope.Name)
	}

	return protocol.NewAuthorizationServerMetadata(issuer, issuer+"/authorize", issuer+"/token", issuer+"/jwks.json").
		WithUserinfoEndpoint(issuer+"/userinfo").
		WithRevocationEndpoint(issuer+"/revoke").
		WithScopesSupported(scopesSupported...).
		WithResponseTypesSupported("code").
		WithGrantTypesSupported("authorization_code", "refresh_token", protocol.GrantTypePreAuthorizedCode).
		WithPreAuthorizedGrantAnonymousAccessSupported(true)
}

// claimsMetadataFor builds cc's credential_metadata.claims, nesting each
// claim's path under "credentialSubject" for a jwt_vc_json credential, flat
// for an SD-JWT VC.
func claimsMetadataFor(cc co.CredentialConfig) []protocol.ClaimMetadata {
	claims := make([]protocol.ClaimMetadata, len(cc.Claims))
	for i, name := range cc.Claims {
		path := []string{name}
		if cc.Format == "jwt_vc_json" {
			path = []string{"credentialSubject", name}
		}
		claims[i] = protocol.NewClaimMetadata(path...)
	}
	return claims
}

// credentialIssuerMetadata builds the credential issuer metadata document
// for issuer, from cfg's configured credential configurations and the
// scopes that grant them. issuer is also this document's sole
// authorization server: this service's CredentialIssuer is both.
func credentialIssuerMetadata(issuer string, cfg *co.AppConfig) *protocol.CredentialIssuerMetadata {
	scopeByConfigId := make(map[string]string, len(cfg.Scopes))
	for _, scope := range cfg.Scopes {
		for _, id := range scope.CredentialConfigurationIds {
			scopeByConfigId[id] = scope.Name
		}
	}

	supported := make(map[string]protocol.CredentialConfigurationSupported, len(cfg.CredentialConfigurations))
	for _, cc := range cfg.CredentialConfigurations {
		supported[cc.Id] = newCredentialConfigurationSupported(cc, scopeByConfigId[cc.Id])
	}

	return protocol.NewCredentialIssuerMetadata(issuer, issuer+"/credential", supported).
		WithNonceEndpoint(issuer + "/nonce").
		WithAuthorizationServers(issuer)
}

// newCredentialConfigurationSupported builds cc's
// credential_configurations_supported entry, granted by scope.
func newCredentialConfigurationSupported(cc co.CredentialConfig, scope string) protocol.CredentialConfigurationSupported {
	supported := protocol.NewCredentialConfigurationSupported(cc.Format, scope).
		WithCryptographicBindingMethodsSupported(supportedCryptographicBindingMethods...).
		WithCredentialSigningAlgValuesSupported(supportedCredentialSigningAlgValues...).
		WithProofTypesSupported(supportedProofTypes)

	if len(cc.Claims) > 0 {
		supported.WithCredentialMetadata(protocol.NewCredentialMetadataSupported(claimsMetadataFor(cc)...))
	}

	switch cc.Format {
	case "jwt_vc_json":
		supported.WithCredentialDefinition(protocol.NewCredentialDefinition("VerifiableCredential", cc.Vct))
	default:
		supported.WithVct(cc.Vct)
	}

	return *supported
}
