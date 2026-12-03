package oid4vci

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jose-util/generator"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/require"
	co "github.com/tdiesler/nessus-oid4vc-go/pkg/common"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/protocol"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/vault"
)

// TestAirlineTicketNotGrantedByScope logs alice in with every scope that
// could plausibly name a ticket, and confirms the token grants no ticket
// configuration: those are granted by no scope, so they issue only through
// a credential offer.
func TestAirlineTicketNotGrantedByScope(t *testing.T) {
	oauth, err := NewOAuthClient()
	require.NoError(t, err)
	oauth.WithScope("airline_ticket airline_ticket_sd airline_ticket_jwt natural_person")

	token := loginAs(t, oauth, co.UserAlice)
	require.NotEmpty(t, token.AuthorizationDetails)
	for _, detail := range token.AuthorizationDetails {
		require.NotContains(t, detail.CredentialConfigurationId, "airline_ticket")
	}
}

// TestAuthorizedCredentialConfigurationId checks the Credential Endpoint's
// authorization barrier: an access token may resolve a
// credential_configuration_id for a credential_identifier its own
// authorization_details actually name, and nothing else.
func TestAuthorizedCredentialConfigurationId(t *testing.T) {

	oauth, err := NewOAuthClient()
	require.NoError(t, err)
	oauth.WithScope("natural_person")

	code, err := oauth.Authorize(co.UserAlice, co.UserPassword)
	require.NoError(t, err)
	token, err := oauth.ExchangeCode(code)
	require.NoError(t, err)

	configId, err := authServer.AuthorizedCredentialConfigurationId(token.AccessToken, "natural_person_sd_0000")
	require.NoError(t, err)
	require.Equal(t, "natural_person_sd", configId)

	configId, err = authServer.AuthorizedCredentialConfigurationId(token.AccessToken, "natural_person_jwt_0000")
	require.NoError(t, err)
	require.Equal(t, "natural_person_jwt", configId)

	_, err = authServer.AuthorizedCredentialConfigurationId(token.AccessToken, "not_a_granted_identifier")
	require.Error(t, err)

	_, err = authServer.AuthorizedCredentialConfigurationId("not-a-real-access-token", "natural_person_sd_0000")
	require.Error(t, err)
}

// TestAuthorizationDetails requests the natural_person scope at login and
// checks the token response's authorization_details names both credential
// configurations that scope grants (config/oid4vc-config.yml), each with
// its single credential_identifier.
func TestAuthorizationDetails(t *testing.T) {

	oauth, err := NewOAuthClient()
	require.NoError(t, err)
	oauth.WithScope("natural_person")

	code, err := oauth.Authorize(co.UserAlice, co.UserPassword)
	require.NoError(t, err)

	token, err := oauth.ExchangeCode(code)
	require.NoError(t, err)

	require.ElementsMatch(t, []protocol.AuthorizationDetail{
		protocol.NewAuthorizationDetail(protocol.AuthorizationDetailTypeOpenIdCredential, "natural_person_sd", []string{"natural_person_sd_0000"}),
		protocol.NewAuthorizationDetail(protocol.AuthorizationDetailTypeOpenIdCredential, "natural_person_jwt", []string{"natural_person_jwt_0000"}),
	}, token.AuthorizationDetails)
}

// TestCreateCredentialOffer has max, who holds the credential-offer-create
// permission, create an authorization_code offer for alice over HTTP, and
// resolves it by its nonce — repeatedly, since resolving doesn't consume
// the offer — expecting the offered configuration and an
// authorization_code grant carrying issuer_state.
func TestCreateCredentialOffer(t *testing.T) {
	oauth, err := NewOAuthClient()
	require.NoError(t, err)
	maxToken := loginAs(t, oauth, co.UserMax)

	offerURI, err := oauth.CreateCredentialOffer(maxToken.AccessToken, "natural_person_sd", co.UserAlice, false, false)
	require.NoError(t, err)
	require.Equal(t, testIssuer+"/credential-offer", offerURI.Issuer)
	require.NotEmpty(t, offerURI.Nonce)

	for range 2 {
		offer, err := oauth.FetchCredentialOffer(offerURI.Nonce)
		require.NoError(t, err)
		require.Equal(t, testIssuer, offer.CredentialIssuer)
		require.Equal(t, []string{"natural_person_sd"}, offer.CredentialConfigurationIds)
		require.NotNil(t, offer.Grants.AuthorizationCode)
		require.NotEmpty(t, offer.Grants.AuthorizationCode.IssuerState)
		require.Nil(t, offer.Grants.PreAuthorizedCode)
	}

	_, err = oauth.FetchCredentialOffer("unknown:nonce")
	require.ErrorContains(t, err, "404")
}

// TestCreateCredentialOfferRejections confirms an offer isn't created for
// a caller without the credential-offer-create permission (alice), with a
// tx_code but no pre-authorized_code grant, or for an unknown credential
// configuration.
func TestCreateCredentialOfferRejections(t *testing.T) {
	oauth, err := NewOAuthClient()
	require.NoError(t, err)

	aliceToken := loginAs(t, oauth, co.UserAlice)
	_, err = oauth.CreateCredentialOffer(aliceToken.AccessToken, "natural_person_sd", co.UserAlice, false, false)
	require.ErrorContains(t, err, "403")
	require.ErrorContains(t, err, protocol.ErrorInsufficientScope)

	maxToken := loginAs(t, oauth, co.UserMax)
	_, err = oauth.CreateCredentialOffer(maxToken.AccessToken, "natural_person_sd", co.UserAlice, false, true)
	require.ErrorContains(t, err, "a tx_code requires a pre-authorized offer")
	_, err = oauth.CreateCredentialOffer(maxToken.AccessToken, "unknown", co.UserAlice, false, false)
	require.ErrorContains(t, err, "not found")
}

// TestCredentialOfferRedemption has max create an authorization_code
// offer for alice, then redeems it via its issuer_state: an unknown
// issuer_state, or a login by anyone but alice, gets no authorization
// code; alice's login does, and exchanging it grants the offered
// configuration and redeems the offer, which then no longer resolves.
func TestCredentialOfferRedemption(t *testing.T) {
	oauth, err := NewOAuthClient()
	require.NoError(t, err)
	maxToken := loginAs(t, oauth, co.UserMax)

	offerURI, err := oauth.CreateCredentialOffer(maxToken.AccessToken, "natural_person_jwt", co.UserAlice, false, false)
	require.NoError(t, err)
	offer, err := oauth.FetchCredentialOffer(offerURI.Nonce)
	require.NoError(t, err)
	issuerState := offer.Grants.AuthorizationCode.IssuerState

	_, err = oauth.WithIssuerState("unknown:state").Authorize(co.UserAlice, co.UserPassword)
	require.ErrorContains(t, err, protocol.ErrorInvalidRequest)
	_, err = oauth.WithIssuerState(issuerState).Authorize(co.UserMax, co.UserPassword)
	require.ErrorContains(t, err, protocol.ErrorAccessDenied+`: credential offer is not for "max"`)

	token := loginAs(t, oauth.WithIssuerState(issuerState), co.UserAlice)
	require.Equal(t, []protocol.AuthorizationDetail{
		protocol.NewAuthorizationDetail(protocol.AuthorizationDetailTypeOpenIdCredential, "natural_person_jwt", []string{"natural_person_jwt_0000"}),
	}, token.AuthorizationDetails)

	_, err = oauth.FetchCredentialOffer(offerURI.Nonce)
	require.ErrorContains(t, err, "404")
}

// TestOAuthAuthorization drives this server's own Authorization Code flow
// as Alice's holder would — POST /authorize with her credentials, redeem
// the resulting code at /token — and expects back an access_token plus an
// id_token that verifies against this server's own /jwks.json, carrying
// her username as sub, and as preferred_username only when the scope
// includes "profile".
func TestOAuthAuthorization(t *testing.T) {
	for _, scope := range []string{"openid", "openid profile"} {
		t.Run(scope, func(t *testing.T) {
			oauth, err := NewOAuthClient()
			require.NoError(t, err)
			oauth.WithScope(scope)

			code, err := oauth.Authorize(co.UserAlice, co.UserPassword)
			require.NoError(t, err)

			token, err := oauth.ExchangeCode(code)
			require.NoError(t, err)
			require.NotEmpty(t, token.AccessToken)
			require.NotEmpty(t, token.IdToken)
			require.NotEmpty(t, token.RefreshToken)

			jwks, err := oauth.FetchJWKS()
			require.NoError(t, err)
			var claims protocol.IdTokenClaims
			require.NoError(t, co.VerifyJWT(token.IdToken, jwks, &claims))
			require.Equal(t, testIssuer, claims.Issuer)
			require.Equal(t, co.UserAlice, claims.Subject)
			if scope == "openid profile" {
				require.Equal(t, co.UserAlice, claims.PreferredUsername)
			} else {
				require.Empty(t, claims.PreferredUsername)
			}
		})
	}
}

// TestPreAuthorizedCodeRedemption has max create a pre-authorized_code
// offer of natural_person_sd (kv claims accessor) for alice, requiring a
// tx_code, and redeems it anonymously, as a wallet without a registered
// client would: the offer carries only the pre-authorized grant and a
// tx_code description; a missing or wrong tx_code is rejected without
// burning the code; the right one yields tokens — but no id_token —
// granting only the offered credential, which issues with a key proof
// carrying no iss, but not with one carrying an iss. The code redeems
// once.
func TestPreAuthorizedCodeRedemption(t *testing.T) {
	cfg, err := co.GetAppConfig()
	require.NoError(t, err)
	oauth, err := NewOAuthClient()
	require.NoError(t, err)
	maxToken := loginAs(t, oauth, co.UserMax)

	offerURI, err := oauth.CreateCredentialOffer(maxToken.AccessToken, "natural_person_sd", co.UserAlice, true, true)
	require.NoError(t, err)
	require.Len(t, offerURI.TxCode, txCodeLength)
	offer, err := oauth.FetchCredentialOffer(offerURI.Nonce)
	require.NoError(t, err)
	require.Nil(t, offer.Grants.AuthorizationCode)
	grant := offer.Grants.PreAuthorizedCode
	require.NotNil(t, grant)
	require.Equal(t, txCodeLength, grant.TxCode.Length)

	anonymous, err := NewOAuthClient()
	require.NoError(t, err)
	anonymous.WithClientId("")
	_, err = anonymous.ExchangePreAuthorizedCode(grant.PreAuthorizedCode, "")
	require.ErrorContains(t, err, `"error":"invalid_request"`)
	require.ErrorContains(t, err, "invalid tx_code")
	_, err = anonymous.ExchangePreAuthorizedCode(grant.PreAuthorizedCode, "WRONG0")
	require.ErrorContains(t, err, `"error":"invalid_grant"`)
	require.ErrorContains(t, err, "invalid tx_code")

	token, err := anonymous.ExchangePreAuthorizedCode(grant.PreAuthorizedCode, offerURI.TxCode)
	require.NoError(t, err)
	require.Empty(t, token.IdToken)
	require.NotEmpty(t, token.RefreshToken)
	require.Equal(t, []protocol.AuthorizationDetail{
		protocol.NewAuthorizationDetail(protocol.AuthorizationDetailTypeOpenIdCredential, "natural_person_sd", []string{"natural_person_sd_0000"}),
	}, token.AuthorizationDetails)

	_, holderKey, err := generator.NewSigningKey(jose.ES256, 0)
	require.NoError(t, err)
	nonce, err := oauth.FetchNonce()
	require.NoError(t, err)
	_, err = oauth.FetchCredential(token.AccessToken, "natural_person_sd_0000", buildTestKeyProof(t, holderKey, cfg.OidcClient, testIssuer, nonce))
	require.Error(t, err)
	nonce, err = oauth.FetchNonce()
	require.NoError(t, err)
	_, err = oauth.FetchCredential(token.AccessToken, "natural_person_jwt_0000", buildTestKeyProof(t, holderKey, "", testIssuer, nonce))
	require.Error(t, err)
	nonce, err = oauth.FetchNonce()
	require.NoError(t, err)
	vc, err := oauth.FetchCredential(token.AccessToken, "natural_person_sd_0000", buildTestKeyProof(t, holderKey, "", testIssuer, nonce))
	require.NoError(t, err)
	require.NotEmpty(t, vc)

	_, err = anonymous.ExchangePreAuthorizedCode(grant.PreAuthorizedCode, offerURI.TxCode)
	require.Error(t, err)
}

// TestPreAuthorizedCodeWithClient has max create a pre-authorized_code
// offer of TestEntityCredentialConfigurationId (entity claims accessor) for
// alice, without a tx_code, and redeems it as the registered client: the
// session is bound to the client, so the credential issues with a key proof
// naming it, and the minted token can read alice's entity metadata.
func TestPreAuthorizedCodeWithClient(t *testing.T) {
	cfg, err := co.GetAppConfig()
	require.NoError(t, err)
	oauth, err := NewOAuthClient()
	require.NoError(t, err)
	maxToken := loginAs(t, oauth, co.UserMax)

	offerURI, err := oauth.CreateCredentialOffer(maxToken.AccessToken, TestEntityCredentialConfigurationId, co.UserAlice, true, false)
	require.NoError(t, err)
	require.Empty(t, offerURI.TxCode)
	offer, err := oauth.FetchCredentialOffer(offerURI.Nonce)
	require.NoError(t, err)
	require.Nil(t, offer.Grants.PreAuthorizedCode.TxCode)

	token, err := oauth.ExchangePreAuthorizedCode(offer.Grants.PreAuthorizedCode.PreAuthorizedCode, "")
	require.NoError(t, err)

	_, holderKey, err := generator.NewSigningKey(jose.ES256, 0)
	require.NoError(t, err)
	nonce, err := oauth.FetchNonce()
	require.NoError(t, err)
	vc, err := oauth.FetchCredential(token.AccessToken, TestEntityCredentialConfigurationId+"_0000", buildTestKeyProof(t, holderKey, cfg.OidcClient, testIssuer, nonce))
	require.NoError(t, err)

	parts := strings.Split(vc, ".")
	require.Len(t, parts, 3)
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	var claims map[string]any
	require.NoError(t, json.Unmarshal(payload, &claims))
	subject := claims["vc"].(map[string]any)["credentialSubject"].(map[string]any)
	require.Equal(t, "Alice", subject["firstName"])
	require.Equal(t, "alice@email.com", subject["email"])
}

// TestRefreshAccessToken drives the refresh_token grant end to end over
// real HTTP: redeeming a valid refresh token returns a working new access
// token and a rotated refresh token carrying forward the same
// authorization_details, and the now-spent original refresh token can't be
// redeemed again.
func TestRefreshAccessToken(t *testing.T) {

	oauth, err := NewOAuthClient()
	require.NoError(t, err)
	oauth.WithScope("natural_person")

	code, err := oauth.Authorize(co.UserAlice, co.UserPassword)
	require.NoError(t, err)
	original, err := oauth.ExchangeCode(code)
	require.NoError(t, err)

	refreshed, err := oauth.RefreshToken(original.RefreshToken)
	require.NoError(t, err)
	require.NotEmpty(t, refreshed.AccessToken)
	require.NotEmpty(t, refreshed.RefreshToken)
	require.NotEqual(t, original.AccessToken, refreshed.AccessToken)
	require.NotEqual(t, original.RefreshToken, refreshed.RefreshToken)
	require.Equal(t, original.AuthorizationDetails, refreshed.AuthorizationDetails)

	_, err = oauth.UserInfo(refreshed.AccessToken)
	require.NoError(t, err)

	_, err = oauth.RefreshToken(original.RefreshToken)
	require.Error(t, err, "a redeemed refresh token must not be usable again")
}

// TestLogout exercises Logout end-to-end: revoking the session's
// underlying Vault token via Vault's own revoke-self endpoint, and
// removing the session so the access token itself stops working too.
func TestLogout(t *testing.T) {
	oauth, err := NewOAuthClient()
	require.NoError(t, err)

	code, err := oauth.Authorize(co.UserAlice, co.UserPassword)
	require.NoError(t, err)
	token, err := oauth.ExchangeCode(code)
	require.NoError(t, err)

	_, err = authServer.ReadSubjectsEntityClaims(token.AccessToken)
	require.NoError(t, err)

	require.NoError(t, authServer.Logout(token.AccessToken))

	_, err = authServer.ReadSubjectsEntityClaims(token.AccessToken)
	require.Error(t, err)
}

// TestSubjectClaims reads alice's claim values through each claims mapper
// type with her own Vault token — the kv mapper from her natural_person
// record, the entity mapper from her Identity entity — both carrying her
// id, names, and email.
func TestSubjectClaims(t *testing.T) {
	aliceToken, err := vault.UserpassLogin(co.UserAlice, co.UserPassword)
	require.NoError(t, err)
	session := NewSession(co.UserAlice, aliceToken, "client", "redirect", "", time.Minute)

	for _, mapper := range []co.ClaimsMapperConfig{
		{Type: co.ClaimsMapperKv, Path: "subjects/{subject}/natural_person"},
		{Type: co.ClaimsMapperEntity},
	} {
		t.Run(mapper.Type, func(t *testing.T) {
			claims, err := authServer.subjectClaims(session, co.CredentialConfig{Id: "natural_person_sd", ClaimsMapper: mapper})
			require.NoError(t, err)
			require.Equal(t, "Alice", claims["firstName"])
			require.Equal(t, "Wonderland", claims["familyName"])
			require.Equal(t, "alice@email.com", claims["email"])
			require.Equal(t, co.UserAlice, claims["id"])
		})
	}
}

// TestUserInfoClaims resolves an access token back to Alice's claims,
// sourced from her Vault Identity entity metadata, plus her username as
// sub, and as preferred_username only when the token's scope includes
// "profile".
func TestUserInfoClaims(t *testing.T) {
	for _, scope := range []string{"openid", "openid profile"} {
		t.Run(scope, func(t *testing.T) {
			client, err := NewOAuthClient()
			require.NoError(t, err)
			client.WithScope(scope)

			code, err := client.Authorize(co.UserAlice, co.UserPassword)
			require.NoError(t, err)
			token, err := client.ExchangeCode(code)
			require.NoError(t, err)

			claims, err := client.UserInfo(token.AccessToken)
			require.NoError(t, err)
			require.Equal(t, "Alice", claims["firstName"])
			require.Equal(t, "Wonderland", claims["familyName"])
			require.Equal(t, "alice@email.com", claims["email"])
			require.Equal(t, co.UserAlice, claims["sub"])
			if scope == "openid profile" {
				require.Equal(t, co.UserAlice, claims["preferred_username"])
			} else {
				require.NotContains(t, claims, "preferred_username")
			}
		})
	}
}

// TestEntityDataAccess resolves an oauth-proxy access token back to Alice's
// own Identity entity properties — reached here the same way pkg/vault's
// TestEntityDataAccess reaches it with a native Vault token, just
// translated through the proxy first.
func TestEntityDataAccess(t *testing.T) {
	oauth, err := NewOAuthClient()
	require.NoError(t, err)

	code, err := oauth.Authorize(co.UserAlice, co.UserPassword)
	require.NoError(t, err)
	token, err := oauth.ExchangeCode(code)
	require.NoError(t, err)

	entity, err := authServer.ReadSubjectsEntityClaims(token.AccessToken)
	require.NoError(t, err)
	require.Equal(t, co.UserAlice, entity.Name)
	require.Equal(t, "Alice", entity.Metadata["firstName"])
	require.Equal(t, "Wonderland", entity.Metadata["familyName"])
	require.Equal(t, "alice@email.com", entity.Metadata["email"])
}

// TestIssueCredential drives the Credential Endpoint end to end over real
// HTTP: login, token exchange, nonce, and credential request, then checks
// the returned SD-JWT VC verifies against /jwks.json, discloses exactly
// Alice's declared Vault KV claims (config/oid4vc-config.yml) with digests
// that match, and binds the holder key the request proved possession of.
// It also checks the jwt_vc_json sibling configuration (same declared
// claims) verifies against /jwks.json, carries them in credentialSubject,
// and binds the same holder key.
func TestIssueCredential(t *testing.T) {

	cfg, err := co.GetAppConfig()
	require.NoError(t, err)

	oauth, err := NewOAuthClient()
	require.NoError(t, err)
	oauth.WithScope("natural_person")

	code, err := oauth.Authorize(co.UserAlice, co.UserPassword)
	require.NoError(t, err)
	token, err := oauth.ExchangeCode(code)
	require.NoError(t, err)

	_, holderKey, err := generator.NewSigningKey(jose.ES256, 0)
	require.NoError(t, err)

	nonce, err := oauth.FetchNonce()
	require.NoError(t, err)
	proof := buildTestKeyProof(t, holderKey, cfg.OidcClient, testIssuer, nonce)

	sdJwt, err := oauth.FetchCredential(token.AccessToken, "natural_person_sd_0000", proof)
	require.NoError(t, err)

	parts := strings.Split(sdJwt, "~")
	require.Len(t, parts, 6, "signed JWT, 4 disclosures (id/email/firstName/familyName), trailing empty segment")
	require.Empty(t, parts[5])

	jwks, err := oauth.FetchJWKS()
	require.NoError(t, err)
	require.Len(t, jwks.Keys, 1)

	sig, err := jose.ParseSigned(parts[0], []jose.SignatureAlgorithm{jose.ES256})
	require.NoError(t, err)
	payload, err := sig.Verify(jwks.Keys[0].Key)
	require.NoError(t, err)

	var claims map[string]any
	require.NoError(t, json.Unmarshal(payload, &claims))
	require.Equal(t, "NaturalPerson", claims["vct"])
	require.Equal(t, testIssuer, claims["iss"])
	require.Equal(t, co.UserAlice, claims["sub"])

	cnf, ok := claims["cnf"].(map[string]any)
	require.True(t, ok)
	jwk, ok := cnf["jwk"].(map[string]any)
	require.True(t, ok)
	require.NotContains(t, jwk, "d", "cnf.jwk must carry the holder's public key only")

	wantClaims := map[string]string{"id": co.UserAlice, "email": "alice@email.com", "firstName": "Alice", "familyName": "Wonderland"}
	sdDigests, ok := claims["_sd"].([]any)
	require.True(t, ok)
	require.Len(t, sdDigests, len(wantClaims))

	for _, disclosure := range parts[1:5] {
		raw, err := base64.RawURLEncoding.DecodeString(disclosure)
		require.NoError(t, err)
		var arr []any
		require.NoError(t, json.Unmarshal(raw, &arr))
		require.Len(t, arr, 3)
		name, value := arr[1].(string), arr[2]
		require.Equal(t, wantClaims[name], value)
		require.Contains(t, sdDigests, digestDisclosure(disclosure))
	}

	// jwt_vc_json sibling configuration.
	nonce, err = oauth.FetchNonce()
	require.NoError(t, err)
	proof = buildTestKeyProof(t, holderKey, cfg.OidcClient, testIssuer, nonce)
	jwtVc, err := oauth.FetchCredential(token.AccessToken, "natural_person_jwt_0000", proof)
	require.NoError(t, err)

	jwtSig, err := jose.ParseSigned(jwtVc, []jose.SignatureAlgorithm{jose.ES256})
	require.NoError(t, err)
	jwtPayload, err := jwtSig.Verify(jwks.Keys[0].Key)
	require.NoError(t, err)

	var jwtClaims map[string]any
	require.NoError(t, json.Unmarshal(jwtPayload, &jwtClaims))
	require.Equal(t, testIssuer, jwtClaims["iss"])
	require.Equal(t, co.UserAlice, jwtClaims["sub"])
	require.NotNil(t, jwtClaims["nbf"])

	jwtCnf, ok := jwtClaims["cnf"].(map[string]any)
	require.True(t, ok)
	jwtJwk, ok := jwtCnf["jwk"].(map[string]any)
	require.True(t, ok)
	require.NotContains(t, jwtJwk, "d", "cnf.jwk must carry the holder's public key only")

	vc, ok := jwtClaims["vc"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, []any{"https://www.w3.org/2018/credentials/v1"}, vc["@context"])
	require.Equal(t, []any{"VerifiableCredential", "NaturalPerson"}, vc["type"])

	credentialSubject, ok := vc["credentialSubject"].(map[string]any)
	require.True(t, ok)
	for name, value := range wantClaims {
		require.Equal(t, value, credentialSubject[name])
	}
}

// TestIssueNonceAndVerifyKeyProof mints a c_nonce via IssueNonce, builds a
// holder's self-signed OID4VCI key-proof JWT around it the way
// pkg/holder's buildProofJWT does, and checks VerifyKeyProof accepts a
// valid proof, returns the embedded holder key, and consumes the nonce
// exactly once.
func TestIssueNonceAndVerifyKeyProof(t *testing.T) {

	cfg, err := co.GetAppConfig()
	require.NoError(t, err)

	holderPub, holderKey, err := generator.NewSigningKey(jose.ES256, 0)
	require.NoError(t, err)

	nonce, err := authServer.IssueNonce()
	require.NoError(t, err)

	proof := buildTestKeyProof(t, holderKey, cfg.OidcClient, testIssuer, nonce)

	verifiedKey, err := authServer.VerifyKeyProof(cfg.OidcClient, proof)
	require.NoError(t, err)
	require.Equal(t, holderPub, verifiedKey.Key)

	// the nonce is single-use: replaying the same proof fails
	_, err = authServer.VerifyKeyProof(cfg.OidcClient, proof)
	require.Error(t, err)
}

// TestVerifyKeyProofRejectsInvalidProofs checks VerifyKeyProof rejects a
// proof naming an unknown nonce, the wrong audience, or the wrong client.
func TestVerifyKeyProofRejectsInvalidProofs(t *testing.T) {

	cfg, err := co.GetAppConfig()
	require.NoError(t, err)

	_, holderKey, err := generator.NewSigningKey(jose.ES256, 0)
	require.NoError(t, err)

	proof := buildTestKeyProof(t, holderKey, cfg.OidcClient, testIssuer, "not-a-real-nonce")
	_, err = authServer.VerifyKeyProof(cfg.OidcClient, proof)
	require.Error(t, err)

	nonce, err := authServer.IssueNonce()
	require.NoError(t, err)
	proof = buildTestKeyProof(t, holderKey, cfg.OidcClient, "https://wrong-issuer.test", nonce)
	_, err = authServer.VerifyKeyProof(cfg.OidcClient, proof)
	require.Error(t, err)

	nonce, err = authServer.IssueNonce()
	require.NoError(t, err)
	proof = buildTestKeyProof(t, holderKey, "wrong-client", testIssuer, nonce)
	_, err = authServer.VerifyKeyProof(cfg.OidcClient, proof)
	require.Error(t, err)
}

// Private ---------------------------------------------------------------------------------------------------------------

// buildTestKeyProof builds a holder's self-signed OID4VCI key-proof JWT —
// the same shape pkg/holder's buildProofJWT produces — around holderKey,
// naming clientId as its issuer, audience as its audience, and nonce as
// its anti-replay nonce.
func buildTestKeyProof(t *testing.T, holderKey any, clientId, audience, nonce string) string {
	t.Helper()

	opts := (&jose.SignerOptions{EmbedJWK: true}).WithType(protocol.KeyProofType)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: holderKey}, opts)
	require.NoError(t, err)

	claims := protocol.NewKeyProofClaims(clientId, audience, nonce)
	proof, err := jwt.Signed(signer).Claims(claims).Serialize()
	require.NoError(t, err)
	return proof
}

// digestDisclosure returns encoded's SD-JWT digest — base64url(sha256(ASCII(encoded)))
// — for comparing a disclosure segment against a signed JWT's "_sd" claim.
func digestDisclosure(encoded string) string {
	sum := sha256.Sum256([]byte(encoded))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// loginAs drives the Authorization Code flow for username through oauth
// and returns the resulting tokens.
func loginAs(t *testing.T, oauth *OAuthClient, username string) *protocol.TokenResponse {
	code, err := oauth.Authorize(username, co.UserPassword)
	require.NoError(t, err)
	token, err := oauth.ExchangeCode(code)
	require.NoError(t, err)
	return token
}
