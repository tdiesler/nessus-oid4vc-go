package oid4vci

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"image/png"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jose-util/generator"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/jackc/pgx/v5"
	"github.com/makiuchi-d/gozxing"
	zxingqr "github.com/makiuchi-d/gozxing/qrcode"
	"github.com/stretchr/testify/require"
	co "github.com/tdiesler/nessus-oid4vc-go/pkg/common"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/protocol"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/vault"
)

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

// TestCreateCredentialOfferQrCode has offers created with QR code response
// types: uri_qr answers with the offer JSON plus a PNG data URI, at the
// default size, and qr with just the PNG, at the smaller of the requested
// width and height — both encoding the offer link. A size out of range, or
// not a number, and an unknown response type are refused without creating
// an offer.
func TestCreateCredentialOfferQrCode(t *testing.T) {
	maxVaultToken, err := vault.UserpassLogin(co.UserMax, co.UserPassword)
	require.NoError(t, err)
	createOffer := func(offerRequest *protocol.CreateCredentialOfferRequest) *http.Response {
		req, err := http.NewRequest(http.MethodGet, authServer.BaseURL+"/protocol/oid4vc/create-credential-offer?"+offerRequest.ToValues().Encode(), nil)
		require.NoError(t, err)
		req.Header.Set(co.VaultTokenHeader, maxVaultToken.Token)
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		t.Cleanup(func() { _ = resp.Body.Close() })
		return resp
	}
	offerRequest := func() *protocol.CreateCredentialOfferRequest {
		return protocol.NewCreateCredentialOfferRequest("natural_person_jwt", co.UserAlice).WithPreAuthorized(true)
	}

	// uri_qr: the offer JSON with a PNG data URI
	resp := createOffer(offerRequest().WithType(protocol.OfferResponseUriQr))
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var offer protocol.CredentialOfferURI
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&offer))
	encoded, ok := strings.CutPrefix(offer.QrCode, "data:image/png;base64,")
	require.True(t, ok, offer.QrCode)
	data, err := base64.StdEncoding.DecodeString(encoded)
	require.NoError(t, err)
	text, size := decodeQrCode(t, data)
	require.Equal(t, offer.OfferLink(), text)
	require.Equal(t, protocol.OfferQrDefaultSize, size)

	// qr: just the PNG
	resp = createOffer(offerRequest().WithType(protocol.OfferResponseQr).WithQrSize(300, 250))
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "image/png", resp.Header.Get("Content-Type"))
	data, err = io.ReadAll(resp.Body)
	require.NoError(t, err)
	text, size = decodeQrCode(t, data)
	require.Equal(t, 250, size)
	link, err := protocol.ParseCredentialOfferLink(text)
	require.NoError(t, err)
	require.Equal(t, authServer.Issuer+"/credential-offer", link.Issuer)
	oauth, err := NewOAuthClient()
	require.NoError(t, err)
	_, err = oauth.FetchCredentialOffer(link.Nonce)
	require.NoError(t, err)

	// Rejections
	for _, c := range []struct {
		name         string
		offerRequest *protocol.CreateCredentialOfferRequest
	}{
		{name: "too wide", offerRequest: offerRequest().WithType(protocol.OfferResponseQr).WithQrSize(protocol.OfferQrMaxSize+1, 200)},
		{name: "no height", offerRequest: offerRequest().WithType(protocol.OfferResponseUriQr).WithQrSize(200, -1)},
		{name: "unknown type", offerRequest: offerRequest().WithType("png")},
	} {
		t.Run(c.name, func(t *testing.T) {
			resp := createOffer(c.offerRequest)
			require.Equal(t, http.StatusBadRequest, resp.StatusCode)
			var errResp protocol.ErrorResponse
			require.NoError(t, json.NewDecoder(resp.Body).Decode(&errResp))
			require.Equal(t, protocol.ErrorInvalidRequest, errResp.Code)
		})
	}
	values := offerRequest().WithType(protocol.OfferResponseQr).ToValues()
	values.Set("width", "wide")
	req, err := http.NewRequest(http.MethodGet, authServer.BaseURL+"/protocol/oid4vc/create-credential-offer?"+values.Encode(), nil)
	require.NoError(t, err)
	req.Header.Set(co.VaultTokenHeader, maxVaultToken.Token)
	notANumber, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = notANumber.Body.Close() }()
	require.Equal(t, http.StatusBadRequest, notANumber.StatusCode)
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

// TestCreateCredentialOfferWithVaultToken has offers created with a
// caller's own Vault token instead of an access token, as a backend
// service would: max's token creates an authorization_code offer and a
// pre-authorized one, which redeems; alice's token, lacking the
// permission, and a token that isn't one are refused.
func TestCreateCredentialOfferWithVaultToken(t *testing.T) {
	oauth, err := NewOAuthClient()
	require.NoError(t, err)
	maxVaultToken, err := vault.UserpassLogin(co.UserMax, co.UserPassword)
	require.NoError(t, err)

	// An authorization_code offer
	offerURI, err := oauth.CreateCredentialOfferWithVaultToken(maxVaultToken.Token, "natural_person_jwt", co.UserAlice, false, false)
	require.NoError(t, err)
	offer, err := oauth.FetchCredentialOffer(offerURI.Nonce)
	require.NoError(t, err)
	require.NotNil(t, offer.Grants.AuthorizationCode)

	// A pre-authorized offer, which redeems
	offerURI, err = oauth.CreateCredentialOfferWithVaultToken(maxVaultToken.Token, "natural_person_sd", co.UserAlice, true, false)
	require.NoError(t, err)
	offer, err = oauth.FetchCredentialOffer(offerURI.Nonce)
	require.NoError(t, err)
	_, err = oauth.ExchangePreAuthorizedCode(offer.Grants.PreAuthorizedCode.PreAuthorizedCode, "")
	require.NoError(t, err)

	// Refusals
	aliceVaultToken, err := vault.UserpassLogin(co.UserAlice, co.UserPassword)
	require.NoError(t, err)
	_, err = oauth.CreateCredentialOfferWithVaultToken(aliceVaultToken.Token, "natural_person_jwt", co.UserAlice, false, false)
	require.ErrorContains(t, err, protocol.ErrorInsufficientScope)
	_, err = oauth.CreateCredentialOfferWithVaultToken("not-a-vault-token", "natural_person_jwt", co.UserAlice, false, false)
	require.ErrorContains(t, err, protocol.ErrorInvalidToken)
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

// TestOfferRequiredNotGrantedByScope logs alice in with every scope that
// could plausibly name an offer-required credential configuration, and
// confirms the token grants none of them: the Credential Endpoint refuses
// their credential_identifiers with unknown_credential_identifier, so they
// issue only through a credential offer.
func TestOfferRequiredNotGrantedByScope(t *testing.T) {

	// Collect the offer-required configurations and scopes that might name them
	cfg, err := co.GetAppConfig()
	require.NoError(t, err)
	var offerRequired []string
	scopes := []string{"natural_person"}
	for _, cc := range cfg.CredentialConfigurations {
		if cc.OfferRequired {
			offerRequired = append(offerRequired, cc.Id)
			scopes = append(scopes, cc.Id, strings.TrimSuffix(strings.TrimSuffix(cc.Id, "_sd"), "_jwt"))
		}
	}
	require.NotEmpty(t, offerRequired)

	// Log in with all of them
	oauth, err := NewOAuthClient()
	require.NoError(t, err)
	oauth.WithScope(strings.Join(scopes, " "))
	token := loginAs(t, oauth, co.UserAlice)
	require.NotEmpty(t, token.AuthorizationDetails)
	for _, detail := range token.AuthorizationDetails {
		require.NotContains(t, offerRequired, detail.CredentialConfigurationId)
	}

	// The Credential Endpoint refuses each one
	for _, id := range offerRequired {
		_, err := authServer.AuthorizedCredentialConfigurationId(token.AccessToken, id+"_0000")
		var errResp *protocol.ErrorResponse
		require.ErrorAs(t, err, &errResp)
		require.Equal(t, protocol.ErrorUnknownCredentialIdentifier, errResp.Code)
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
// naming it, and carries the snapshot of alice's entity metadata max's
// token read.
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

// TestPreAuthorizedOfferRequiresReadAccess confirms an offer creator who
// may create offers but can't read the offered claims — a member of the
// issuers group only — can't create a pre-authorized offer of them, for
// the kv and the entity claims accessor, while an authorization_code offer
// of the same configuration succeeds.
func TestPreAuthorizedOfferRequiresReadAccess(t *testing.T) {
	oauth, err := NewOAuthClient()
	require.NoError(t, err)
	outsider := newTestIssuerUser(t, "issuers")
	outsiderToken := loginAs(t, oauth, outsider)

	for _, credConfigId := range []string{"natural_person_sd", TestEntityCredentialConfigurationId} {
		_, err = oauth.CreateCredentialOffer(outsiderToken.AccessToken, credConfigId, co.UserAlice, true, false)
		require.ErrorContains(t, err, protocol.ErrorInsufficientScope, credConfigId)
		require.ErrorContains(t, err, "not permitted to read the offered claims", credConfigId)

		_, err = oauth.CreateCredentialOffer(outsiderToken.AccessToken, credConfigId, co.UserAlice, false, false)
		require.NoError(t, err, credConfigId)
	}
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

// TestIssueBoardingPass drives a pre-authorized boarding pass offer whose
// claims live in the check-in database: max, a check-in staff member,
// records alice's boarding pass with desk credentials from Vault and
// creates a pre-authorized offer with a tx_code, which snapshots the row
// with his token; alice's wallet redeems it anonymously and the issued
// credential carries the row's values. The issuer revokes the desk
// credentials it read the row with, and an offer creator outside
// check-in staff can't create the offer. Depends on vault-setup's check-in
// onboarding.
func TestIssueBoardingPass(t *testing.T) {
	cfg, err := co.GetAppConfig()
	require.NoError(t, err)
	config, ok := cfg.CredentialConfigurationById(TestDatabaseCredentialConfigurationId)
	require.True(t, ok)

	wantClaims := map[string]any{
		"boardingRef":       "BRD-TEST01",
		"passengerName":     "Alice Wonderland",
		"flightNumber":      "BA123",
		"seat":              "12A",
		"boardingGroup":     "2",
		"gate":              "B7",
		"departureDateTime": "2026-12-24T08:30:00Z",
	}

	// Record alice's boarding pass as max
	maxVaultToken, err := vault.UserpassLogin(co.UserMax, co.UserPassword)
	require.NoError(t, err)
	execAsDesk(t, maxVaultToken, cfg.Databases[config.ClaimsMapper.Database], `INSERT INTO boarding_passes
		(passenger, boarding_ref, passenger_name, flight_number, seat, boarding_group, gate, departure_date_time)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		ON CONFLICT (passenger) DO UPDATE SET boarding_ref = $2, passenger_name = $3, flight_number = $4,
			seat = $5, boarding_group = $6, gate = $7, departure_date_time = $8`,
		co.UserAlice, wantClaims["boardingRef"], wantClaims["passengerName"], wantClaims["flightNumber"],
		wantClaims["seat"], wantClaims["boardingGroup"], wantClaims["gate"], wantClaims["departureDateTime"])
	t.Cleanup(func() {
		execAsDesk(t, maxVaultToken, cfg.Databases[config.ClaimsMapper.Database], `DELETE FROM boarding_passes WHERE passenger = $1`, co.UserAlice)
	})
	leasesBefore := deskLeases(t)

	// Create the pre-authorized offer as max
	oauth, err := NewOAuthClient()
	require.NoError(t, err)
	maxToken := loginAs(t, oauth, co.UserMax)
	offerURI, err := oauth.CreateCredentialOffer(maxToken.AccessToken, TestDatabaseCredentialConfigurationId, co.UserAlice, true, true)
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		for _, lease := range deskLeases(t) {
			if !slices.Contains(leasesBefore, lease) {
				return false
			}
		}
		return true
	}, 5*time.Second, 100*time.Millisecond, "the issuer revokes the desk credentials it read the row with")
	offer, err := oauth.FetchCredentialOffer(offerURI.Nonce)
	require.NoError(t, err)

	// Redeem it anonymously and fetch the credential
	anonymous, err := NewOAuthClient()
	require.NoError(t, err)
	anonymous.WithClientId("")
	token, err := anonymous.ExchangePreAuthorizedCode(offer.Grants.PreAuthorizedCode.PreAuthorizedCode, offerURI.TxCode)
	require.NoError(t, err)
	_, holderKey, err := generator.NewSigningKey(jose.ES256, 0)
	require.NoError(t, err)
	nonce, err := oauth.FetchNonce()
	require.NoError(t, err)
	vc, err := oauth.FetchCredential(token.AccessToken, TestDatabaseCredentialConfigurationId+"_0000", buildTestKeyProof(t, holderKey, "", testIssuer, nonce))
	require.NoError(t, err)
	require.Equal(t, wantClaims, credentialClaims(t, vc))

	// An offer creator outside check-in staff can't read the row
	outsider := newTestIssuerUser(t, "issuers")
	outsiderToken := loginAs(t, oauth, outsider)
	_, err = oauth.CreateCredentialOffer(outsiderToken.AccessToken, TestDatabaseCredentialConfigurationId, co.UserAlice, true, true)
	require.ErrorContains(t, err, protocol.ErrorInsufficientScope)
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

// credentialClaims returns vc's subject claims, without verifying its
// signature: a jwt_vc_json credential's credentialSubject.
func credentialClaims(t *testing.T, vc string) map[string]any {
	t.Helper()
	segments := strings.Split(vc, ".")
	require.Len(t, segments, 3)
	payload, err := base64.RawURLEncoding.DecodeString(segments[1])
	require.NoError(t, err)
	var claims map[string]any
	require.NoError(t, json.Unmarshal(payload, &claims))
	return claims["vc"].(map[string]any)["credentialSubject"].(map[string]any)
}

// decodeQrCode decodes the text the QR code PNG data encodes, and returns
// it with the image's width, which must equal its height.
func decodeQrCode(t *testing.T, data []byte) (string, int) {
	t.Helper()
	img, err := png.Decode(bytes.NewReader(data))
	require.NoError(t, err)
	bounds := img.Bounds()
	require.Equal(t, bounds.Dx(), bounds.Dy())
	bitmap, err := gozxing.NewBinaryBitmapFromImage(img)
	require.NoError(t, err)
	result, err := zxingqr.NewQRCodeReader().Decode(bitmap, nil)
	require.NoError(t, err)
	return result.GetText(), bounds.Dx()
}

// deskLeases returns the ids of the outstanding check-in desk credential
// leases, listed with the root token.
func deskLeases(t *testing.T) []string {
	t.Helper()
	root, err := vault.RootClient()
	require.NoError(t, err)
	secret, err := root.Logical().List("sys/leases/lookup/database/creds/checkin-desk")
	require.NoError(t, err)
	if secret == nil {
		return nil
	}
	var ids []string
	keys, _ := secret.Data["keys"].([]any)
	for _, k := range keys {
		ids = append(ids, k.(string))
	}
	return ids
}

// digestDisclosure returns encoded's SD-JWT digest — base64url(sha256(ASCII(encoded)))
// — for comparing a disclosure segment against a signed JWT's "_sd" claim.
func digestDisclosure(encoded string) string {
	sum := sha256.Sum256([]byte(encoded))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// execAsDesk runs sql with args against the check-in database at dbUrl,
// with desk credentials obtained with vaultToken, and revokes them again.
func execAsDesk(t *testing.T, vaultToken *vault.AccessToken, dbUrl, sql string, args ...any) {
	t.Helper()
	databases := vault.NewDatabaseAccessor()
	credentials, err := databases.Credentials(vaultToken, "checkin-desk")
	require.NoError(t, err)
	defer func() { require.NoError(t, databases.RevokeLease(vaultToken, credentials.LeaseId)) }()

	connConfig, err := pgx.ParseConfig(dbUrl)
	require.NoError(t, err)
	connConfig.User = credentials.Username
	connConfig.Password = credentials.Password
	conn, err := pgx.ConnectConfig(context.Background(), connConfig)
	require.NoError(t, err)
	defer func() { _ = conn.Close(context.Background()) }()
	_, err = conn.Exec(context.Background(), sql, args...)
	require.NoError(t, err)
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

// newTestIssuerUser creates, with the root token, a userpass user with the
// standard test password whose entity is a member of group, named after
// t, and removes them again on cleanup. Returns the username.
func newTestIssuerUser(t *testing.T, group string) string {
	t.Helper()
	root, err := vault.RootClient()
	require.NoError(t, err)
	username := strings.ToLower(strings.ReplaceAll(t.Name(), "/", "-"))
	_, err = root.Logical().Write("auth/userpass/users/"+username, map[string]any{"password": co.UserPassword})
	require.NoError(t, err)
	entity, err := root.Logical().Write("identity/entity", map[string]any{"name": username})
	require.NoError(t, err)
	entityId := entity.Data["id"].(string)
	auths, err := root.Sys().ListAuth()
	require.NoError(t, err)
	_, err = root.Logical().Write("identity/entity-alias", map[string]any{
		"name": username, "canonical_id": entityId, "mount_accessor": auths["userpass/"].Accessor,
	})
	require.NoError(t, err)
	groupSecret, err := root.Logical().Read("identity/group/name/" + group)
	require.NoError(t, err)
	members, _ := groupSecret.Data["member_entity_ids"].([]any)
	_, err = root.Logical().Write("identity/group/name/"+group, map[string]any{"member_entity_ids": append(members, entityId)})
	require.NoError(t, err)

	t.Cleanup(func() {
		groupSecret, _ := root.Logical().Read("identity/group/name/" + group)
		if groupSecret != nil {
			var remaining []any
			members, _ := groupSecret.Data["member_entity_ids"].([]any)
			for _, m := range members {
				if m != entityId {
					remaining = append(remaining, m)
				}
			}
			_, _ = root.Logical().Write("identity/group/name/"+group, map[string]any{"member_entity_ids": remaining})
		}
		_, _ = root.Logical().Delete("identity/entity/id/" + entityId)
		_, _ = root.Logical().Delete("auth/userpass/users/" + username)
	})
	return username
}
