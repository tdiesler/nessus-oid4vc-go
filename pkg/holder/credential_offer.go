package holder

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	co "github.com/tdiesler/nessus-oid4vc-go/pkg/common"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/protocol"
)

// Functions ---------------------------------------------------------------------------------------------------------

// createCredentialOffer asks createOfferEndpoint (Keycloak's
// create-credential-offer) to create an offer for
// credentialConfigurationId bound to targetUser, authenticating with
// accessToken, and decodes its responseType-shaped response. With preAuth
// set, the offer carries a pre-authorized_code grant, otherwise an
// authorization_code grant. With txCode set, the issuer also generates a
// tx_code for the offer.
func createCredentialOffer(createOfferEndpoint, accessToken, credentialConfigurationId, targetUser string, preAuth, txCode bool, responseType string) (*protocol.CredentialOfferURI, error) {
	req := co.NewHttpGetRequest(createOfferEndpoint).
		WithParam("credential_configuration_id", credentialConfigurationId).
		WithParam("target_user", targetUser).
		WithParam("pre_authorized", strconv.FormatBool(preAuth)).
		WithParam("type", responseType)
	if txCode {
		req.WithParam("tx_code", "true")
	}
	req.WithBearerAuth(accessToken)

	body, err := req.FetchBytes(http.DefaultClient)
	if err != nil {
		return nil, fmt.Errorf("create credential offer: %w", err)
	}

	offer, err := decodeCredentialOffer(body, responseType)
	if err != nil {
		return nil, fmt.Errorf("create credential offer: %w", err)
	}
	return offer, nil
}

// decodeCredentialOffer decodes a create-credential-offer response body of
// responseType: a bare PNG for OfferResponseQr, otherwise JSON naming the
// offer by reference — carrying a base64 PNG data URI too for
// OfferResponseUriQr.
func decodeCredentialOffer(body []byte, responseType string) (*protocol.CredentialOfferURI, error) {
	if responseType == protocol.OfferResponseQr {
		if len(body) == 0 {
			return nil, fmt.Errorf("empty QR code response")
		}
		offer := protocol.NewCredentialOfferURI("", "")
		offer.QrPng = body
		return offer, nil
	}

	var offer protocol.CredentialOfferURI
	if err := json.Unmarshal(body, &offer); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	if offer.Issuer == "" || offer.Nonce == "" {
		return nil, fmt.Errorf("response lacks issuer or nonce")
	}

	if responseType == protocol.OfferResponseUriQr {
		_, encoded, ok := strings.Cut(offer.QrCode, ";base64,")
		if !ok {
			return nil, fmt.Errorf("response lacks a base64 QR code")
		}
		png, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			return nil, fmt.Errorf("decode QR code: %w", err)
		}
		offer.QrPng = png
	}
	return &offer, nil
}

// fetchCredentialOffer fetches the Credential Offer referenced by
// credentialOfferUri (OID4VCI §4.1.3): an unauthenticated GET.
func fetchCredentialOffer(credentialOfferUri string) (*protocol.CredentialOffer, error) {
	req := co.NewHttpGetRequest(credentialOfferUri)
	offer, err := req.Fetch[protocol.CredentialOffer](http.DefaultClient)
	if err != nil {
		return nil, fmt.Errorf("fetch credential offer: %w", err)
	}
	return &offer, nil
}
