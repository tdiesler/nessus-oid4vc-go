package protocol

import (
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestCreateCredentialOfferRequest confirms pre_authorized is always
// rendered, tx_code, type, width, and height only when set, and that the
// rendered query parses back into the request it came from — an absent
// width or height as the default QR code size, one that isn't a number as
// zero.
func TestCreateCredentialOfferRequest(t *testing.T) {
	minimal := NewCreateCredentialOfferRequest("natural_person", "alice")
	require.Equal(t, url.Values{
		"credential_configuration_id": {"natural_person"},
		"target_user":                 {"alice"},
		"pre_authorized":              {"false"},
	}, minimal.ToValues())
	require.Equal(t, minimal.WithQrSize(OfferQrDefaultSize, OfferQrDefaultSize), ParseCreateCredentialOfferRequest(minimal.ToValues()))

	full := NewCreateCredentialOfferRequest("natural_person", "alice").
		WithPreAuthorized(true).
		WithTxCode(true).
		WithType(OfferResponseUriQr).
		WithQrSize(300, 400)
	require.Equal(t, url.Values{
		"credential_configuration_id": {"natural_person"},
		"target_user":                 {"alice"},
		"pre_authorized":              {"true"},
		"tx_code":                     {"true"},
		"type":                        {OfferResponseUriQr},
		"width":                       {"300"},
		"height":                      {"400"},
	}, full.ToValues())
	require.Equal(t, full, ParseCreateCredentialOfferRequest(full.ToValues()))

	invalid := ParseCreateCredentialOfferRequest(url.Values{"width": {"wide"}})
	require.Equal(t, 0, invalid.Width)
	require.Equal(t, OfferQrDefaultSize, invalid.Height)
}
