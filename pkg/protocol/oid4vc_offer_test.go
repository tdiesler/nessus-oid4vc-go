package protocol

import (
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestCreateCredentialOfferRequest confirms pre_authorized is always
// rendered, tx_code and type only when set, and that the rendered query
// parses back into the request it came from.
func TestCreateCredentialOfferRequest(t *testing.T) {
	minimal := NewCreateCredentialOfferRequest("natural_person", "alice")
	require.Equal(t, url.Values{
		"credential_configuration_id": {"natural_person"},
		"target_user":                 {"alice"},
		"pre_authorized":              {"false"},
	}, minimal.ToValues())
	require.Equal(t, minimal, ParseCreateCredentialOfferRequest(minimal.ToValues()))

	full := NewCreateCredentialOfferRequest("natural_person", "alice").
		WithPreAuthorized(true).
		WithTxCode(true).
		WithType(OfferResponseUri)
	require.Equal(t, url.Values{
		"credential_configuration_id": {"natural_person"},
		"target_user":                 {"alice"},
		"pre_authorized":              {"true"},
		"tx_code":                     {"true"},
		"type":                        {OfferResponseUri},
	}, full.ToValues())
	require.Equal(t, full, ParseCreateCredentialOfferRequest(full.ToValues()))
}
