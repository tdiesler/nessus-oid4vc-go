package protocol

import (
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestErrorResponse confirms an ErrorResponse renders as its code and
// description, marshals as error/error_description — omitting an empty
// description — and is found through error wrapping.
func TestErrorResponse(t *testing.T) {
	errResp := NewErrorResponse(ErrorInvalidGrant, "invalid tx_code")
	require.EqualError(t, errResp, "invalid_grant: invalid tx_code")
	require.Equal(t, map[string]any{"error": "invalid_grant", "error_description": "invalid tx_code"}, marshalToMap(t, errResp))

	bare := NewErrorResponse(ErrorInvalidToken, "")
	require.EqualError(t, bare, "invalid_token")
	require.Equal(t, map[string]any{"error": "invalid_token"}, marshalToMap(t, bare))

	var found *ErrorResponse
	require.True(t, errors.As(fmt.Errorf("verify key proof: %w", errResp), &found))
	require.Equal(t, errResp, found)
}
