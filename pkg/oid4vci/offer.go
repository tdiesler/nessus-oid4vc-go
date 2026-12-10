package oid4vci

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"time"

	"github.com/skip2/go-qrcode"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/protocol"
)

// offerLookupKeySeparator separates a lookup key's secret part from the
// offer id it embeds; base64url secrets never contain it.
const offerLookupKeySeparator = ":"

// txCodeLength is the length of a generated transaction code.
const txCodeLength = 6

// OfferState ==============================================================================================================

// OfferState is this issuer's state for one credential offer it created:
// the Credential Offer (OID4VCI §4.1.1) itself, the user it targets, the
// user who created it, and the lookup keys a wallet presents for it — its
// Nonce, the last path segment of its credential_offer_uri (OID4VCI
// §4.1.3), and, for an authorization_code grant, its IssuerState (OID4VCI
// §5.1.3), published only with that grant. Both keys embed OfferId behind
// a random secret, so the offer is found directly while the key stays
// unguessable. TxCode is the
// transaction code a pre-authorized_code grant requires, if any.
type OfferState struct {
	OfferId              string
	Nonce                string
	IssuerState          string
	CredentialOffer      protocol.CredentialOffer
	TargetUser           string
	OriginatingUser      string
	TxCode               string
	AuthorizationDetails []protocol.AuthorizationDetail
	CreatedAt            time.Time
	ExpiresAt            time.Time
}

// NewOfferState constructs an OfferState offering credentialConfigurationIds
// from credentialIssuer to targetUser, created by originatingUser and
// expiring after ttl, with a fresh OfferId and lookup keys and no grant
// yet.
func NewOfferState(credentialIssuer string, credentialConfigurationIds []string, targetUser, originatingUser string, ttl time.Duration) (*OfferState, error) {
	if len(credentialConfigurationIds) == 0 {
		return nil, fmt.Errorf("a credential offer requires a credential configuration id")
	}
	if targetUser == "" {
		return nil, fmt.Errorf("a credential offer requires a target user")
	}

	offerId, err := randomToken()
	if err != nil {
		return nil, err
	}
	nonce, err := newOfferLookupKey(offerId)
	if err != nil {
		return nil, err
	}
	issuerState, err := newOfferLookupKey(offerId)
	if err != nil {
		return nil, err
	}

	now := time.Now()
	return &OfferState{
		OfferId:         offerId,
		Nonce:           nonce,
		IssuerState:     issuerState,
		CredentialOffer: protocol.NewCredentialOffer(credentialIssuer, credentialConfigurationIds, protocol.NewCredentialOfferGrants(nil, nil)),
		TargetUser:      targetUser,
		OriginatingUser: originatingUser,
		CreatedAt:       now,
		ExpiresAt:       now.Add(ttl),
	}, nil
}

// WithAuthorizationCodeGrant adds an authorization_code grant carrying
// o's IssuerState to o's Credential Offer. Returns o.
func (o *OfferState) WithAuthorizationCodeGrant() *OfferState {
	o.CredentialOffer.Grants.AuthorizationCode = protocol.NewAuthorizationCodeGrant(o.IssuerState)
	return o
}

// WithAuthorizationDetails sets the authorization_details a token redeemed
// for o is granted. Returns o.
func (o *OfferState) WithAuthorizationDetails(details []protocol.AuthorizationDetail) *OfferState {
	o.AuthorizationDetails = details
	return o
}

// WithPreAuthorizedCodeGrant adds a pre-authorized_code grant carrying code
// to o's Credential Offer, requiring txCode, when non-empty, at the token
// endpoint. Returns o.
func (o *OfferState) WithPreAuthorizedCodeGrant(code, txCode string) *OfferState {
	var txCodeDescription *protocol.TxCode
	if txCode != "" {
		txCodeDescription = protocol.NewTxCode("text", len(txCode))
	}

	o.TxCode = txCode
	o.CredentialOffer.Grants.PreAuthorizedCode = protocol.NewPreAuthorizedCodeGrant(code, txCodeDescription)
	return o
}

// Expired reports whether o is past its ExpiresAt.
func (o *OfferState) Expired() bool {
	return time.Now().After(o.ExpiresAt)
}

// OfferStore ==============================================================================================================

// OfferStore holds this issuer's outstanding credential offers in memory,
// keyed by OfferId and findable by the lookup keys a wallet presents:
// Nonce, IssuerState, or a pre-authorized code, indexed by its SHA-256
// hash. Expired offers are dropped on lookup. Purely in-process —
// restarting the service invalidates every outstanding offer, as it does
// every session.
type OfferStore struct {
	mu         sync.Mutex
	offers     map[string]*OfferState
	codeHashes map[string]string
}

// NewOfferStore constructs an empty OfferStore.
func NewOfferStore() *OfferStore {
	return &OfferStore{
		offers:     map[string]*OfferState{},
		codeHashes: map[string]string{},
	}
}

// ByIssuerState returns the offer with an authorization_code grant whose
// IssuerState is issuerState.
func (s *OfferStore) ByIssuerState(issuerState string) (*OfferState, error) {
	return s.byLookupKey(issuerState, func(o *OfferState) string {
		if o.CredentialOffer.Grants.AuthorizationCode == nil {
			return ""
		}
		return o.IssuerState
	})
}

// ByNonce returns the offer whose Nonce is nonce.
func (s *OfferStore) ByNonce(nonce string) (*OfferState, error) {
	return s.byLookupKey(nonce, func(o *OfferState) string { return o.Nonce })
}

// ByPreAuthorizedCode returns the offer whose pre-authorized_code grant
// carries code.
func (s *OfferStore) ByPreAuthorizedCode(code string) (*OfferState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	offerId, ok := s.codeHashes[preAuthorizedCodeHash(code)]
	if !ok {
		return nil, fmt.Errorf("unknown or expired pre-authorized code")
	}
	return s.liveOffer(offerId)
}

// Put stores offer, indexing its pre-authorized code, if any.
func (s *OfferStore) Put(offer *OfferState) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.offers[offer.OfferId] = offer
	if grant := offer.CredentialOffer.Grants.PreAuthorizedCode; grant != nil {
		s.codeHashes[preAuthorizedCodeHash(grant.PreAuthorizedCode)] = offer.OfferId
	}
}

// Remove deletes the offer with offerId, along with its pre-authorized
// code index entry.
func (s *OfferStore) Remove(offerId string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.remove(offerId)
}

// Take returns the offer with offerId and removes it — a credential offer
// is redeemed at most once.
func (s *OfferStore) Take(offerId string) (*OfferState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	offer, err := s.liveOffer(offerId)
	if err != nil {
		return nil, err
	}
	s.remove(offerId)
	return offer, nil
}

// Private -------------------------------------------------------------------------------------------------------------

// byLookupKey returns the offer embedded in key whose lookup key, as
// keyOf returns it, equals key — compared in constant time.
func (s *OfferStore) byLookupKey(key string, keyOf func(*OfferState) string) (*OfferState, error) {
	_, offerId, ok := strings.Cut(key, offerLookupKeySeparator)
	if !ok {
		return nil, fmt.Errorf("unknown or expired credential offer")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	offer, err := s.liveOffer(offerId)
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare([]byte(keyOf(offer)), []byte(key)) != 1 {
		return nil, fmt.Errorf("unknown or expired credential offer")
	}
	return offer, nil
}

// liveOffer returns the offer with offerId, removing it instead if it has
// expired. The caller must hold s.mu.
func (s *OfferStore) liveOffer(offerId string) (*OfferState, error) {
	offer, ok := s.offers[offerId]
	if !ok {
		return nil, fmt.Errorf("unknown or expired credential offer")
	}
	if offer.Expired() {
		s.remove(offerId)
		return nil, fmt.Errorf("unknown or expired credential offer")
	}
	return offer, nil
}

// remove deletes the offer with offerId and its pre-authorized code index
// entry. The caller must hold s.mu.
func (s *OfferStore) remove(offerId string) {
	offer, ok := s.offers[offerId]
	if !ok {
		return
	}
	if grant := offer.CredentialOffer.Grants.PreAuthorizedCode; grant != nil {
		delete(s.codeHashes, preAuthorizedCodeHash(grant.PreAuthorizedCode))
	}
	delete(s.offers, offerId)
}

// Functions -----------------------------------------------------------------------------------------------------------

// newOfferLookupKey returns a fresh lookup key for offerId: a random secret
// followed by offerId.
func newOfferLookupKey(offerId string) (string, error) {
	secret, err := randomToken()
	if err != nil {
		return "", err
	}
	return secret + offerLookupKeySeparator + offerId, nil
}

// newTxCode returns a fresh transaction code (OID4VCI §4.1.1): txCodeLength
// random characters from Crockford's base32 alphabet, which leaves out the
// look-alikes I, L, O, and U.
func newTxCode() (string, error) {
	const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

	code := make([]byte, txCodeLength)
	for i := range code {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
		if err != nil {
			return "", fmt.Errorf("generate tx_code: %w", err)
		}
		code[i] = alphabet[n.Int64()]
	}
	return string(code), nil
}

// offerQrPng renders link — a credential offer link — as a QR code PNG
// with error correction level L and the standard quiet zone, size pixels
// wide and high, or larger when the code doesn't fit in size.
func offerQrPng(link string, size int) ([]byte, error) {
	code, err := qrcode.New(link, qrcode.Low)
	if err != nil {
		return nil, fmt.Errorf("encode offer QR code: %w", err)
	}
	return code.PNG(size)
}

// preAuthorizedCodeHash returns code's hex-encoded SHA-256 hash, the
// OfferStore's index key for it.
func preAuthorizedCodeHash(code string) string {
	sum := sha256.Sum256([]byte(code))
	return hex.EncodeToString(sum[:])
}

// validateOfferResponse checks req asks for a supported response type —
// none, OfferResponseUri, OfferResponseUriQr, or OfferResponseQr — and,
// for a QR code, a width and height between 1 and OfferQrMaxSize pixels.
func validateOfferResponse(req *protocol.CreateCredentialOfferRequest) error {
	switch req.Type {
	case "", protocol.OfferResponseUri:
		return nil
	case protocol.OfferResponseUriQr, protocol.OfferResponseQr:
		if req.Width < 1 || req.Height < 1 || req.Width > protocol.OfferQrMaxSize || req.Height > protocol.OfferQrMaxSize {
			return protocol.NewErrorResponse(protocol.ErrorInvalidRequest, "QR code width and height must be between 1 and %d", protocol.OfferQrMaxSize)
		}
		return nil
	default:
		return protocol.NewErrorResponse(protocol.ErrorInvalidRequest, "unsupported response type %q", req.Type)
	}
}
