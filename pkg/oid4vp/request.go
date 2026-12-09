package oid4vp

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"sync"
	"time"

	"github.com/tdiesler/nessus-oid4vc-go/pkg/protocol"
)

// RequestState ========================================================================================================

// RequestState is a presentation request the verifier issued, until it
// expires. Answered reports whether a wallet already responded, which
// consumes its nonce.
type RequestState struct {
	Request   *protocol.PresentationRequest
	ExpiresAt time.Time
	Answered  bool
}

// NewRequestState constructs an unanswered RequestState expiring after
// ttl.
func NewRequestState(request *protocol.PresentationRequest, ttl time.Duration) *RequestState {
	return &RequestState{Request: request, ExpiresAt: time.Now().Add(ttl)}
}

// Expired reports whether s is past its ExpiresAt.
func (s *RequestState) Expired() bool {
	return time.Now().After(s.ExpiresAt)
}

// RequestStore ========================================================================================================

// RequestStore holds the verifier's presentation requests in memory, by
// state, until they expire.
type RequestStore struct {
	mu      sync.Mutex
	byState map[string]*RequestState
}

// NewRequestStore constructs an empty RequestStore.
func NewRequestStore() *RequestStore {
	return &RequestStore{byState: map[string]*RequestState{}}
}

// Answer marks the unexpired, unanswered request whose state is state as
// answered — once — and returns it.
func (s *RequestStore) Answer(state string) (*RequestState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dropExpired()

	request, ok := s.byState[state]
	if !ok {
		return nil, fmt.Errorf("unknown or expired presentation request")
	}
	if request.Answered {
		return nil, fmt.Errorf("presentation request already answered")
	}
	request.Answered = true
	return request, nil
}

// Put stores request.
func (s *RequestStore) Put(request *RequestState) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.byState[request.Request.State] = request
}

// Private -------------------------------------------------------------------------------------------------------------

// dropExpired removes expired requests. The caller holds s.mu.
func (s *RequestStore) dropExpired() {
	for state, request := range s.byState {
		if request.Expired() {
			delete(s.byState, state)
		}
	}
}

// Functions -----------------------------------------------------------------------------------------------------------

// randomValue returns 32 random bytes, base64url-encoded: a fresh nonce or
// state.
func randomValue() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
