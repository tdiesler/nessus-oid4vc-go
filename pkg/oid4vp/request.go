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

// RequestState is a presentation request the verifier issued: its Id, the
// Label naming what it's for (the permission path's last segment), the
// Creator who may retrieve its Result, the PresentationRequest itself,
// and when it expires. Answered reports whether a wallet already responded,
// which consumes its nonce.
type RequestState struct {
	Id        string
	Label     string
	Creator   string
	Request   *protocol.PresentationRequest
	ExpiresAt time.Time
	Answered  bool
	Result    *protocol.VerificationResult
}

// NewRequestState constructs a pending RequestState expiring after ttl.
func NewRequestState(id, label, creator string, request *protocol.PresentationRequest, ttl time.Duration) *RequestState {
	return &RequestState{
		Id:        id,
		Label:     label,
		Creator:   creator,
		Request:   request,
		ExpiresAt: time.Now().Add(ttl),
		Result:    protocol.NewVerificationResult(protocol.VerificationStatusPending),
	}
}

// Expired reports whether s is past its ExpiresAt.
func (s *RequestState) Expired() bool {
	return time.Now().After(s.ExpiresAt)
}

// RequestStore ========================================================================================================

// RequestStore holds the verifier's presentation requests in memory, by id
// and by state, until they expire.
type RequestStore struct {
	mu      sync.Mutex
	byId    map[string]*RequestState
	byState map[string]*RequestState
}

// NewRequestStore constructs an empty RequestStore.
func NewRequestStore() *RequestStore {
	return &RequestStore{byId: map[string]*RequestState{}, byState: map[string]*RequestState{}}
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

// ById returns the unexpired request with id.
func (s *RequestStore) ById(id string) (*RequestState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dropExpired()

	request, ok := s.byId[id]
	if !ok {
		return nil, fmt.Errorf("unknown or expired presentation request %q", id)
	}
	return request, nil
}

// Put stores request.
func (s *RequestStore) Put(request *RequestState) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.byId[request.Id] = request
	s.byState[request.Request.State] = request
}

// SetResult records result for request.
func (s *RequestStore) SetResult(request *RequestState, result *protocol.VerificationResult) {
	s.mu.Lock()
	defer s.mu.Unlock()
	request.Result = result
}

// Private -------------------------------------------------------------------------------------------------------------

// dropExpired removes expired requests. The caller holds s.mu.
func (s *RequestStore) dropExpired() {
	for id, request := range s.byId {
		if request.Expired() {
			delete(s.byId, id)
			delete(s.byState, request.Request.State)
		}
	}
}

// Functions -----------------------------------------------------------------------------------------------------------

// randomValue returns 32 random bytes, base64url-encoded: a fresh nonce,
// state, or request id.
func randomValue() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
