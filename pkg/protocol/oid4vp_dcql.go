package protocol

import (
	"encoding/json"
	"fmt"
	"math"
	"regexp"
)

// Credential formats a CredentialQuery can request (OpenID4VP 1.0
// Appendix B).
const (
	FormatDcSdJwt   = "dc+sd-jwt"
	FormatJwtVcJson = "jwt_vc_json"
)

// dcqlIdPattern is the shape of credential query and claims query ids:
// non-empty, alphanumeric, underscore, or hyphen (OpenID4VP 1.0 §6.1).
var dcqlIdPattern = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// DcqlQuery ===========================================================================================================

// DcqlQuery is a Digital Credentials Query Language query (OpenID4VP 1.0
// §6): the Credentials a Verifier requests, and — with CredentialSets —
// which combinations of them satisfy its use case.
type DcqlQuery struct {
	Credentials    []*CredentialQuery    `json:"credentials"`
	CredentialSets []*CredentialSetQuery `json:"credential_sets,omitempty"`
}

// NewDcqlQuery constructs a DcqlQuery requesting credentials.
func NewDcqlQuery(credentials ...*CredentialQuery) *DcqlQuery {
	return &DcqlQuery{Credentials: credentials}
}

// WithCredentialSets sets q's credential_sets. Returns q.
func (q *DcqlQuery) WithCredentialSets(credentialSets ...*CredentialSetQuery) *DcqlQuery {
	q.CredentialSets = credentialSets
	return q
}

// CredentialQueryById returns q's CredentialQuery identified by id, or nil.
func (q *DcqlQuery) CredentialQueryById(id string) *CredentialQuery {
	for _, cq := range q.Credentials {
		if cq.Id == id {
			return cq
		}
	}
	return nil
}

// Validate checks q against the structural rules of OpenID4VP 1.0 §6:
// a non-empty credentials array of uniquely identified queries, each with
// a format, valid claims queries and claim_sets referring to them, and
// credential_sets whose options refer to declared credential queries.
func (q *DcqlQuery) Validate() error {
	if len(q.Credentials) == 0 {
		return fmt.Errorf("dcql: credentials must not be empty")
	}
	ids := make(map[string]bool, len(q.Credentials))
	for _, cq := range q.Credentials {
		if err := cq.validate(); err != nil {
			return err
		}
		if ids[cq.Id] {
			return fmt.Errorf("dcql: duplicate credential query id %q", cq.Id)
		}
		ids[cq.Id] = true
	}
	for _, set := range q.CredentialSets {
		if len(set.Options) == 0 {
			return fmt.Errorf("dcql: credential_sets: options must not be empty")
		}
		for _, option := range set.Options {
			if len(option) == 0 {
				return fmt.Errorf("dcql: credential_sets: an option must not be empty")
			}
			for _, id := range option {
				if !ids[id] {
					return fmt.Errorf("dcql: credential_sets: unknown credential query id %q", id)
				}
			}
		}
	}
	return nil
}

// CredentialQuery =====================================================================================================

// CredentialQuery is one Credential Query of a DcqlQuery (OpenID4VP 1.0
// §6.1): the format and type (Meta) of a requested Credential, and the
// claims requested from it — all of Claims, or, with ClaimSets, the first
// satisfiable combination of their ids.
type CredentialQuery struct {
	Id        string               `json:"id"`
	Format    string               `json:"format"`
	Meta      *CredentialQueryMeta `json:"meta"`
	Claims    []*ClaimsQuery       `json:"claims,omitempty"`
	ClaimSets [][]string           `json:"claim_sets,omitempty"`
}

// NewCredentialQuery constructs a CredentialQuery identified by id for a
// Credential of format, with no metadata constraints.
func NewCredentialQuery(id, format string) *CredentialQuery {
	return &CredentialQuery{Id: id, Format: format, Meta: NewCredentialQueryMeta()}
}

// WithClaims sets cq's claims. Returns cq.
func (cq *CredentialQuery) WithClaims(claims ...*ClaimsQuery) *CredentialQuery {
	cq.Claims = claims
	return cq
}

// WithClaimSets sets cq's claim_sets. Returns cq.
func (cq *CredentialQuery) WithClaimSets(claimSets ...[]string) *CredentialQuery {
	cq.ClaimSets = claimSets
	return cq
}

// WithTypeValues constrains cq to W3C Verifiable Credentials carrying all
// types of at least one of typeValues' alternatives (OpenID4VP 1.0
// Appendix B.1). Returns cq.
func (cq *CredentialQuery) WithTypeValues(typeValues ...[]string) *CredentialQuery {
	cq.Meta.TypeValues = typeValues
	return cq
}

// WithVctValues constrains cq to SD-JWT VCs whose vct is one of vctValues
// (OpenID4VP 1.0 Appendix B.3). Returns cq.
func (cq *CredentialQuery) WithVctValues(vctValues ...string) *CredentialQuery {
	cq.Meta.VctValues = vctValues
	return cq
}

// ClaimById returns cq's ClaimsQuery identified by id, or nil.
func (cq *CredentialQuery) ClaimById(id string) *ClaimsQuery {
	for _, claim := range cq.Claims {
		if claim.Id == id {
			return claim
		}
	}
	return nil
}

// Private -------------------------------------------------------------------------------------------------------------

// validate checks cq's own structural rules (OpenID4VP 1.0 §6.1, §6.3).
func (cq *CredentialQuery) validate() error {
	if !dcqlIdPattern.MatchString(cq.Id) {
		return fmt.Errorf("dcql: invalid credential query id %q", cq.Id)
	}
	if cq.Format == "" {
		return fmt.Errorf("dcql: credential query %q: format is required", cq.Id)
	}
	if cq.Meta == nil {
		return fmt.Errorf("dcql: credential query %q: meta is required", cq.Id)
	}
	if len(cq.ClaimSets) > 0 && len(cq.Claims) == 0 {
		return fmt.Errorf("dcql: credential query %q: claim_sets requires claims", cq.Id)
	}

	claimIds := make(map[string]bool, len(cq.Claims))
	for _, claim := range cq.Claims {
		if err := claim.validate(); err != nil {
			return fmt.Errorf("dcql: credential query %q: %w", cq.Id, err)
		}
		if claim.Id == "" {
			if len(cq.ClaimSets) > 0 {
				return fmt.Errorf("dcql: credential query %q: claims require an id with claim_sets", cq.Id)
			}
			continue
		}
		if claimIds[claim.Id] {
			return fmt.Errorf("dcql: credential query %q: duplicate claim id %q", cq.Id, claim.Id)
		}
		claimIds[claim.Id] = true
	}
	for _, claimSet := range cq.ClaimSets {
		if len(claimSet) == 0 {
			return fmt.Errorf("dcql: credential query %q: a claim set must not be empty", cq.Id)
		}
		for _, id := range claimSet {
			if !claimIds[id] {
				return fmt.Errorf("dcql: credential query %q: claim_sets: unknown claim id %q", cq.Id, id)
			}
		}
	}
	return nil
}

// CredentialQueryMeta =================================================================================================

// CredentialQueryMeta is a CredentialQuery's meta object (OpenID4VP 1.0
// §6.1, Appendix B): VctValues for SD-JWT VCs, TypeValues for W3C
// Verifiable Credentials. Empty places no constraint on the Credential.
type CredentialQueryMeta struct {
	VctValues  []string   `json:"vct_values,omitempty"`
	TypeValues [][]string `json:"type_values,omitempty"`
}

// NewCredentialQueryMeta constructs an empty CredentialQueryMeta.
func NewCredentialQueryMeta() *CredentialQueryMeta {
	return &CredentialQueryMeta{}
}

// ClaimsQuery =========================================================================================================

// ClaimsQuery is one claim requested by a CredentialQuery (OpenID4VP 1.0
// §6.3): a claims path pointer (§7) — string keys, non-negative integer
// indexes, and null for all array elements — and optionally the Values
// the claim must take.
type ClaimsQuery struct {
	Id     string `json:"id,omitempty"`
	Path   []any  `json:"path"`
	Values []any  `json:"values,omitempty"`
}

// NewClaimsQuery constructs a ClaimsQuery for the claim at path.
func NewClaimsQuery(path ...any) *ClaimsQuery {
	return &ClaimsQuery{Path: path}
}

// WithId sets c's id. Returns c.
func (c *ClaimsQuery) WithId(id string) *ClaimsQuery {
	c.Id = id
	return c
}

// WithValues sets the values c's claim must take. Returns c.
func (c *ClaimsQuery) WithValues(values ...any) *ClaimsQuery {
	c.Values = values
	return c
}

// Private -------------------------------------------------------------------------------------------------------------

// validate checks c's path and id (OpenID4VP 1.0 §6.3, §7).
func (c *ClaimsQuery) validate() error {
	if c.Id != "" && !dcqlIdPattern.MatchString(c.Id) {
		return fmt.Errorf("invalid claim id %q", c.Id)
	}
	if len(c.Path) == 0 {
		return fmt.Errorf("claim path must not be empty")
	}
	for _, component := range c.Path {
		if _, ok := PathIndex(component); ok {
			continue
		}
		switch component.(type) {
		case string, nil:
		default:
			return fmt.Errorf("invalid claim path component %v", component)
		}
	}
	return nil
}

// CredentialSetQuery ==================================================================================================

// CredentialSetQuery is one Credential Set Query of a DcqlQuery
// (OpenID4VP 1.0 §6.2): alternative Options, each a list of credential
// query ids that together satisfy the set. Required defaults to true.
type CredentialSetQuery struct {
	Options  [][]string `json:"options"`
	Required *bool      `json:"required,omitempty"`
}

// NewCredentialSetQuery constructs a required CredentialSetQuery of
// options.
func NewCredentialSetQuery(options ...[]string) *CredentialSetQuery {
	return &CredentialSetQuery{Options: options}
}

// WithRequired sets whether s is required. Returns s.
func (s *CredentialSetQuery) WithRequired(required bool) *CredentialSetQuery {
	s.Required = &required
	return s
}

// IsRequired reports whether s is required: true unless set otherwise.
func (s *CredentialSetQuery) IsRequired() bool {
	return s.Required == nil || *s.Required
}

// Functions -----------------------------------------------------------------------------------------------------------

// ParseDcqlQuery decodes a JSON DCQL query and validates it.
func ParseDcqlQuery(data []byte) (*DcqlQuery, error) {
	var q DcqlQuery
	if err := json.Unmarshal(data, &q); err != nil {
		return nil, fmt.Errorf("dcql: decode query: %w", err)
	}
	if err := q.Validate(); err != nil {
		return nil, err
	}
	return &q, nil
}

// PathIndex reports whether a claims path component is an array index — a
// non-negative integer, as an int or as the float64 JSON decoding yields —
// and returns it.
func PathIndex(component any) (int, bool) {
	switch v := component.(type) {
	case int:
		if v >= 0 {
			return v, true
		}
	case float64:
		if v >= 0 && v == math.Trunc(v) {
			return int(v), true
		}
	}
	return 0, false
}
