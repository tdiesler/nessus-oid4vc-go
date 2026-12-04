package dcql

import (
	"fmt"
	"slices"

	"github.com/tdiesler/nessus-oid4vc-go/pkg/protocol"
)

// Selection ===========================================================================================================

// Selection is the held Credential a wallet presents for one credential
// query, and the ClaimPaths — the query's claims, or its first satisfiable
// claim set — it discloses.
type Selection struct {
	Credential *Credential
	ClaimPaths [][]any
}

// NewSelection constructs a Selection of credential disclosing claimPaths.
func NewSelection(credential *Credential, claimPaths [][]any) *Selection {
	return &Selection{Credential: credential, ClaimPaths: claimPaths}
}

// Presentation returns s's Credential in the form disclosing its
// ClaimPaths.
func (s *Selection) Presentation() string {
	return s.Credential.Disclose(s.ClaimPaths)
}

// Functions -----------------------------------------------------------------------------------------------------------

// Evaluate checks the credentials a wallet presented — by credential query
// id — against query, as a verifier: each must answer a credential query
// of query, matching its format, meta, and claims, and together they must
// satisfy query's credential_sets, or, without any, all of its credential
// queries. Returns an error naming the first unmet requirement.
func Evaluate(query *protocol.DcqlQuery, presented map[string][]*Credential) error {
	if err := query.Validate(); err != nil {
		return err
	}

	// Each presented credential answers its credential query
	for id, credentials := range presented {
		cq := query.CredentialQueryById(id)
		if cq == nil {
			return fmt.Errorf("dcql: presented credential for unknown credential query %q", id)
		}
		if len(credentials) != 1 {
			return fmt.Errorf("dcql: credential query %q: expected one presented credential, got %d", id, len(credentials))
		}
		if _, ok := matchCredential(cq, credentials[0]); !ok {
			return fmt.Errorf("dcql: presented credential does not match credential query %q", id)
		}
	}

	// Together they satisfy the query
	if len(query.CredentialSets) == 0 {
		for _, cq := range query.Credentials {
			if _, ok := presented[cq.Id]; !ok {
				return fmt.Errorf("dcql: no credential presented for credential query %q", cq.Id)
			}
		}
		return nil
	}
	for i, set := range query.CredentialSets {
		if set.IsRequired() && firstSatisfiedOption(set, func(id string) bool { _, ok := presented[id]; return ok }) == nil {
			return fmt.Errorf("dcql: credential set %d is not satisfied", i)
		}
	}
	return nil
}

// Select picks, as a wallet, a held credential for each credential query
// that query requests (OpenID4VP 1.0 §6.4): without credential_sets, every
// credential query; otherwise those of the first satisfiable option of
// each credential set. Each credential query gets the first held
// credential matching its format, meta, and claims. Returns the selections
// by credential query id, or an error when a requested credential query
// — of a required credential set — has no match.
func Select(query *protocol.DcqlQuery, held []*Credential) (map[string]*Selection, error) {
	if err := query.Validate(); err != nil {
		return nil, err
	}

	// Find each credential query's first matching held credential
	matches := map[string]*Selection{}
	for _, cq := range query.Credentials {
		for _, credential := range held {
			if claimPaths, ok := matchCredential(cq, credential); ok {
				matches[cq.Id] = NewSelection(credential, claimPaths)
				break
			}
		}
	}

	// Without credential sets, every credential query is requested
	if len(query.CredentialSets) == 0 {
		for _, cq := range query.Credentials {
			if matches[cq.Id] == nil {
				return nil, fmt.Errorf("dcql: no held credential matches credential query %q", cq.Id)
			}
		}
		return matches, nil
	}

	// Otherwise, the first satisfiable option of each credential set
	selections := map[string]*Selection{}
	for i, set := range query.CredentialSets {
		option := firstSatisfiedOption(set, func(id string) bool { return matches[id] != nil })
		if option == nil {
			if set.IsRequired() {
				return nil, fmt.Errorf("dcql: no held credentials satisfy credential set %d", i)
			}
			continue
		}
		for _, id := range option {
			selections[id] = matches[id]
		}
	}
	return selections, nil
}

// firstSatisfiedOption returns set's first option whose credential query
// ids all satisfy satisfied, or nil.
func firstSatisfiedOption(set *protocol.CredentialSetQuery, satisfied func(id string) bool) []string {
	for _, option := range set.Options {
		if !slices.ContainsFunc(option, func(id string) bool { return !satisfied(id) }) {
			return option
		}
	}
	return nil
}

// matchClaim reports whether credential has claim's claim, taking one of
// claim's values when it lists any.
func matchClaim(claim *protocol.ClaimsQuery, credential *Credential) bool {
	resolved, ok := resolvePath(credential.Claims, claim.Path)
	if !ok {
		return false
	}
	if len(claim.Values) == 0 {
		return true
	}
	for _, value := range resolved {
		if slices.ContainsFunc(claim.Values, func(want any) bool { return valueEquals(value, want) }) {
			return true
		}
	}
	return false
}

// matchCredential reports whether credential matches cq's format, meta, and
// claims (OpenID4VP 1.0 §6.4.1), returning the claim paths it discloses:
// all of cq's claims, or those of its first claim set credential satisfies.
func matchCredential(cq *protocol.CredentialQuery, credential *Credential) ([][]any, bool) {
	if credential.Format != cq.Format || !matchMeta(cq, credential) {
		return nil, false
	}
	if len(cq.Claims) == 0 {
		return nil, true
	}

	// All claims, without claim sets
	if len(cq.ClaimSets) == 0 {
		claimPaths := make([][]any, 0, len(cq.Claims))
		for _, claim := range cq.Claims {
			if !matchClaim(claim, credential) {
				return nil, false
			}
			claimPaths = append(claimPaths, claim.Path)
		}
		return claimPaths, true
	}

	// Otherwise, the first satisfiable claim set
	for _, claimSet := range cq.ClaimSets {
		claimPaths := make([][]any, 0, len(claimSet))
		for _, id := range claimSet {
			claim := cq.ClaimById(id)
			if !matchClaim(claim, credential) {
				claimPaths = nil
				break
			}
			claimPaths = append(claimPaths, claim.Path)
		}
		if claimPaths != nil {
			return claimPaths, true
		}
	}
	return nil, false
}

// matchMeta reports whether credential's type matches cq's meta: its vct
// is one of vct_values (OpenID4VP 1.0 Appendix B.3), or its types include
// all of one of type_values' alternatives (Appendix B.1). An unset
// constraint matches any credential.
func matchMeta(cq *protocol.CredentialQuery, credential *Credential) bool {
	switch credential.Format {
	case protocol.FormatDcSdJwt:
		return len(cq.Meta.VctValues) == 0 || slices.Contains(cq.Meta.VctValues, credential.Vct)
	case protocol.FormatJwtVcJson:
		if len(cq.Meta.TypeValues) == 0 {
			return true
		}
		for _, alternative := range cq.Meta.TypeValues {
			if !slices.ContainsFunc(alternative, func(t string) bool { return !slices.Contains(credential.Types, t) }) {
				return true
			}
		}
		return false
	}
	return false
}

// resolvePath applies a claims path pointer to root (OpenID4VP 1.0 §7.1.1),
// returning the selected elements. Processing that would abort with an
// error — a component not applicable to a selected element, or an empty
// selection — reports false.
func resolvePath(root map[string]any, path []any) ([]any, bool) {
	selected := []any{root}
	for _, component := range path {
		var next []any
		for _, element := range selected {
			if index, ok := protocol.PathIndex(component); ok {
				arr, ok := element.([]any)
				if !ok {
					return nil, false
				}
				if index < len(arr) {
					next = append(next, arr[index])
				}
				continue
			}
			switch key := component.(type) {
			case string:
				obj, ok := element.(map[string]any)
				if !ok {
					return nil, false
				}
				if value, exists := obj[key]; exists {
					next = append(next, value)
				}
			case nil:
				arr, ok := element.([]any)
				if !ok {
					return nil, false
				}
				next = append(next, arr...)
			default:
				return nil, false
			}
		}
		if len(next) == 0 {
			return nil, false
		}
		selected = next
	}
	return selected, true
}

// valueEquals reports whether a claim value decoded from JSON equals want,
// one of a claims query's values, in type and value: strings, booleans,
// and numbers (compared numerically).
func valueEquals(value, want any) bool {
	switch w := want.(type) {
	case string:
		v, ok := value.(string)
		return ok && v == w
	case bool:
		v, ok := value.(bool)
		return ok && v == w
	case int:
		v, ok := value.(float64)
		return ok && v == float64(w)
	case float64:
		v, ok := value.(float64)
		return ok && v == w
	}
	return false
}
