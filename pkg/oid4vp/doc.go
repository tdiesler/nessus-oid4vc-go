// Package oid4vp is an OpenID4VP 1.0 verifier: a requesting party — e.g. a
// check-in desk — creates a presentation request carrying its own DCQL
// query, a wallet answers it with Response Mode direct_post, and the
// verifier checks every presentation (issuer signature against trusted
// issuers' keys, holder binding to the credential's cnf key, nonce, and
// audience) and the DCQL query before recording the verified claims for
// the request's creator to retrieve. Vault's ACLs decide who may create
// requests, evaluated against the caller's own Vault token.
//
// Requests use the redirect_uri Client Identifier Prefix and are passed by
// value; handlers.go is the only file in the package that knows about
// net/http.
package oid4vp
