// Package oid4vp is an OpenID4VP 1.0 verifier for embedding in a service
// that relies on presented credentials — e.g. a check-in desk: the service
// owns the DCQL query, a wallet fetches a fresh presentation request from
// the service's request endpoint and answers it with Response Mode
// direct_post, and the verifier checks every presentation (issuer
// signature against trusted issuers' keys, holder binding to the
// credential's cnf key, nonce, and audience) and the DCQL query before
// handing the verified credentials to the service, whose answer becomes
// the response's redirect_uri.
//
// Requests are Request Objects signed with the verifier's key, carrying
// the certificate chain that certifies it, identified by the x509_hash
// Client Identifier Prefix, and passed by value; handlers.go is the only
// file in the package that knows about net/http.
package oid4vp
