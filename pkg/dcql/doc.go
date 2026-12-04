// Package dcql evaluates Digital Credentials Query Language queries
// (OpenID4VP 1.0 §6, protocol.DcqlQuery) against dc+sd-jwt and
// jwt_vc_json credentials: Select picks the held credentials and claims a
// wallet presents in answer to a query, Evaluate checks what a wallet
// presented to a verifier.
//
// Supported are credential queries' format, meta (vct_values, type_values),
// claims with values, and claim_sets, plus credential_sets. Not supported
// are trusted_authorities, multiple, require_cryptographic_holder_binding,
// other credential formats, and SD-JWT disclosures nested below the
// payload's top level.
package dcql
