// Copied from github.com/TecharoHQ/samesame v1.0.0 (samesame.go), AGPL-3.0, and modified for Aegis from 2026-12-21.

// Package wba implements Web Bot Auth: HTTP Message Signatures (RFC 9421)
// as profiled by draft-ietf-webbotauth-httpsig-protocol-01, which also
// defines the key directory and the Signature-Agent header.
package wba

const (
	// TagWebBotAuth is the signature tag agents use to sign requests.
	TagWebBotAuth = "web-bot-auth"

	// TagDirectory is the signature tag directory servers use to sign
	// directory responses.
	TagDirectory = "http-message-signatures-directory"

	// MediaTypeDirectory is the media type of a key directory.
	MediaTypeDirectory = "application/http-message-signatures-directory+json"

	// WellKnownPath is where a key directory is served on an origin.
	WellKnownPath = "/.well-known/http-message-signatures-directory"

	// HeaderSignatureAgent names the header that points to an agent's key
	// directory.
	HeaderSignatureAgent = "Signature-Agent"
)
