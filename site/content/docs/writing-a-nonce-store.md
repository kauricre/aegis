---
title: "Writing a nonce store"
description: "The aegis.NonceStore interface a Caddy module implements to be a nonce store."
weight: 140
params:
  group: "Operations"
---

A nonce store is a Caddy module with an ID in the `http.web_bot_auth.nonce_stores`
namespace that implements `aegis.NonceStore`:

```go
type NonceStore interface {
	CheckAndRecord(ctx context.Context, scope, nonce string, until time.Time) (bool, error)
	NonceStoreKey() string
}
```

- `scope` is the agent's key directory URL, or `keyid:` and the `keyid` for static keys.
- `until` is the signature's `expires` plus `clock_skew`, after which the nonce may be forgotten.
- `CheckAndRecord` must check and record atomically, and return `true` when the nonce is fresh. Aegis calls it concurrently.
- `ctx` carries the `nonce_store_timeout` deadline. `CheckAndRecord` must return once `ctx` is done.
- `CheckAndRecord` returns an error only when the store cannot answer. Every error makes the request `unverified` with reason `nonce_store` and counts as the store failing: checks of that store then fail at once for at least 10s, in every directive with the same store, as [When the store fails](../shared-nonce-store/#when-the-store-fails) says.
- `NonceStoreKey` is equal for two stores exactly when they read and write the same nonces. It must not contain secrets, because Aegis logs it.

Aegis applies `nonce_store_timeout` and the skip window around the module, so
the module needs no timeout of its own.

To be set in a Caddyfile, the module also implements `caddyfile.Unmarshaler`.
Its `UnmarshalCaddyfile` gets the tokens from `<name>` to the end of the block.
Without it, a Caddyfile that names the module fails to adapt, and only JSON
config can use the module.
