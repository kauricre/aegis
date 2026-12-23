---
title: "Shared nonce store"
description: "The nonce_store setting, which keeps nonces in a store that several Caddy instances share, and what happens when the store fails."
weight: 130
params:
  group: "Operations"
---

`nonce_store` keeps the nonces in a module of the `http.web_bot_auth.nonce_stores`
namespace, such as one backed by Redis, in place of this instance's memory.
Every instance that uses the same store sees the same nonces, so a replay gets
`replay` whichever instance receives it. Aegis ships no store. Each one is a
separate Caddy module that you build in, and its own docs list its settings.

```caddyfile
web_bot_auth {
	nonce_store <name> {
		<the module's settings>
	}
	nonce_store_timeout 250ms
}
```

`max_nonces` sizes the in-memory store and does not apply with `nonce_store`,
so setting both fails config load. So does `nonce_store_timeout` without
`nonce_store`.

Directives share nonces by store. Directives whose `nonce_store` modules report
the same key, which each module defines, read and write the same nonces, and a
request that several of them check is not a replay of itself, as with memory.
A directive with `nonce_store` and one without remember separate nonces. A
config reload keeps the nonces of a store that holds them outside Caddy, and
the in-memory nonces of directives without `nonce_store` stay as
[Replay protection](../replay-protection/) says.

In a chain of Aegis tiers, such as one Caddy in front of another, each tier
needs its own store, and with Redis its own `key_prefix`. The second tier sees
every request after the first has recorded its nonce, so with a shared store it
gets `replay` for every one.

## When the store fails

When the store returns an error or does not answer within
`nonce_store_timeout`, a request whose signature verifies and has a nonce gets
`unverified` with reason `nonce_store`. A correctly signed request without a
nonce never reaches the store and still gets `verified`. The mode treats
`nonce_store` as any other `unverified` outcome:

| Mode | Correctly signed request with a nonce while the store fails |
|---|---|
| `observe` (default) | passed on as `unverified` |
| `enforce` | passed on as `unverified` |
| `require` | blocked with a challenge |

So `require` blocks agents that sign with a nonce until the store answers
again.

A check waits at most `nonce_store_timeout`, `250ms` by default, also when the
module ignores the deadline. After a failure, Aegis does not ask the store for
10s: checks in that time fail at once, without waiting. Once 10s have passed
since the last failure, one check asks the store again, and the others keep
failing at once until it ends. If it fails, the 10s start over, and if it gets
an answer, the store counts as answering again. Directives with the same store
share this state, also across config reloads. A check that ends because its
client disconnected does not count as a failure of the store, and a check that
started before the last failure does not count as an answer.

`web_bot_auth` logs one warning when a store starts failing and one `info`
line when it answers again, not a line per failed check. Both carry the store's
key in `store`, and the warning carries the error in `error`.

| Level | Message |
|---|---|
| `warn` | `nonce store failed: signed requests get unverified with reason nonce_store until it answers` |
| `info` | `nonce store answers again` |

Aegis does not fall back to this instance's memory while the store fails. A
replay sent to another instance would then get `verified`, and the Web Bot Auth
draft (`draft-ietf-webbotauth-httpsig-protocol-01`, Appendix C.6) rules that
out: "If that state is unavailable, the verifier should not treat signature
validation as evidence that replay was detected or prevented."
