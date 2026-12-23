---
title: "Replay protection"
description: "How web_bot_auth detects a replayed signature by its nonce, and the limits of keeping nonces in memory."
weight: 120
params:
  group: "Operations"
---

A signature stays valid until its `expires` time, so anyone with a copy of a
signed request can send it again: a replay. `web_bot_auth` remembers the
nonce of each verified signature, a random value that the agent puts into
that signature only, for as long as the signature can verify: until
`expires` plus `clock_skew`. A later request whose signature comes from the
same agent and has the same nonce gets `invalid` with reason `replay`, which
`enforce` and `require` block with a `429`. Replay protection is always on.

The nonces are kept in memory by default, which supports one Caddy instance.
**With several instances, such as behind a load balancer, use `nonce_store`**
([Shared nonce store](../shared-nonce-store/)). With memory, a replay sent to
another instance gets `verified`. Aegis cannot see other instances, so it cannot
refuse such a config.

A correctly signed request without a nonce gets `verified`, also when it is
sent again: nothing tells a replay of it from the original.

All `web_bot_auth` directives without `nonce_store` and with the same
`max_nonces`, in any site, share the nonces they remember, so a replay gets
`replay` whichever of them checks it. That matters because a signature that
covers only the host, not the path, verifies on every path of the site: in
the `require` example under [Modes](../modes/), a signed request with a nonce to
a path outside `/feed/`, replayed to `/feed/`, gets `replay`, and `require`
blocks it. A request that several directives check, such as a site-wide
`web_bot_auth` and one inside a `handle` block, is not a replay of itself:
each of them can verify it.

`max_nonces` sets how many nonces the directives with that value remember at
once, together. When they remember that many, each new nonce makes them
forget the soonest-expiring nonce of the agent with the most nonces, and a
replay of the forgotten one gets `verified`. Once an agent that floods the
site with signed requests holds more nonces than any other agent, each of its
new nonces pushes out one of its own.

A config reload keeps the nonces of each `max_nonces` value that a directive
of the new config still has. An absent `max_nonces` counts as a value of its
own, different from `max_nonces 65536`, the default: directives with
one and the other remember separate nonces, and a reload from one to the
other forgets them.

The nonces are kept in memory, which limits the protection:

- A replay sent to another Caddy instance gets `verified`. Several instances need `nonce_store`, as said above.
- Directives with different `max_nonces` values remember separate nonces, so a replay sent to a path that a directive with another value checks gets `verified`, once per value.
- Directives that share nonces but have different `clock_skew` values remember each nonce until `expires` plus the `clock_skew` of the directive that verified it first. Until the larger `clock_skew` also runs out, a replay sent to a directive with that larger value gets `verified`.
- A config reload forgets the nonces of each `max_nonces` value that no directive of the new config has.
- A request that carries several Web Bot Auth signatures, each with its own nonce, can get `verified` once per signature, also with `nonce_store`. Only the nonce of the signature a directive checks is remembered, so a replay with that signature removed is checked by another one, whose nonce was never remembered. Directives with different `algorithms` can check different signatures of the same request, so a replay sent to a path that a directive with other `algorithms` checks can get `verified` without removing anything.
