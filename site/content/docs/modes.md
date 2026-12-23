---
title: "Modes"
description: "Which requests observe, enforce and require block, by outcome."
weight: 90
params:
  group: "Reference"
---

`mode` decides which requests `web_bot_auth` blocks, by outcome. Unsigned
requests are `unverified`.

| Mode | `verified` | `invalid` | `unverified` |
|---|---|---|---|
| `observe` (default) | passed on | passed on | passed on |
| `enforce` | passed on | blocked | passed on |
| `require` | passed on | blocked | blocked with a challenge |

A blocked request gets the status code Aegis uses for its reason: `400`
for `malformed`, `429` for `replay`, and `403` for any other. A challenge is a
`403` response with an `Accept-Signature` header that tells the agent how to
sign its request.

Start in `observe` and read the outcomes in the [access log](../logs/#access-log)
before blocking anything. Correctly signed requests can still be `invalid`,
for example through clock skew or a server in front of Caddy that changes a
signed header.

`enforce` never blocks `unverified` requests. A key directory that cannot be
downloaded, or that lacks the signing key, says nothing against the agent, and
blocking on it would let one outage of that key directory block the agent on
every site that runs Aegis.

`require` is for endpoints meant only for agents, such as an API or a feed.
Scope it to them, never the whole site:

```caddyfile
example.com {
	handle /feed/* {
		web_bot_auth {
			mode require
		}
		reverse_proxy feed:8080
	}

	handle {
		web_bot_auth
		reverse_proxy app:8080
	}
}
```

`require` lets every `verified` request through, whichever agent signed it. To
let only some agents through, route on the full `{web_bot_auth.agent}` of each,
as in [Minimal Caddyfile](../minimal-caddyfile/), and refuse the others.
[`allowed_hosts`](../settings/) in that `web_bot_auth` gives requests from agents
on other hosts `unverified` and the challenge, but lets through an agent that
names a key directory at any URL on a listed host.

Blocked requests go through Caddy's error handling, so `handle_errors` can
change the response, and the `{web_bot_auth.*}` placeholders are set there.
