---
title: "Minimal Caddyfile"
description: "A Caddyfile that checks every request and routes verified requests from one agent to the app."
weight: 20
params:
  group: "Get started"
---

```caddyfile
example.com {
	web_bot_auth

	@openai vars {web_bot_auth.agent} https://chatgpt.com/.well-known/http-message-signatures-directory
	handle @openai {
		reverse_proxy app:8080
	}

	handle {
		reverse_proxy anubis:8923 {
			header_up X-Real-IP {remote_host}
		}
	}
}
```

`web_bot_auth` checks the signature of every request, writes the outcome
(`verified`, `invalid` or `unverified`) to the `{web_bot_auth.outcome}`
placeholder and the agent of a verified request to `{web_bot_auth.agent}`, and
passes the request on. Routes decide what each request gets: here, verified
requests from OpenAI's agent go to the app at `app:8080` and all others to
[Anubis](https://github.com/TecharoHQ/anubis) at `anubis:8923`. The
`header_up` line passes the client's IP to Anubis, as Anubis's Caddy docs
show. To try Aegis without an app or Anubis, see
[Check the setup](../check-the-setup/).

Signatures verify only on requests that reach Caddy over HTTPS. Over plain
HTTP, a signed request gets `invalid` with reason `insecure_transport`; for a
server in front of Caddy that ends HTTPS, see
[Caddy behind another HTTPS server](../behind-another-https-server/).

Aegis verifies signatures made with these keys: Ed25519, ML-DSA-44, RSA-PSS
SHA-512 with at least 2048 bits, ECDSA P-256 and ECDSA P-384. By default it
accepts only ML-DSA-44 and Ed25519, as Cloudflare's `web-bot-auth` crate
does; the others need [`algorithms`](../signatures-and-algorithms/). An ML-DSA-44
key is a JWK with `"kty":"AKP"` and `"alg":"ML-DSA-44"`. Aegis ignores any
other key in a key directory, such as an ML-DSA-65 key, so a signature made
with it gets `unverified` with reason `key_unknown`.

`verified` says which agent signed a request, not that the agent is one to
trust: anyone who serves a key directory over HTTPS can sign requests that get
`verified`. Grant access by the full `{web_bot_auth.agent}`, as here. Route on
`verified` alone, as `require` does, only where any agent may have access.
[`allowed_hosts`](../settings/) limits the hosts Aegis downloads key directories
from, but a key directory at any URL on a listed host counts, so it does not
pin an agent.
