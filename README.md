# Aegis

Aegis is a Caddy module that checks
[Web Bot Auth](https://datatracker.ietf.org/doc/draft-ietf-webbotauth-httpsig-protocol/)
signatures on incoming requests and tells the rest of the Caddy config the
outcome of each check.

## Install

Build Caddy with the module using [xcaddy](https://github.com/caddyserver/xcaddy)
and Go 1.27 or later:

```sh
go run github.com/caddyserver/xcaddy/cmd/xcaddy@latest build --with github.com/kauricre/aegis
```

This writes a `caddy` binary to the current directory. Aegis needs Caddy
v2.11.4 or later; xcaddy builds the latest Caddy release unless told
otherwise.

To test changes that are merged but not released, build from `main`:

```sh
go run github.com/caddyserver/xcaddy/cmd/xcaddy@latest build --with github.com/kauricre/aegis@main
```

Replace `main` with a commit hash to build one specific merge.

## Minimal Caddyfile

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
[Check the setup](https://kauricre.github.io/aegis/docs/check-the-setup/).

Signatures verify only on requests that reach Caddy over HTTPS. Over plain
HTTP, a signed request gets `invalid` with reason `insecure_transport`; for a
server in front of Caddy that ends HTTPS, see
[Caddy behind another HTTPS server](https://kauricre.github.io/aegis/docs/behind-another-https-server/).

Aegis verifies signatures made with these keys: Ed25519, ML-DSA-44, RSA-PSS
SHA-512 with at least 2048 bits, ECDSA P-256 and ECDSA P-384. By default it
accepts only ML-DSA-44 and Ed25519, as Cloudflare's `web-bot-auth` crate
does; the others need [`algorithms`](https://kauricre.github.io/aegis/docs/signatures-and-algorithms/). An ML-DSA-44
key is a JWK with `"kty":"AKP"` and `"alg":"ML-DSA-44"`. Aegis ignores any
other key in a key directory, such as an ML-DSA-65 key, so a signature made
with it gets `unverified` with reason `key_unknown`.

`verified` says which agent signed a request, not that the agent is one to
trust: anyone who serves a key directory over HTTPS can sign requests that get
`verified`. Grant access by the full `{web_bot_auth.agent}`, as here. Route on
`verified` alone, as `require` does, only where any agent may have access.
[`allowed_hosts`](https://kauricre.github.io/aegis/docs/settings/) limits the hosts Aegis downloads key directories
from, but a key directory at any URL on a listed host counts, so it does not
pin an agent.

## Documentation

The full documentation is at <https://kauricre.github.io/aegis/>: modes,
settings, placeholders, replay protection, running Caddy behind another HTTPS
server, and logs.

Each page has a Markdown version at the same URL with `index.md` added, and
<https://kauricre.github.io/aegis/llms.txt> lists them for AI agents.

## License

Copyright (C) 2026 kauricre. AGPL-3.0. See [LICENSE](LICENSE).

The verification code in `internal/wba` is copied from
[samesame](https://github.com/TecharoHQ/samesame) v1.0.0, which is AGPL-3.0,
and changed for Aegis. Test vectors, ported tests and the rules for
`Signature-Agent`, signature selection and coverage come from Cloudflare's
[web-bot-auth](https://github.com/cloudflare/web-bot-auth), which is
Apache-2.0. [NOTICE](NOTICE) lists what comes from where, including the other
test vectors.
