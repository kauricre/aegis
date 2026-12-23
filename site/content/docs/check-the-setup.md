---
title: "Check the setup"
description: "Confirm the module is in the build and see the outcome of each request."
weight: 30
params:
  group: "Get started"
---

`./caddy list-modules | grep web_bot_auth` prints `http.handlers.web_bot_auth`
when the module is in the build. To see the outcome of each request, try a
site that responds with it. Save it as `Caddyfile` next to `caddy` and run
`./caddy run`:

```caddyfile
{
	auto_https disable_redirects
	skip_install_trust
}

localhost:8443 {
	web_bot_auth
	respond "{web_bot_auth.outcome} {web_bot_auth.reason} {web_bot_auth.agent}"
}
```

Caddy serves `localhost:8443` over HTTPS with a certificate from its own local
certificate authority. The global options keep Caddy off ports 80 and 443,
which Linux reserves for root by default, and keep that authority out of the
system's trusted certificates, so `curl` needs `-k`. An unsigned request, such
as `curl -k https://localhost:8443`, gets `unverified no_signature`.

A signed request gets `verified` only when Aegis can download the agent's key
directory: over HTTPS, with a publicly trusted certificate, from a public
address. To send signed test requests, sign them with the `Signer` of
[samesame](https://github.com/TecharoHQ/samesame), the library whose
verification code Aegis carries a copy of, and serve the agent's key directory
from a public HTTPS host; samesame's README shows both. A key directory on
`localhost` or a private network gets `unverified` with reason
`discovery_failed`.
