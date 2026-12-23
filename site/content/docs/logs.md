---
title: "Logs"
description: "What web_bot_auth logs for each signed request, and the fields it adds to Caddy's access log."
weight: 160
params:
  group: "Reference"
---

`web_bot_auth` logs each signed request at `debug`, with the message
`checked signature` and the fields `outcome`, `reason`, `agent`, `keyid`,
`label`, `signed` and `remote_ip`. It logs nothing for unsigned requests and
never logs a `Signature` header value. The entry does not name the request's
host or path; the [access log](#access-log) shows the outcome next to them.

Caddy logs at `INFO` by default, so to see these entries, add a log for the
module to the global options, the block that comes first in the Caddyfile.
Like Caddy's other logs, it writes to stderr unless it sets an `output`:

```caddyfile
{
	log web_bot_auth {
		level DEBUG
		include http.handlers.web_bot_auth
	}
}
```

The warning that `web_bot_auth` logs for `insecure_transport` is described
under [Caddy behind another HTTPS server](../behind-another-https-server/),
and the lines it logs when a `nonce_store` fails and answers again under
[When the store fails](../shared-nonce-store/#when-the-store-fails).

## Access log

`web_bot_auth` adds a `web_bot_auth` object to each request's entry in Caddy's
access log. It holds the fields `outcome`, `signed`, `reason`, `agent`, `keyid`
and `label`, with the values of the [placeholders](../placeholders/) of the same
names, so `web_bot_auth.outcome` in the access log is `{web_bot_auth.outcome}`.
Every entry carries all six fields, also the entry of a request whose client
breaks off the response. A request that passes several `web_bot_auth`
directives carries the object of the last one.

The access log also records request headers, including `Signature`. A
signature can be replayed until it expires, so delete it from the access log
with a filter in the site block:

```caddyfile
example.com {
	web_bot_auth

	log {
		format filter {
			request>headers>Signature delete
		}
	}

	reverse_proxy app:8080
}
```

The filter covers only the access log. At `debug` level, Caddy's error log
also records each request that `web_bot_auth` blocks, with its headers,
including `Signature`.
