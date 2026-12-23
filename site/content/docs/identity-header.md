---
title: "Identity header"
description: "The identity_header setting, a request header that tells the app which agent sent each verified request."
weight: 100
params:
  group: "Reference"
---

`identity_header` names a request header that tells the app behind Caddy
which agent sent each verified request:

```caddyfile
web_bot_auth {
	identity_header Web-Bot-Auth-Agent
}
```

On a `verified` request, the header holds the full URL of the agent's key
directory, the value of `{web_bot_auth.agent}`.

`web_bot_auth` first removes any copy of the header that the client sent,
from every request it handles, whatever the outcome. Without that, any client
could send the header itself and pass as a verified agent. Blocked requests
lose it too, because `handle_errors` routes can still send them to the app.
Copies whose names differ only in case, `-`, `_` or `.` go too, because
CGI-style apps, such as a PHP app behind `php_fastcgi`, read all of them as
one variable: for `Web_Bot_Auth_Agent`, the client's `Web-Bot-Auth-Agent`
would otherwise reach the app as `HTTP_WEB_BOT_AUTH_AGENT`.

Only requests that a `web_bot_auth` with `identity_header` handles lose the
client's copy. A request that its matcher skips, or that takes a route without
it, reaches the app with the copy, so put such a `web_bot_auth`, with no
matcher, in every route that reaches the app. In the `require` example under
[Modes](../modes/), each of the two `web_bot_auth` directives covers only its own
route.

The header is removed before the signature is checked, so a signature that
covers it never verifies. Pick a name that agents do not send, never
`Signature`, `Signature-Input` or `Signature-Agent`.

Without `identity_header`, `web_bot_auth` neither removes nor sets any request
header.
