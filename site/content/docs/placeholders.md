---
title: "Placeholders"
description: "The placeholders web_bot_auth sets on every request, and the reason codes."
weight: 60
params:
  group: "Reference"
---

`web_bot_auth` sets these placeholders on every request, for use in matchers,
headers and logs:

| Placeholder | Value |
|---|---|
| `{web_bot_auth.outcome}` | `verified`, `invalid` or `unverified` |
| `{web_bot_auth.signed}` | `false` when the request has no Web Bot Auth signature (reason `no_signature`), else `true` |
| `{web_bot_auth.reason}` | why the request is not verified, as one of the codes below; empty when verified |
| `{web_bot_auth.agent}` | the full URL Aegis downloaded the agent's key directory from, without its query, for example `https://chatgpt.com/.well-known/http-message-signatures-directory`; see [Signature-Agent](../signature-agent/); empty unless verified |
| `{web_bot_auth.keyid}` | the thumbprint of the key that verified the signature; empty unless verified |
| `{web_bot_auth.label}` | the label of the signature that verified; empty unless verified |

Reason codes: `no_signature`, `malformed`, `insecure_transport`, `profile`,
`not_yet_valid`, `expired`, `validity_too_long`, `bad_signature`,
`key_unknown`, `discovery_failed`, `nonce_required`, `replay`, `nonce_store`,
`too_many_signatures`, `ambiguous`, `unsupported_algorithm`, and `other` for an
error this version of Aegis does not know. `ambiguous` and
`unsupported_algorithm` are explained under
[Signatures and algorithms](../signatures-and-algorithms/).

Besides signature headers that do not parse, `malformed` covers a signature
label that appears twice in `Signature-Input` or in `Signature`, on one line or
across lines, and a signature that covers the same component twice, when it
is the one Aegis checks.

To route one agent, match the full URL of its key directory:

```caddyfile
@openai vars {web_bot_auth.agent} https://chatgpt.com/.well-known/http-message-signatures-directory
```

To find an agent's URL, read the `agent` field of the module's log entries for
its verified requests, or `web_bot_auth.agent` in the access log; see
[Logs](../logs/).

Directives that run before `web_bot_auth`, and their matchers, cannot use the
placeholders. In Caddy's default directive order, these include `vars`,
`header` and `redir`: a `header` that sets `{web_bot_auth.outcome}`
sends that text unreplaced. Defer `header` with `>`, which sets the header as
the response is written:

```caddyfile
header >Web-Bot-Auth-Outcome {web_bot_auth.outcome}
```

A request that `web_bot_auth` blocks gets no deferred header; a `header` in
`handle_errors` can set it there.
