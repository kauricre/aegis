---
title: "Signature-Agent"
description: "Which Signature-Agent header forms verify, what Aegis downloads for each, and the agent value that results."
weight: 70
params:
  group: "Reference"
---

An agent names its key directory in the `Signature-Agent` header. Aegis reads
it as
[`draft-ietf-webbotauth-httpsig-protocol-01`](https://datatracker.ietf.org/doc/draft-ietf-webbotauth-httpsig-protocol-01/)
defines it, and where the draft leaves a case open, as Cloudflare's
`web-bot-auth` crate 0.9.0 does. The test suite checks one set of requests
with both Aegis and that crate and lists every request where their outcomes
differ, with the reason. These forms verify:

| `Signature-Agent` | Aegis downloads | `{web_bot_auth.agent}` |
|---|---|---|
| `sig1="https://agent.example/jwks.json"` | that URL | `https://agent.example/jwks.json` |
| `sig1="https://agent.example/.well-known/http-message-signatures-directory"` | that URL | that URL |
| `sig1="https://agent.example"` | `https://agent.example/.well-known/http-message-signatures-directory`, and only when that answers `404` or `410`, `https://agent.example` itself | the URL that answered |
| `"https://chatgpt.com"`, the older single-string form that ChatGPT sends | `https://chatgpt.com/.well-known/http-message-signatures-directory` only | that URL |

The agent value is the URL that answered, without its query, with the scheme
and host in lowercase and without the port `443`. A key directory at the
well-known path must be served as
`application/http-message-signatures-directory+json`, and Aegis ignores a key
there whose `kid` is not the key's thumbprint. At any other URL, any media
type is accepted, a `kid` is the agent's own label, and keys are matched by
thumbprint.

The signature must cover the member it is attributed to:
`"signature-agent";key="sig1"` covers the member `sig1`, whatever the
signature's label. The bare `"signature-agent"` covers the whole header, which
works only when the header holds one member without a parameter. A signature
that covers several members is attributed to the one named like its label.
These get `invalid` with reason `profile`: a `Signature-Agent` header that the
signature does not cover, a covered member that the header does not have,
several covered members none of which is named like the label, and a bare
`"signature-agent"` over several members.

A member with a parameter, such as `;type=cimd`, is ignored, so a signature
that covers it gets `unverified` with reason `key_unknown`. So does a URL with
a user name or a fragment, and the single-string form covered as
`"signature-agent";key=...`. A header that does not parse, is empty, has a
member that is not a String, or has a member without a parameter that is not
an `https` URL with a host gets `invalid` with reason `malformed`.

What each value costs in downloads is under [Settings](../settings/).
