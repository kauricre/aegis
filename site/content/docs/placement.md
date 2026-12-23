---
title: "Placement"
description: "Where web_bot_auth runs among Caddy's directives, and what that means for signed methods, URLs, headers and bodies."
weight: 50
params:
  group: "Reference"
---

`web_bot_auth` checks each signature against the method and URL the request
arrived with, so `method`, `rewrite`, `uri`, `try_files` and `handle_path` do
not break signatures, even when they run first.

Headers are checked as they are when `web_bot_auth` runs, so a directive that
changes a header the signature covers before then breaks the signature. For
example, `request_header` setting `Host` makes the outcome `invalid`.

`web_bot_auth` never checks the request body. A signature can cover a
`Content-Digest` header, but nothing compares that digest with the body, so a
request whose body differs from the one the agent signed still gets
`verified`. A signature that covers a trailer field gets `invalid` with reason
`bad_signature`.

In Caddy's default directive order, `web_bot_auth` runs before `method`, so
before `rewrite`, `uri`, `try_files`, `request_header` and `handle_path`.
Inside a `route` block, directives run in the order they are written, so put
`web_bot_auth` first there.
