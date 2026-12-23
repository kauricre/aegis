---
title: "Examples"
description: "Complete Caddyfiles for observe, enforce, require and a front server."
weight: 40
params:
  group: "Get started"
---

[`examples/`](https://github.com/kauricre/aegis/tree/main/examples) holds complete Caddyfiles:

- [`observe-anubis.caddyfile`](https://github.com/kauricre/aegis/blob/main/examples/observe-anubis.caddyfile): `observe`, with one agent routed to the app, all other requests to Anubis, and each outcome in the access log
- [`enforce.caddyfile`](https://github.com/kauricre/aegis/blob/main/examples/enforce.caddyfile): `enforce` on the whole site
- [`require-api.caddyfile`](https://github.com/kauricre/aegis/blob/main/examples/require-api.caddyfile): `require` on an API path only
- [`front-server.caddyfile`](https://github.com/kauricre/aegis/blob/main/examples/front-server.caddyfile): Caddy behind a front server on the same machine that sends plain HTTP
