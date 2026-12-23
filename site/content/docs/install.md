---
title: "Install"
description: "Build Caddy with the Aegis module using xcaddy and Go 1.27 or later."
weight: 10
params:
  group: "Get started"
---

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
