# Cloudflare web-bot-auth test vectors

The JSON files here are copied unmodified from
[cloudflare/web-bot-auth](https://github.com/cloudflare/web-bot-auth) at commit
`49cef4476146e1651908b3ef560b4538f49d96ac`, the commit of the `web-bot-auth` crate 0.9.0, from
`packages/web-bot-auth/test/test_data/`.

Copyright (c) 2025 Cloudflare, Inc. Licensed under the Apache License, Version 2.0. A copy of the licence is in
[LICENSE](LICENSE) in this directory.

| File | Used by |
|---|---|
| `web_bot_auth_signature_agent_v2.json` | `TestParseSignatureAgentVectors` in `internal/wba/agent_test.go` |
| `web_bot_auth_architecture_v2.json` | `TestVerifyMLDSA44Vectors`, `TestVerifyRSAPSSVectors` and `TestNewVerifierRejectsTestKeys` in `internal/wba/verify_test.go`, `TestThumbprintMLDSA44`, `TestIsPrivateAKP` and `TestParseDirectory` in `internal/wba/directory_test.go`, `TestDifferentialCorpus` in `differential_corpus_test.go` |
| `web_bot_auth_dual_signature_v1.json` | `TestVerifyDualSignatureVectors` in `internal/wba/verify_test.go`, `TestDifferentialCorpus` in `differential_corpus_test.go` |
