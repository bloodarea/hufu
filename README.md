# Hufu (虎符)

> **"合符验真，见符不见玺"**

A lightweight, cross-platform credential management and proxy gateway for individual developers and small teams.

## What is Hufu?

Hufu centralizes upstream platform credentials (PAT, Refresh Token, Registry Token, etc.) on a self-hosted server and lets authorized devices access them through controlled, auditable channels — without ever copying long-lived secrets to client machines.

## Key Capabilities

- **Centralized Credential Vault** — Long-lived upstream secrets stay on the server; devices never see them.
- **Device Identity & Lifecycle** — Each device gets an independent identity; approve, suspend, or revoke any device at any time.
- **Least-Privilege Access Control** — Permissions scoped by platform, repo, package, resource, and operation type. Default deny.
- **Three Access Patterns**
  - *Short-lived token + direct connect* — for platforms supporting fine-grained tokens (e.g. GitHub App).
  - *Server-side credential proxy* — for PAT-based platforms; streaming proxy, no memory blow-up.
  - *Dynamic ephemeral credentials* — on-demand DB / cloud / SSH creds via Vault / OpenBao, auto-revoked.
- **Native Tool Integration** — `git`, `npm`, `psql`, etc. work as usual; Hufu injects credentials transparently.
- **Audit Trail** — Every access logged with device, target, operation, result, and reason; no secrets in logs.
- **Web Console** — Manage platforms, devices, permissions, and audit logs; global emergency kill-switch.
- **Agent Skill** — Distributable skill package so AI agents can learn to use the Hufu CLI correctly.

## Supported Platforms (Planned)

| Category | Platforms | Access Pattern |
|----------|-----------|----------------|
| GitHub | GitHub App | Short-lived token + direct |
| OAuth2 Git | GitLab, Gitee, Gitea, Forgejo, Bitbucket, GitCode | Credential proxy |
| PAT / Private Git | CNB, Codeup, self-hosted Git | Credential proxy |
| Model Repos | Hugging Face, ModelScope | Token + direct |
| Package Registries | npm, PyPI, Cargo, Docker Hub, GHCR | Proxy + direct |
| Dynamic Credentials | HashiCorp Vault, OpenBao | Ephemeral |

## Project Structure

```
hufu/
├── cmd/                    # CLI entrypoints (server, client)
│   ├── hufu-server/
│   └── hufu-client/
├── internal/               # Private application code
│   ├── server/             # Server-side business logic
│   │   ├── auth/           # Device authentication & session
│   │   ├── credential/     # Upstream credential storage & lifecycle
│   │   ├── policy/         # Permission evaluation engine
│   │   ├── proxy/          # Streaming credential proxy
│   │   ├── audit/          # Access logging
│   │   └── web/            # Admin console (API + embedded SPA)
│   ├── client/             # Client-side logic
│   │   ├── device/         # Device identity & enrollment
│   │   ├── helper/         # Git credential helper, npm proxy, etc.
│   │   └── session/        # Server communication & token refresh
│   └── shared/             # Code shared between server & client
│       ├── protocol/       # Wire protocol definitions
│       ├── crypto/         # Cryptographic primitives
│       └── model/          # Shared domain types
├── pkg/                    # Public library code (if any)
├── api/                    # API definitions (OpenAPI / protobuf)
├── web/                    # Frontend source for admin console
├── deploy/                 # Deployment configs (Docker, systemd)
├── scripts/                # Build, test, release scripts
├── tools/                  # Dev tooling (linters, generators)
├── docs/                   # Public documentation
│   └── internal/           # Internal design docs & requirements
├── agent-skill/            # Distributable Agent Skill package
├── .gemini/                # AI agent context (agents.md, skills/)
├── go.mod
├── go.sum
├── LICENSE
├── README.md
└── README_ZH.md
```

## Development Phases

| Phase | Goal | Status |
|-------|------|--------|
| 1 | Device enrollment & mutual auth | 🔲 Not started |
| 2 | First real credential proxy (Git PAT) | 🔲 Not started |
| 3 | v0.1 daily-use loop (Web UI, GitHub App, Agent Skill) | 🔲 Not started |
| 4 | Platform ecosystem & dynamic credentials (Vault) | 🔲 Not started |

## Quick Start

> 🚧 Hufu is in the requirements & design phase. No runnable code yet.

## License

TBD

---

📖 [中文文档 →](README_ZH.md)
