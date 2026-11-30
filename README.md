# Hufu (虎符)

English | [中文文档](README_ZH.md)

> **"合符验真，见符不见玺"**
>
> *Verify the tally, never expose the seal.*

A lightweight, cross-platform credential management and proxy gateway for individual developers and small teams.

> **Project Status:** Requirements and architecture design phase. No runnable code is available yet.

## Overview

Developers working across Windows, Linux, macOS, and container environments often have to configure separate Personal Access Tokens (PATs), refresh tokens, and registry tokens for Git, npm, and cloud platforms. Scattering long-lived secrets across machines makes rotation, auditing, and revocation hard.

Hufu centralizes upstream long-lived credentials on a self-hosted server and issues controlled, auditable access to authorized devices — without ever copying upstream secrets to client machines.

## Core Capabilities

- **Centralized Credential Vault** — Upstream long-lived secrets remain on the server and cannot be exported by clients.
- **Independent Device Identity** — Each device registers its own identity and requires admin approval; devices can be suspended or revoked individually.
- **Least-Privilege & Default Deny** — Access control scoped by device, platform, resource (repository, package scope, etc.), and operation type (`read`, `write`, `publish`).
- **Three Access Modes**
  - **Short-lived token + direct connect** — Issues scoped, short-lived tokens for platforms that support them (e.g. GitHub App), keeping bulk data transfer direct.
  - **Server-side credential proxy** — Injects upstream credentials in a streaming proxy without loading payloads into memory, while keeping public resources direct.
  - **Dynamic ephemeral credentials** — Requests and revokes short-lived database, cloud, and SSH credentials on demand via HashiCorp Vault or OpenBao.
- **Native Tool Integration** — Integrates with `git`, `npm`, `psql`, and CLI workflows without changing everyday usage habits.
- **Audit Trail** — Records device, target, operation, result, and denial reasons without logging sensitive credential values.
- **Web Admin Console** — Unified console for managing platforms, devices, permissions, audit logs, and a global emergency kill-switch.
- **Agent Skill** — Independently distributable skill package so AI agents can invoke the Hufu CLI accurately within authorized scopes.

## Planned Platform Support

| Category | Platforms | Access Mode |
|----------|-----------|-------------|
| GitHub | GitHub App | Short-lived token + direct |
| OAuth2 Git | GitLab, Gitee, Gitea, Forgejo, Bitbucket, GitCode | Credential proxy |
| PAT / Private Git | CNB, Codeup, self-hosted Git | Credential proxy |
| Model Registries | Hugging Face, ModelScope | Token + direct |
| Package & Artifact Registries | npm, PyPI, Cargo, Docker Hub, GHCR | Proxy + direct |
| Dynamic Credentials | HashiCorp Vault, OpenBao | Ephemeral |

## Repository Structure

```text
hufu/
├── AGENTS.md               # Red-line rules for AI agents (must-do / must-not-do)
├── skills/                 # Business-knowledge skills (derived during development upon approval)
├── api/                    # API definitions (OpenAPI / Protobuf)
├── web/                    # Admin console frontend source
├── deploy/                 # Deployment configs (Docker, systemd)
├── scripts/                # Build, test, and release scripts
├── tools/                  # Development tooling (linters, generators)
├── docs/                   # Public documentation (implemented features only)
│   └── internal/           # Internal design, WIP, and blocked docs (gitignored)
├── references/             # Reference implementation repositories (gitignored)
├── agent-skill/            # Distributable Agent Skill package for Hufu CLI
├── cmd/                    # (Planned) CLI entrypoints (hufu-server, hufu-client)
├── internal/               # (Planned) Private server, client, and shared code
├── pkg/                    # (Planned) Public library code
├── go.mod / go.sum         # (Planned) Go module manifests
├── README.md
└── README_ZH.md
```

## Roadmap

| Phase | Goal | Status |
|-------|------|--------|
| Phase 1 | Trusted device enrollment and mutual authentication | Not started |
| Phase 2 | First end-to-end credential proxy (Git PAT / npm) | Not started |
| Phase 3 | v0.1 daily workflow (Web UI, GitHub App, Agent Skill) | Not started |
| Phase 4 | Platform ecosystem expansion and dynamic credentials (Vault / OpenBao) | Not started |

## License

TBD
