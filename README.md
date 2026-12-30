<p align="center">
  <img src="docs/assets/readme-banner.jpg"
       alt="Hufu — a split bronze tiger tally bridging a developer workstation and a credential server"
       width="100%">
</p>

<h1 align="center">Hufu</h1>

<p align="center">A self-hosted credential gateway that keeps upstream credentials on the server and grants approved devices explicitly scoped access to managed packages and Git repositories.</p>

<p align="center"><a href="README.zh.md">中文</a></p>

<p align="center">
  <a href="https://go.dev/"><img src="https://img.shields.io/badge/Go-1.27.3-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go 1.27.3"></a>
  <a href="https://www.sqlite.org/"><img src="https://img.shields.io/badge/SQLite-embedded-003B57?style=flat-square&logo=sqlite&logoColor=white" alt="SQLite"></a>
  <a href="https://github.com/bloodarea/hufu/releases"><img src="https://img.shields.io/github/v/release/bloodarea/hufu?style=flat-square" alt="Latest release"></a>
</p>

## What Is This?

Hufu (虎符) is a self-hosted credential gateway for individual developers and small teams. Instead of copying long-lived upstream tokens, keys, and passwords onto every machine, you keep them once on a Hufu server. Each device enrolls with its own Ed25519 identity and must be approved by an administrator; every npm install, PyPI or Cargo download, Git fetch/push, model download, or dynamic credential request is then checked against an explicit per-device policy before Hufu proxies it or issues a short-lived credential.

The project ships a headless server with a browser admin console, a Windows desktop application that embeds the same console, and a `hufu` CLI with a distributable Agent Skill.

**What is Ed25519?** It is a public-key digital signature algorithm. Hufu gives each device a unique key pair: the private key stays on the device, while the server uses its public key to verify a signed challenge and prove that the device holds the corresponding private key. This authenticates the device; administrator approval and resource policies still determine what it may access. Ed25519 is for signatures, not encryption, and does not expose the upstream credentials.


## Three Applications, One Trust Model

<table>
  <tr>
    <th align="center" width="33%">Hufu Desktop</th>
    <th align="center" width="33%">Hufu Server</th>
    <th align="center" width="33%">Hufu CLI</th>
  </tr>
  <tr>
    <td align="center"><img src="cmd/hufud/assets/hufu-desktop.png" width="112" alt="Hufu desktop monitor icon"></td>
    <td align="center"><img src="cmd/hufud/assets/hufu-server.png" width="112" alt="Hufu server rack icon"></td>
    <td align="center"><img src="cmd/hufu/assets/hufu-cli.png" width="112" alt="Hufu terminal icon"></td>
  </tr>
  <tr>
    <td align="center"><code>hufud-desktop.exe</code></td>
    <td align="center"><code>hufud</code> / <code>hufud.exe</code></td>
    <td align="center"><code>hufu</code> / <code>hufu.exe</code></td>
  </tr>
  <tr>
    <td>Local Windows management: the credential gateway and native console in one application for approvals, access policies, and audit.</td>
    <td>Headless deployment: the same gateway on a server or in a container, managed through its HTTPS browser console.</td>
    <td>Developer devices and agents: enroll an independent identity and use native tools under scoped grants, without holding upstream long-lived credentials.</td>
  </tr>
</table>

**Desktop and Server are two deployment forms of the same gateway; the CLI is its client.** Use Desktop for a local Windows workstation, Server for long-running self-hosting, and CLI on the devices that need access. Both Windows editions include the matching CLI.


## Problem

- Long-lived upstream credentials (npm tokens, Git access tokens, cloud keys, Vault tokens) accumulate in dotfiles, CI variables, and shell histories on developer machines. One compromised laptop exposes all of them.
- Shared tokens cannot be scoped per device or per repository, and a leaked token cannot be revoked quickly without breaking every other user.
- Read access often implies write or publish access, and shared credentials leave no usable per-device audit trail.
- Short-lived credentials are safer, but issuing and revoking them inside an existing workflow usually requires custom glue.

Hufu keeps the long-lived secret on the server, separates device approval from resource authorization, and grants read, write, publish, and credential operations independently. Where possible it streams package and Git traffic through a controlled proxy; for providers that issue short-lived credentials (GitHub App, Git OAuth, Vault/OpenBao), Hufu issues, tracks, and revokes them.

## Features

- **Device identity and approval** — Ed25519 device identities stored in the OS keyring (or an explicitly chosen encrypted identity file), out-of-band access codes (`hufu connect`), expiring 8-digit Device Flow codes, and manual administrator approval. When secure storage is unavailable Hufu reports the error instead of silently falling back to plaintext.
- **Default-deny authorization** — approving a device grants zero resources. Policies are explicit per device, resource, and action; suspending or revoking a device invalidates its active sessions and issued credentials.
- **Managed upstream platforms** — npm registry scopes, PyPI, Cargo, Hugging Face, ModelScope, Docker Hub / GHCR and other OCI registries, generic Git services (GitLab, Gitea, Gitee, Forgejo, Bitbucket, GitCode, CNB, Codeup, self-hosted), Git OAuth, GitHub App short-lived repository tickets, and Vault / OpenBao dynamic credentials (databases, cloud STS, SSH OTP).
- **Protected transport and storage** — TLS 1.3 Admin HTTPS, mTLS tunnel with ALPN `hufu/1` and yamux Control/Proxy streams, out-of-band SPKI pinning, and per-record AES-256-GCM DEK/KEK envelope encryption for provider secrets.
- **Admin console** — five views (overview, devices, platforms, audit, settings), CSRF and Origin checks, administrator password re-confirmation for sensitive actions, optional TOTP two-step verification, write-only credential inputs, append-only audit with live SSE events, device revocation, and a global kill switch.
- **CLI and Agent Skill** — `trust add`, `connect`, `bind`, `exec`, `git-helper`, and `status`, with JSON output where documented, plus a distributable [Agent Skill](agent-skill/README.md) and machine-checkable CLI contract.
- **Operations and updates** — online SQLite backup, restore, and KEK rotation under a cross-process lock; schema migrations with backup; staged Windows desktop updates through an independent updater with rollback and interrupted-update recovery.

## Quick Start

### Windows desktop

1. Download `hufu-0.2.0-windows-desktop-amd64.zip` from [Releases](https://github.com/bloodarea/hufu/releases), extract it, and start `hufud-desktop.exe`. Keep `hufu.exe` and the `runtime\` folder beside it. Microsoft Edge WebView2 Runtime is required.
2. On first launch Hufu starts the embedded service, creates a protected KEK under `%APPDATA%\hufu`, provisions the first administrator, and opens the console already signed in.
3. The overview page shows an access code. On the client machine run `hufu connect <access-code>`, then approve the returned 8-digit code in the console.

### From source

Requires Go 1.27.3. Windows desktop builds additionally require MinGW-w64 (gcc, g++, objcopy).

```powershell
sh scripts/build.sh
.\bin\windows-amd64\hufud-desktop.exe serve --data-dir .\data
```

### Headless server

```sh
./hufud serve --web --data-dir ./data --admin-listen 127.0.0.1:8443 --tunnel-listen 127.0.0.1:9443
```

Open `https://127.0.0.1:8443` on the server host to create the first administrator. The headless server never inherits the desktop passwordless session.

Continue with the [Quick start](docs/quickstart.md) for device enrollment, the first provider, and explicit resource grants.

## Documentation

- [Documentation index](docs/README.md)
- [Quick start](docs/quickstart.md)
- [CLI reference](docs/cli.md)
- [Admin console](docs/admin-console.md)
- [Security model](docs/security.md)
- [Operations: backup, restore, KEK rotation](docs/operations.md)
- [Building and running](docs/build-and-run.md)
- [Updates and versioning](docs/update.md)
- [Connecting your first upstream](docs/upstream-first-connection.md)
- [Agent Skill](agent-skill/README.md)
- [Changelog](CHANGELOG.md)

## Status and Compatibility

- Current product version: **0.2.0**; versioning follows [SEMANTIC.md](SEMANTIC.md).
- Windows x64 desktop and headless builds have been exercised on real Windows machines. Linux and macOS builds are cross-compiled; cross-compilation is not a claim of runtime testing on every platform.
- The Windows desktop requires Microsoft Edge WebView2 Runtime. Linux and macOS run the headless server only.
- Database schema version and launcher contract version are tracked separately from the product version.

## License

No license has been declared for this repository.
