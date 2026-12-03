# Hufu (虎符)

English | [中文文档](README_ZH.md)

> **合符验真，见符不见玺** — Verify the tally, never expose the seal.

Hufu is a self-hosted credential gateway for individual developers and small teams. Long-lived upstream credentials stay on the server; approved devices receive explicitly scoped access to managed npm packages and Git repositories.

> **Status: v0.1 is runnable.** The `hufud` service, Windows desktop shell, `hufu` CLI, and shared admin console are implemented. Windows has been exercised on a real machine. The headless builds have also been cross-compiled for Windows, Linux, and macOS; cross-compilation is not a claim of runtime testing on every platform. First console login is a one-time local bootstrap: run `hufud bootstrap` and create the account in the browser (the TOTP seed is generated there); see [quick start](docs/quickstart.md).

## Available capabilities

- **Device identity and enrollment:** Ed25519 identities in OS keyring, challenge/signature proof, expiring 8-digit Device Flow codes, and explicit administrator approval. Secure storage failures never silently fall back to plaintext files.
- **Default-deny policies:** Approval and resource authorization are separate. npm install/publish and Git pull/push require their own explicit permissions.
- **Three supported upstream adapters:** npm Scope proxy (`registry`), generic Git PAT proxy (`genericgit`), and GitHub App scoped short-lived credentials with direct upstream data transfer (`githubapp`).
- **Protected transport and storage:** TLS 1.3 Admin HTTPS, mTLS tunnel with ALPN `hufu/1`, yamux Control/Proxy streams, out-of-band SPKI pinning, and per-record DEK/KEK envelope encryption for managed provider secrets.
- **Daily CLI workflows:** `trust add`, `bind`, `exec`, `git-helper`, and `status`, plus a distributable [Agent Skill](agent-skill/README.md). JSON is supported by `trust add`, `bind`, and `status`.
- **Admin and operations:** Five-view light/dark console, CSRF protection, password step-up for sensitive actions, write-only credential inputs, append-only audit storage, live SSE audit notifications, device revocation, and a global Kill Switch.

## Quick start

The commands below use Windows PowerShell from the repository root. Install Go 1.27.3 and Git/npm as needed. Windows desktop mode also requires WebView2 Runtime.

### Build and initialize a protected KEK

```powershell
# One command builds every artefact into bin/<os>-<arch>/ (not tracked by git)
sh scripts/build.sh

.\bin\windows-amd64\hufu.exe --version

$serverDir = Join-Path $env:LOCALAPPDATA 'HufuServer'
New-Item -ItemType Directory -Force $serverDir | Out-Null
$kekPath = Join-Path $serverDir 'kek-v1.bin'
$key = New-Object byte[] 32
$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
try {
    $rng.GetBytes($key)
    $file = [IO.File]::Open($kekPath, [IO.FileMode]::CreateNew)
    try { $file.Write($key, 0, $key.Length) } finally { $file.Dispose() }
} finally {
    [Array]::Clear($key, 0, $key.Length)
    $rng.Dispose()
}
$account = [Security.Principal.WindowsIdentity]::GetCurrent().Name
icacls $serverDir /inheritance:r /grant:r "${account}:(OI)(CI)F"
$env:HUFU_DATA_DIR = $serverDir
$env:HUFU_KEK_FILE = $kekPath
```

The KEK file is **32 raw random bytes**, not hex or Base64. Do not overwrite an existing KEK; verify that the ACL command succeeds and retain a protected backup. Never commit it or send it to clients.

### Desktop: the shortest path

The desktop build runs the service inside the same process and **creates the first administrator on launch**, so no initialisation command is needed:

```powershell
# Generate a KEK (use HUFU_KEK_FILE in production)
$bytes = New-Object byte[] 32
[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
$env:HUFU_KEK = [Convert]::ToBase64String($bytes)

# Launch: the window opens straight into an authenticated console
.\bin\windows-amd64\hufud-desktop.exe serve --data-dir .\data
```

The generated password and TOTP seed are both sealed with the KEK, and password login is disabled by default; the password can be revealed under Settings, where password login can also be enabled.

The overview page shows an **access code**, so a client enrols with one command, `hufu connect <access-code>`. On the same machine, use the 本机接入 button instead and the desktop runs the CLI for you.

### Web build: create the administrator explicitly

A headless build has no native window, so it never provisions an account by itself. Create one on the server host:

```powershell
"your-admin-password" | .\bin\windows-amd64\hufud.exe admin init --username admin --data-dir .\data
```

Then start it and log in with password plus TOTP. Unauthenticated requests to `/api/v1/overview` and `/api/v1/settings` return 401 on this listener, including when `--web` is omitted: a headless binary must never inherit the desktop passwordless session.

### Start the service

```powershell
.\bin\windows-amd64\hufud.exe serve --web --data-dir $serverDir --admin-listen 127.0.0.1:8443 --tunnel-listen 127.0.0.1:9443
```

This local trial keeps both endpoints on loopback. The service defaults are Admin `127.0.0.1:8443` and tunnel `:9443`; the tunnel port is unprivileged so a normal user or container can bind it. Set `HUFU_TUNNEL_ADVERTISE_ADDR` (or `--tunnel-advertise`) when the bound address is a wildcard but clients reach a different host. Startup initializes the database and persistent certificates. For the native Windows shell, `scripts/build.sh` also produces `hufud-desktop.exe`; run it with the same environment and listen flags.

**Admin SPKI and tunnel SPKI are two different fingerprints.** The startup `admin_spki` (also shown as legacy `SPKI`) identifies the Admin HTTPS certificate. Only `tunnel_spki` belongs in `hufu trust add`. Verify the complete fingerprint out of band.

### Enrol and approve

In a client terminal, use a separate identity directory. Replace the fingerprint placeholder with the verified tunnel SPKI:

```powershell
$clientDir = Join-Path $env:LOCALAPPDATA 'HufuClient'
.\bin\windows-amd64\hufu.exe --data-dir $clientDir trust add --server 127.0.0.1:9443 --pin 'sha256:<tunnel-spki-hex>'
.\bin\windows-amd64\hufu.exe --data-dir $clientDir --server 127.0.0.1:9443 bind
```

In a second server terminal, set the same server data/KEK environment as above and approve the returned code within 300 seconds:

```powershell
$env:HUFU_DATA_DIR = Join-Path $env:LOCALAPPDATA 'HufuServer'
$env:HUFU_KEK_FILE = Join-Path $env:HUFU_DATA_DIR 'kek-v1.bin'
.\bin\windows-amd64\hufud.exe admin device list
.\bin\windows-amd64\hufud.exe admin device approve <8-digit-code>
```

Angle brackets denote values to replace. Approval activates the device and creates **zero resource policies**. No pre-provisioned password hash is needed any more: run `hufud bootstrap --data-dir <server dir>` in another local terminal, open `https://127.0.0.1:8443`, and complete the one-time setup page (the TOTP seed is generated in the browser). Then verify the Admin certificate, configure a supported Provider and explicit device/resource/action policies; see [Quick start](docs/quickstart.md).

```powershell
.\bin\windows-amd64\hufu.exe --data-dir $clientDir --server 127.0.0.1:9443 status --connect --json
```

Read the `connection` field; exit 0 alone does not prove connectivity or resource permission. Use the examples in the [CLI reference](docs/cli.md) for managed npm/Git commands.

## Documentation

- [Quick start and Admin provisioning](docs/quickstart.md)
- [CLI reference](docs/cli.md) and [machine-checked CLI contract](agent-skill/cli-contract.tsv)
- [Admin console](docs/admin-console.md)
- [Security model](docs/security.md)

The operational guides are currently in Chinese. Public documentation describes implemented behavior; development material is kept separately under the gitignored `docs/internal/` directory.

## Repository structure

| Path | Purpose |
| --- | --- |
| `cmd/hufud`, `cmd/hufu` | Server and client entrypoints |
| `internal/` | Identity, tunnel, authorization, providers, proxy, audit, Admin, runtime, and desktop implementation |
| `migrations/` | Embedded SQLite schema |
| `web/` | Shared embedded admin console |
| `agent-skill/` | Distributable CLI skill and contract |
| `scripts/` | Safety gates and verification tools |
| `docs/` | Public operational documentation |

## License

TBD
