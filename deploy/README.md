# Hufu deployment

This directory holds the deployment artefacts that ship with Hufu. Every file
here is a template an operator copies and adapts; nothing here is installed
automatically and nothing here has been qualified on real hardware beyond the
Windows host this repository was developed on.

Read [INSTALL.md](INSTALL.md) for the step-by-step procedure. The rest of this
page states what each artefact is for and, more importantly, where its
guarantees stop.

## What is here

| Path | Purpose | Verified how |
| --- | --- | --- |
| `docker/Dockerfile` | Multi-stage build of `hufud` and `hufu`; distroless runtime, non-root, no shell, health probe | `scripts/verify-deploy.sh` static assertions; image build and liveness need Docker, see below |
| `docker/compose.yaml` | Local build, `serve --web`, ports 8443/9443, persistent `/data` volume (KEK created inside it by default) | same |
| `docker/healthcheck/` | Compiled Go probe: pins the Admin TLS identity, then requires the anonymous CSRF bootstrap to answer | measured against a live headless server on this Windows host |
| `systemd/hufud.service` | Hardened unit, unprivileged account, no capability, `serve --web` | `scripts/verify-deploy.sh` static assertions |
| `systemd/hufud.env.example` | Non-secret settings only (`HUFU_DATA_DIR`, listener addresses, optional external `HUFU_KEK_FILE`) | same |

## What actually runs where

| Platform | Native desktop shell | Supported entry point |
| --- | --- | --- |
| Windows amd64 | yes, `hufud-desktop.exe` (WebView2) | desktop shell, or `hufud serve --web` |
| Windows arm64 | no | `hufud serve --web` |
| Linux amd64/arm64 | no | `hufud serve --web` |
| macOS amd64/arm64 | no | `hufud serve --web` |

The desktop shell exists only for `windows-amd64`, and the release script
encodes that rule rather than emitting a desktop binary that cannot open a
window. macOS and Linux therefore run the headless console at
`https://127.0.0.1:8443` and the mTLS tunnel at port `9443`. The console is a
browser experience there; it is not a native window.

## Verified versus not verified

Stated plainly, because the two are easy to conflate:

- **Measured on this host**: the headless server starts, the Admin HTTPS
  listener answers, the health probe passes against it, and the probe fails
  when the port is wrong, the fingerprint does not match, or the server is
  stopped. Cross-compilation of all six release targets from this Windows host
  succeeds.
- **Not measured**: running the container image. Docker is not installed on this
  host, so `scripts/verify-deploy.sh` prints `SKIP` for the build and liveness
  phase. A skip is not a pass; the image has never been started anywhere.
- **Not measured**: Linux or macOS execution of any kind. Those binaries are
  cross-compiled, which is not the same as running them. The report in
  `docs/internal/closure-gap-report-20261203.md` §2.6 records this gap, and
  nothing in this directory closes it.

Do not read a green `scripts/verify-deploy.sh` run as container validation
unless the container phase actually executed. The script prints which phases
ran.

## First-run behavior

A headless service never inherits the passwordless desktop entry, and later
logins to the HTTPS console still require the administrator credential. On a
fresh deployment, a genuine loopback client on the server host may open the
console and receive the first administrator plus an initial session
automatically; that session can reveal the generated login key once, within 15
minutes. Remote or proxied callers never trigger creation.

Container port mappings arrive through the Docker network rather than loopback
inside the container, so create the administrator there with
`hufud admin init --username admin` inside the running service's environment.
The same command pre-creates the account on any headless host. See
[INSTALL.md](INSTALL.md) for the ordering.

## Secrets

- The key-encryption key is a raw 32-byte file, never
  an environment value in a deployed system. Generation, permissions and backup
  are covered in [security](../docs/security.md) under "凭据静态加密与 KEK".
- `HUFU_KEK` exists for development and CI and prints a warning when enabled. No
  template in this directory uses it.
- Compose creates the KEK at `/data/kek-v1.bin` inside the persistent volume; uncommenting `HUFU_KEK_FILE` and the `secrets` block switches to `docker/secrets/kek-v1.bin`, which is git-ignored.

## Verifying these artefacts

```sh
sh scripts/verify-deploy.sh          # static assertions, plus container build when Docker exists
python3 scripts/release.py --help    # release packaging entry point
```

`scripts/verify-deploy.sh` exits non-zero on any failed assertion. When no
container engine is available it reports `STATIC PASS; container execution
SKIPPED` with an explicit reason, and never claims the image works.

## Archived versions

Superseded revisions of this page live in [olds/](olds/).
