# Installing Hufu from a release archive

This page is the short, ordered procedure for a release archive. Every command
uses the real flags and file names; nothing here depends on a source checkout.

Releases use loose directories only. Windows x64 has two separate archives: desktop (native window) and web (headless browser console). Each includes the same CLI. Keep resources/web next to the EXE; copying just the EXE is not supported.

## What the archive contains

| File | Purpose |
| --- | --- |
| `hufu` (`hufu.exe`) | client CLI |
| `hufud` (`hufud.exe`) | Web edition only: Admin HTTPS console and mTLS tunnel |
| `hufud-desktop.exe` | separate native Windows desktop edition, **windows-amd64 only** |
| `resources/web` | external HTML, styles, scripts and platform images |
| `agent-skill/` | reviewed CLI skill for agents; matches this release version |
| `README.md` | this page |
| `version.json` | product, target, schema and launcher compatibility; file SHA-256 manifest |

Keep `hufu` and `hufud` from the same archive together. The desktop executable
also expects `hufu.exe` beside it so one-click enrolment can find the CLI.

## 1. Verify, then unpick the archive

The digest is the sha256 of these bytes, so verify before unpacking; a file that
fails the check must never be used.

```sh
sha256sum -c hufu-0.2.0-linux-web-amd64.tar.gz.sha256
tar -xzf hufu-0.2.0-linux-web-amd64.tar.gz
```

Windows PowerShell:

```powershell
Get-FileHash .\hufu-0.2.0-windows-desktop-amd64.zip -Algorithm SHA256
Expand-Archive .\hufu-0.2.0-windows-desktop-amd64.zip -DestinationPath .
```

Windows archives are `.zip`, every other target is `.tar.gz`.

## Windows x64 desktop quick start

Double-click `hufud-desktop.exe` in the extracted folder. Keep `hufu.exe` beside it for local device enrolment. The desktop uses Microsoft Edge WebView2 Runtime and opens without a terminal window.

On first launch, Hufu starts the native service, creates its protected KEK in the edition data directory beside the EXE, and provisions the first administrator. The console opens signed in by default. Continue with device enrolment in step 6.

If Hufu cannot start, the desktop shows a Windows dialog. Close an existing instance if the ports are in use. Check access to your data directory and the WebView2 Runtime if the dialog reports a general startup error. To read detailed errors from PowerShell in the extracted folder, use `.\hufud-desktop.exe serve 2>&1 | Out-Host`.

The separate Web archive contains `hufud.exe`, the headless server that accepts the regular operator commands. Follow steps 2–5 for a headless installation.

## 2. Choose where state lives

All persistent state — the SQLite database, the Admin TLS identity, the client
identity material — belongs in one data directory that only the service account
can read. The directory is created with mode `0700` by the server if it does not
exist.

```sh
sudo install -d -m 0700 -o hufu -g hufu /var/lib/hufu   # Linux with the systemd unit
```

A container uses `/data` and a named volume; see `docker/compose.yaml`.

## 3. The key-encryption key

With no explicit source the server creates its own KEK on first start:

- path `<data dir>/kek-v1.bin`, exactly 32 raw random bytes;
- created with owner-only permissions — a POSIX mode of `0600` plus an owner
  check, or a current-user-only DACL on Windows. A platform that cannot enforce
  that fails the start instead of storing a readable key;
- written once and never rewritten; if the file already exists with the wrong
  size or widened permissions the server refuses to start rather than replacing
  it (that would make every stored credential unreadable).

The startup log names the source class and version but never the key bytes:

```text
hufud: KEK source=local-file version=1 (data directory is key material; back it up separately)
```

The data directory is therefore key material: back it up separately from
anything you publish, and never copy it to a client. Generation, permissions and
backup are described in [security](../docs/security.md) under "凭据静态加密与 KEK".

To keep the key outside the data directory (for example a KMS-managed volume or
a root-owned `/etc` file), set `HUFU_KEK_FILE` to a 32-byte raw file — not hex,
not base64 — that only the service account can read:

```sh
sudo install -d -m 0700 /etc/hufu
sudo sh -c 'umask 077; head -c 32 /dev/urandom > /etc/hufu/kek-v1.bin'
sudo chmod 0600 /etc/hufu/kek-v1.bin
sudo chown root:hufu /etc/hufu/kek-v1.bin
export HUFU_KEK_FILE=/etc/hufu/kek-v1.bin
```

After a KEK rotation the database records the active version and the server
requires `<data dir>/kek-vN.bin` (or `HUFU_KEK_FILE` pointing at it). It never
invents a key for a rotated version. See [operations](../docs/operations.md).

`HUFU_KEK` (base64, environment) exists for development and CI and prints a
warning on start. Do not deploy with it.

## 4. Start the service

```sh
HUFU_DATA_DIR=/var/lib/hufu ./hufud serve --web
```

Add `HUFU_KEK_FILE=/etc/hufu/kek-v1.bin` only if you chose the external key file
in section 3.

The defaults are already correct for an unprivileged host: Admin
`127.0.0.1:8443` and tunnel `:9443`, both above 1023, so no capability is needed.

Startup prints `admin_spki`, `tunnel_spki`, the Admin URL and the tunnel
address. **Admin SPKI and tunnel SPKI are different fingerprints**: `admin_spki`
identifies the HTTPS console; only `tunnel_spki` belongs in `hufu trust add`.
Verify the complete value out of band.

On Windows the equivalent headless command is `.\hufud.exe serve --web`.

## 5. Create the administrator in the browser

Open `https://127.0.0.1:8443` on the host where the service runs. The Admin
certificate is generated locally, so verify it with the operator before trusting
it.

A fresh deployment opened by a genuine loopback client creates the first
administrator and signs the console in automatically. The generated login key
can be revealed once from that initial session and saved within 15 minutes. No
setup code or terminal bootstrap step is required. A remote or proxied request,
or a deployment that already has an administrator, never triggers this creation.

To pre-create the administrator before opening the console, run the init command
on the server with the same account, environment (`HUFU_DATA_DIR`, and
`HUFU_KEK_FILE` when used) and data directory as the service:

```sh
./hufud admin init --username admin
```

It reads the administrator password from stdin, never from a command-line flag.
Add `--require-totp` to require an authenticator code from the first login; the
TOTP seed is printed once for registration and is never written to the logs.

## 6. Enrol a device

The console overview page shows an access code such as `HU1-044K2-…`. On the
client machine:

```sh
./hufu --data-dir <client-dir> connect HU1-044K2-CHQ5R-...
```

The access code carries the tunnel SPKI and is the only trust source; it is
transferred out of band, never over the network. Approval is manual — in the
console, or with `hufud admin device approve <8-digit-code>` on the server under
the same data directory and KEK. Approval grants **zero** policies: you must
then create an explicit resource and action policy, because the default is deny.

## Container deployment

The image runs the headless server as an unprivileged user in a distroless
filesystem: no shell, no package manager. Build and start it from the repository
root:

```sh
docker compose -f deploy/docker/compose.yaml up --build -d
```

The compose file publishes Admin `127.0.0.1:8443` and tunnel `127.0.0.1:9443`
and mounts the `hufu-data` volume at `/data`. The KEK defaults to
`/data/kek-v1.bin`, created owner-only inside the volume on first start — nothing
to prepare. To keep the key outside the volume instead, uncomment the
`HUFU_KEK_FILE` line and the `secrets` block in `deploy/docker/compose.yaml` and
create `deploy/docker/secrets/kek-v1.bin` with exactly 32 raw bytes at mode
`0600`.

The published Admin port reaches the container through Docker's bridge network,
not from a loopback client inside it, so automatic first-run provisioning does
not apply. Create the first administrator by executing `hufud` directly in the
running container; the image has no shell:

```sh
docker compose -f deploy/docker/compose.yaml exec hufud \
  hufud admin init --username admin
```

The command prompts for the administrator password on the attached terminal and
uses the service's `/data` volume and environment. Then open
`https://127.0.0.1:8443` and sign in with that account. Do not run the init
command from the host: it would use a different data directory and key than the
container.

## Linux with systemd

```sh
sudo install -D -m 0644 deploy/systemd/hufud.service /etc/systemd/system/hufud.service
sudo install -D -m 0600 deploy/systemd/hufud.env.example /etc/hufu/hufu.env
sudo systemctl daemon-reload
sudo systemctl enable --now hufud
```

The unit runs as `hufu`, holds no capability, and keeps the filesystem
read-only except `/var/lib/hufu`. The KEK defaults to `/var/lib/hufu/kek-v1.bin`
and is created there on first start, so `hufu.env` need not name a key at all;
edit it only for listener addresses, an optional external `HUFU_KEK_FILE`, or
`HUFU_TUNNEL_ADVERTISE_ADDR` (the host clients should dial when the bind address
is a wildcard). It must contain no secret value.

After the unit is active, open `https://127.0.0.1:8443` on the server host to
create the first administrator automatically (section 5). To pre-create it while
the service is running, use the same environment as the unit; the database lock
is shared, so no restart is required:

```sh
sudo -u hufu env HUFU_DATA_DIR=/var/lib/hufu HUFU_KEK_FILE=/var/lib/hufu/kek-v1.bin \
  /usr/local/bin/hufud admin init --username admin
```

Omit `HUFU_KEK_FILE` when the service uses the default key in the data directory.
If the command reports that an administrator already exists, the console is
already claimed and you should sign in instead.

## After installation

- Rotate administrator password and TOTP binding from **Settings → Security**;
  both require a password step-up within five minutes and invalidate existing
  sessions.
- Provider credentials are envelope-encrypted per row. Replacing a credential is
  a different action from re-wrapping its envelope; the console labels them
  "replace credential" and "rotate encryption".
- `docs/security.md` is the authoritative description of the trust boundaries
  this installation relies on.
