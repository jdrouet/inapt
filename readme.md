# inapt

A minimal repository proxy written in Rust. It serves an APT repository (Debian/Ubuntu) and an APK repository (Alpine) over HTTP, built from the `.deb` and `.apk` assets attached to GitHub Releases. inapt builds the indexes itself and redirects package downloads to GitHub. Useful for distributing packages without hosting your own artifact storage.

## Features

- **APT and APK repositories**: One process, one configuration and one database serve both formats from the same GitHub Releases. The APT repository lives under `/dists/{suite}/`, `/dists/{codename}/` (same content) and `/pool/`. The APK repository sits at the URL root, one directory per architecture (`/{arch}/APKINDEX.tar.gz`). Full HTTP API reference: [docs/api.md](docs/api.md)

- **Signing**: APT clients get an InRelease file and a Release.gpg signature, both made with an OpenPGP key. APK clients get an APKINDEX archive signed with a separate RSA key.

- **APT By-Hash Support**: Implements `Acquire-By-Hash` for atomic index updates

- **APT Translation Files**: Serves `Translation-en` files with package descriptions in multiple compression formats (gzip, bzip2, xz)

- **GitHub Integration**:
  - Builds the APT Packages and Release files and the APK APKINDEX from GitHub Release assets
  - Redirects package downloads to GitHub with 302 Found (leverages GitHub CDN)
  - Supports multiple repositories
  - Optional authentication for private repositories and higher rate limits

- **Persistence**: SQLite backend for tracking scanned releases and caching package metadata

- **Incremental Synchronization**: Only processes new releases, skipping already-scanned ones

- **Observability**: Full OpenTelemetry support for tracing, metrics, and logs

## Quick Start

### 1. Generate the APT signing key

`inapt-genkey` prints an OpenPGP public key block followed by the matching private key block. inapt reads only the private block, and APT clients need the public block, so split them into two files:

```bash
mkdir -p resources
cargo run --bin inapt-genkey -- --user-id "Your Name <you@example.com>" > inapt-keys.asc
sed -n '/BEGIN PGP PUBLIC KEY BLOCK/,/END PGP PUBLIC KEY BLOCK/p' inapt-keys.asc > public-key.asc
sed -n '/BEGIN PGP PRIVATE KEY BLOCK/,/END PGP PRIVATE KEY BLOCK/p' inapt-keys.asc > resources/private-key.pem
rm inapt-keys.asc
```

`--user-id` sets the key's OpenPGP user ID, which APT users see as the repository signer. The key gets `inapt <inapt@localhost>` when you omit the flag.

If you skip this, inapt generates the PGP key at startup when no file exists at `pgp_cipher.private_key_path`, and writes the armored public key to `<private_key_path>.pub` (`resources/private-key.pem.pub` with the config in step 2). Startup fails if that `.pub` file already exists. Move or delete it.

The APK signing key needs no command. When no file exists at `rsa_signer.private_key_path`, inapt generates a 4096-bit RSA key there at startup and writes the public key as SPKI PEM to `<private_key_path>.pub` (`resources/rsa-private-key.pem.pub`). As with the PGP key, startup fails if that `.pub` file already exists, and nothing is written when the private key already exists. The parent directory must already exist. If you supply your own key, the file must be an RSA private key in PKCS#1 PEM format (`-----BEGIN RSA PRIVATE KEY-----`).

Keep this file. If it is lost, inapt generates a new key at the next startup, and every Alpine client must then trust the new public key.

To supply your own key, use `inapt-genrsakey`. It prints a PKCS#1 private key followed by the matching public key as SPKI PEM (`-----BEGIN PUBLIC KEY-----`), the format apk reads from `/etc/apk/keys/` and the format the openssl command in step 5 produces. Split the output into two files:

```bash
cargo run --bin inapt-genrsakey > inapt-rsa.pem
sed -n '/BEGIN RSA PRIVATE KEY/,/END RSA PRIVATE KEY/p' inapt-rsa.pem > resources/rsa-private-key.pem
sed -n '/BEGIN PUBLIC KEY/,/END PUBLIC KEY/p' inapt-rsa.pem > inapt.rsa.pub
rm inapt-rsa.pem
```

### 2. Configure

Create a `config.toml` file:

```toml
[core]
origin = "My Repository"
label = "Debian"
suite = "stable"
version = "1.0.0"
codename = "cucumber"
description = "Packages from GitHub releases"
repositories = ["myorg/myproject", "myorg/another-project"]

[github]
# Optional: for private repos or higher rate limits (without a token, GitHub allows 60 requests per hour per IP)
# token = "ghp_..."

[http_server]
address = "0.0.0.0"
port = 3000

[pgp_cipher]
private_key_path = "resources/private-key.pem"
# passphrase = "optional-passphrase"

[rsa_signer]
private_key_path = "resources/rsa-private-key.pem"
# key_name = "inapt.rsa.pub"

[sqlite]
path = "inapt.db"

[worker]
interval = 3600  # Sync every hour (default: 43200 = 12 hours)
give_up_after = 604800  # Publish a release without its failing asset 7 days after its first download failure (default)
```

### 3. Run

```bash
cargo run
# Or with custom config path:
CONFIG_PATH=/path/to/config.toml cargo run
```

The proxy listens on `0.0.0.0:3000` by default.

### 4. Configure APT client

inapt does not serve the APT public key over HTTP, so you must copy `public-key.asc` from step 1 to each client. If inapt generated the key, copy `resources/private-key.pem.pub` instead and install it under the same `.asc` name, as in the first command below. On the client, trust the key and add the repository:

```bash
# Trust the key. apt reads an ASCII-armored key when the file name ends in .asc
sudo install -D -m 0644 public-key.asc /etc/apt/keyrings/inapt.asc

# Add the repository
echo "deb [signed-by=/etc/apt/keyrings/inapt.asc] http://localhost:3000 stable main" | \
  sudo tee /etc/apt/sources.list.d/inapt.list

# Update and install
sudo apt update
sudo apt install mypackage
```

For testing without signature verification (not recommended for production):

```bash
echo "deb [trusted=yes] http://localhost:3000 stable main" | \
  sudo tee /etc/apt/sources.list.d/inapt.list
```

Use the configured suite or codename in place of `stable` in these `deb` lines.

### 5. Configure APK (Alpine) client

inapt does not serve the APK public key over HTTP, so you must copy it to each client. On the server, export the public key from the APK signing key in the PEM format that apk reads. If inapt generated the key, copy `resources/rsa-private-key.pem.pub` to the client and skip this command. For a supplied key, run:

```bash
openssl rsa -in resources/rsa-private-key.pem -pubout -out inapt.rsa.pub
```

These steps are tested on Alpine 3.21, the version the end-to-end tests use.

On the Alpine client, as root, trust the key and add the repository:

```sh
# Trust the key. The file name must equal rsa_signer.key_name (default: inapt.rsa.pub).
# For a generated key, copy resources/rsa-private-key.pem.pub here instead, under the same name.
cp inapt.rsa.pub /etc/apk/keys/inapt.rsa.pub

# Add the repository: the server root URL, with no path
echo "http://localhost:3000" >> /etc/apk/repositories

# Update and install
apk update
apk add mypackage
```

apk requests the index for the client's own architecture, for example `http://localhost:3000/x86_64/APKINDEX.tar.gz`. That index lists only packages whose architecture has exactly that name. APT and APK name the same CPU differently (`amd64` and `x86_64`, `arm64` and `aarch64`), and inapt does not translate between them.

## Configuration Reference

### Configuration File (TOML)

You can leave out the `core`, `github`, `http_server` and `worker` sections to use their defaults (without `core`, no repositories are synced); `pgp_cipher`, `rsa_signer` and `sqlite` are required.

| Section | Key | Description | Default |
|---------|-----|-------------|---------|
| `core` | `origin` | Repository origin field | `GitHub releases` |
| `core` | `label` | Repository label | `Debian` |
| `core` | `suite` | Distribution suite. The index is served at `/dists/{suite}/`. Must be non-empty, use only ASCII letters, digits, `.`, `_`, `+` or `-`, and not be `.` or `..`; an invalid name fails at startup | `stable` |
| `core` | `version` | Repository version | `0.1.0` |
| `core` | `codename` | Distribution codename. The same index is also served at `/dists/{codename}/`. Same naming rules as `suite` | `cucumber` |
| `core` | `description` | Repository description | `GitHub releases proxy` |
| `core` | `repositories` | List of GitHub repos (owner/repo) | `[]` |
| `github` | `base_url` | GitHub API URL | `https://api.github.com` |
| `github` | `token` | GitHub token. Without it, GitHub allows 60 API requests per hour per IP | optional |
| `github` | `max_retry` | Max HTTP retries | `5` |
| `github` | `timeout` | Request timeout (seconds) | `60` |
| `http_server` | `address` | Bind address | `0.0.0.0` |
| `http_server` | `port` | Bind port | `3000` |
| `pgp_cipher` | `private_key_path` | Path to the PGP private key. Generated at startup if the file is missing, with the armored public key written to `<private_key_path>.pub` | required |
| `pgp_cipher` | `passphrase` | Key passphrase | optional |
| `rsa_signer` | `private_key_path` | Path to the APK signing key (RSA, PKCS#1 PEM). Generated at startup if the file is missing, with the SPKI PEM public key written to `<private_key_path>.pub` | required |
| `rsa_signer` | `key_name` | Key file name that clients store under `/etc/apk/keys/` | `inapt.rsa.pub` |
| `sqlite` | `path` | SQLite database path | required |
| `worker` | `interval` | Sync interval (seconds), must be greater than 0 | `43200` (12h) |
| `worker` | `give_up_after` | Seconds a release is retried after its first recorded download failure; after that it is published without the failing asset. Must be greater than 0 | `604800` (7d) |

Send `SIGHUP` to the process to trigger a synchronization immediately (`kill -HUP <pid>`,
or `docker kill --signal=HUP <container>`). The periodic interval restarts from that point.

### Environment Variables (Tracing)

| Variable | Description | Default |
|----------|-------------|---------|
| `TRACING_MODE` | `console` or `otel` | `console` |
| `TRACING_LEVEL` | Log level filter | `info` |
| `TRACING_CONSOLE_COLOR` | Enable colored output | `true` |
| `TRACING_OTEL_ENDPOINT` | OTLP gRPC endpoint | `http://localhost:4317` |
| `TRACING_OTEL_INTERNAL_LEVEL` | Log level for OpenTelemetry internals | `error` |
| `ENV` | Deployment environment name | `local` |
| `HOST_NAME` | Override system hostname (useful in containers) | System hostname |
| `CONTAINER_ID` | Container ID for container environments | |

#### OpenTelemetry Resource Attributes

When `TRACING_MODE=otel`, the following [OpenTelemetry semantic convention](https://opentelemetry.io/docs/specs/semconv/resource/) resource attributes are automatically set:

| Attribute | Source |
|-----------|--------|
| `service.name` | Package name (`inapt`) |
| `service.version` | Package version |
| `deployment.environment.name` | `ENV` environment variable |
| `telemetry.sdk.name` | `opentelemetry` |
| `telemetry.sdk.language` | `rust` |
| `telemetry.sdk.version` | SDK version |
| `process.pid` | Current process ID |
| `process.executable.path` | Full path to executable |
| `process.executable.name` | Executable filename |
| `process.command_args` | Command line arguments |
| `os.type` | Operating system type |
| `host.name` | `HOST_NAME` env var or system hostname |
| `host.arch` | CPU architecture |
| `container.id` | `CONTAINER_ID` env var (if set) |

#### Example: Console Tracing (Development)

```bash
TRACING_MODE=console TRACING_LEVEL=debug cargo run
```

#### Example: OpenTelemetry with Jaeger

```bash
# Start Jaeger
docker run -d --name jaeger \
  -p 4317:4317 \
  -p 16686:16686 \
  jaegertracing/all-in-one:latest

# Run inapt with OTLP export
TRACING_MODE=otel \
TRACING_OTEL_ENDPOINT=http://localhost:4317 \
ENV=development \
cargo run

# View traces at http://localhost:16686
```

#### Example: Docker/Kubernetes with Container Attributes

```yaml
# docker-compose.yml
services:
  inapt:
    image: inapt:latest
    environment:
      - TRACING_MODE=otel
      - TRACING_OTEL_ENDPOINT=http://otel-collector:4317
      - ENV=production
      - CONTAINER_ID=${HOSTNAME}  # Docker sets HOSTNAME to container ID
      - HOST_NAME=apt.example.com  # Real hostname for identification
```

```yaml
# Kubernetes deployment
spec:
  containers:
    - name: inapt
      env:
        - name: TRACING_MODE
          value: "otel"
        - name: TRACING_OTEL_ENDPOINT
          value: "http://otel-collector.monitoring:4317"
        - name: ENV
          value: "production"
        - name: CONTAINER_ID
          valueFrom:
            fieldRef:
              fieldPath: metadata.uid
        - name: HOST_NAME
          valueFrom:
            fieldRef:
              fieldPath: spec.nodeName
```

## Docker

### Using Docker Compose

This starts a local demo, not a production setup. It serves the `.deb` assets that `jdrouet/inapt` publishes, using `package/config.toml`.

```bash
docker compose up -d --build
docker compose logs -f inapt   # wait for "apt synchro completed"
docker compose run --rm runner apt-get update
docker compose down
```

The demo syncs from GitHub without a token. GitHub allows 60 API requests per hour per IP address for anonymous requests, so repeated `docker compose up` runs can hit this limit. To lift it, set `token` in the `[github]` section of `package/config.toml`. For public repositories, the token needs no scopes.

### Manual Docker Build

Run these commands from the directory that holds `config.toml` and `resources/` from the Quick Start. The container uses that directory as its working directory, so the relative paths in the config resolve to the same files:

```bash
docker build -t inapt .
docker run -p 3000:3000 \
  -v "$PWD:/srv/inapt" \
  -w /srv/inapt \
  inapt
```

inapt writes `inapt.db` and, on first start, `resources/rsa-private-key.pem` into this directory. The container runs as root, so root owns those files.

## Architecture

inapt follows a hexagonal (ports & adapters) architecture:

```
                    ┌───────────────────────────────────┐
                    │           Domain Layer            │
                    │  ┌─────────────────────────────┐  │
                    │  │   AptRepositoryService      │  │
                    │  │   ApkRepositoryService      │  │
                    │  │   - Synchronization         │  │
                    │  │   - Metadata generation     │  │
                    │  │   - Package indexing        │  │
                    │  └─────────────────────────────┘  │
                    └───────────────────────────────────┘
                                      │
        ┌───────────────┬─────────────┼─────────────┬───────────────┐
        ▼               ▼             ▼             ▼               ▼
┌───────────────┐ ┌───────────┐ ┌───────────┐ ┌───────────┐ ┌───────────────┐
│  HTTP Server  │ │  GitHub   │ │ DEB / APK │ │ PGP / RSA │ │    SQLite     │
│    (Axum)     │ │   Client  │ │  Readers  │ │  Signers  │ │   Storage     │
└───────────────┘ └───────────┘ └───────────┘ └───────────┘ └───────────────┘
```

## Development

```bash
# Build
cargo build

# Run tests
cargo test

# Run E2E tests (requires Docker and network access to GitHub)
cargo test --features e2e-docker --test e2e_apt_repository --test e2e_apk_repository

# Format & lint
cargo fmt
cargo clippy

# Generate coverage report
cargo llvm-cov
```

## Roadmap

### High Priority

- [x] Health check endpoint (`/health`) for load balancers and Kubernetes probes
- [ ] Public key endpoint (`/public-key.asc`) to serve GPG key directly
- [ ] ETag/If-None-Match caching against GitHub API for reduced API calls

### Medium Priority

- [ ] Package version retention policy (keep only N latest versions per package)
- [ ] Multiple components support (organize packages beyond `main`)
- [ ] Range proxy mode for private repositories (stream through instead of redirect)
- [ ] Package filtering (include/exclude patterns for .deb files)

### Low Priority

- [ ] PostgreSQL backend option for larger deployments
- [ ] Web UI for repository browsing
- [ ] Webhook support for immediate sync on new GitHub releases

## License

This project is licensed under the **AGPL-3.0**.

For companies or organizations that wish to use this software in a commercial context **without the obligations of the AGPL**, a **commercial license** is available. Please contact us at **contact@jdrouet.fr** for details.
