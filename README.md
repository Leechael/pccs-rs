# pccs-rs

Rust + Tokio replacement for
[Intel PCCS](https://github.com/intel/confidential-computing.tee.dcap.pccs)
(Provisioning Certificate Caching Service). HTTP API is 1:1 with Node PCCS
(SGX v3 + v4, TDX v4) and also provides read-through caches for AMD KDS (`/vcek/`, `/vlek/`), NVIDIA RIM (`/v1/rim/`), and NVIDIA OCSP (`POST /ocsp`), plus stateless proxies for NVIDIA NRAS GPU attestation (`POST /nvidia/nras/attest/gpu` and `POST /nvidia/nras/v4/attest/gpu`).
The cache is RocksDB and survives restart.

Collateral endpoints carry permissive CORS (`Access-Control-Allow-Origin: *`,
`Expose-Headers` covers the Intel issuer-chain/`SGX-TCBm` headers that
browser clients such as dcap-qvl read, `Max-Age: 86400`), and OPTIONS
preflight is answered for those paths: Intel `/sgx/certification/v3|v4` and
`/tdx/certification/v4` collateral reads, AMD `/vcek/` `/vlek/`, NVIDIA
`/v1/rim/`, `/ocsp` and `/nvidia/nras`. All served data is public signed
collateral and auth uses non-ambient `user-token`/`admin-token` headers, so
`*` exposes nothing sensitive; the static value also keeps CDN-cached copies
valid for every origin (no `Vary: Origin`).

Sit it behind Caddy or nginx. This repo does not ship a reverse-proxy config.

## 5-minute kickoff

Intel collateral requires an Intel PCS API key (`Ocp-Apim-Subscription-Key`).
AMD KDS caching needs no API key. Everything else has a built-in default.

### Debian / Ubuntu

`.deb` is built against glibc 2.31 (Debian 11+, Ubuntu 20.04+).

```bash
sudo dpkg -i pccs-rs_<version>_amd64.deb
sudo $EDITOR /etc/pccs-rs/config.toml   # set api_key = "..."
sudo systemctl enable --now pccs-rs
```

Coming from Node PCCS? Import its **configuration** instead of editing by hand
(this does not import its SQLite data):

```bash
sudo pccs-rs config import /opt/intel/sgx-dcap-pccs/config/default.json
sudo systemctl enable --now pccs-rs
```

### From source

```bash
cargo build --release --bin pccs-rs
./target/release/pccs-rs serve --api-key <intel-subscription-key>
```

Listens on `127.0.0.1:8081`. Point Caddy or nginx at that address.

### Check it is up

```bash
curl -sS -D- -o /dev/null http://127.0.0.1:8081/sgx/certification/v4/rootcacrl
```

A live process answers with a `Request-ID` header. Collateral GETs are
unauthenticated; admin / registration routes need tokens (none are set by
default).

## Usage

```text
pccs-rs serve [OPTIONS]                           start the HTTP server
pccs-rs config import <FILE>                      convert a Node pccs.json into TOML
pccs-rs db import-intel <SNAPSHOT> --db-path <DIR>  restore Intel SQLite into a fresh RocksDB
```

`serve` loads `--config` / `PCCS_CONFIG` if set, otherwise
`/etc/pccs-rs/config.toml` when that file exists. CLI flags override the file,
which overrides built-in defaults. A named or auto-selected file that cannot
be read or parsed is fatal.

Common flags (all have `PCCS_*` env equivalents):

```bash
pccs-rs serve \
  --config /etc/pccs-rs/config.toml \
  --host 127.0.0.1 \
  --port 8081 \
  --api-key <intel-subscription-key> \
  --db-path /var/lib/pccs-rs \
  --cache-mode lazy
```

`--uri` is the **upstream** this cache fills from — Intel PCS, or another
PCCS. It must never be this service's own public hostname: a cache miss would
call back into pccs-rs and recurse. Startup warns when the `uri` host looks
like the bind address.

Direct TLS: `pccs-rs serve --https --cert certs/file.crt --key certs/private.pem`.
Prefer terminating TLS on Caddy or nginx.

`config import` writes `/etc/pccs-rs/config.toml` by default (`--to` to
override). An existing destination is updated in place: keys present in the
JSON are overwritten, other keys and comments are kept.

### Restore Intel PCCS data

```bash
pccs-rs db import-intel /protected/pccs-snapshot.db --db-path /persistent/pccs-rs/cache
```

Use a standalone `VACUUM INTO` snapshot, not the live SQLite file. The importer
supports Intel `db_version=5` / `api_version=4`, opens the source read-only,
retains complete certificate pools, raw-TCB mappings and original signed bodies,
and publishes only a verified fresh store. Existing destinations are rejected.
Run it as the database's runtime owner; the parent must exist and the destination
must not. Snapshots/Manifests are registration credentials: keep them private.

Normal startup never discovers fixture files. Development fixtures require an
explicit `--seed <FILE>`; a missing file is fatal. `--no-seed` disables even an
explicit seed and is set by the packaged systemd/Docker commands.

## Configuration

The packaged file only needs `api_key`. Uncomment anything else to override.

```toml
api_key = ""
db_path = "/var/lib/pccs-rs"

# host = "127.0.0.1"
# port = 8081
# https = false
# cert = "certs/file.crt"
# key = "certs/private.pem"
# cache_mode = "lazy" # lazy | offline | req
# uri = "https://api.trustedservices.intel.com/sgx/certification/v4/"
# amd_kds_uri = "https://kdsintf.amd.com"
# amd_kds_cache_ttl_seconds = 2592000 # 30 days
# nvidia_rim_uri = "https://rim.attestation.nvidia.com"
# nvidia_rim_cache_ttl_seconds = 2592000 # 30 days
# nvidia_nras_uri = "https://nras.attestation.nvidia.com"
# nvidia_ocsp_uri = "https://ocsp.ndis.nvidia.com"
# nvidia_ocsp_max_ttl_seconds = 86400 # 24 hours
# nvidia_ocsp_default_ttl_seconds = 3600 # 1 hour
# readthrough_max_entries_per_kind = 10000 # AMD KDS, NVIDIA RIM and NVIDIA OCSP each
# proxy is not supported; a non-empty value refuses to start.
# refresh_schedule = "0 0 1 * * *"
# user_token_hash = ""
# admin_token_hash = ""
# log_level = "info"
# max_request_body_size = "2MB"
# request_timeout_seconds = 60
# headers_timeout_seconds = 30
# keepalive_timeout_seconds = 60
# upstream_max_concurrent = 64
# upstream_max_attempts = 6
# upstream_pool_idle_seconds = 60
# Intel PCS + LAZY only: re-fetch a known platform's PCK cert pool when a GET
# asks for a raw TCB the pool has never seen. Default true.
# pool_refetch_on_new_tcb = true
# Minimum seconds between two such re-fetches for one platform. Default 86400.
# pool_refetch_interval_seconds = 86400
# Re-fetch known platform pools during the scheduled refresh. Default true.
# scheduled_pool_refresh = true
# rocksdb_block_cache_mb = 8
# rocksdb_write_buffer_mb = 64
# rocksdb_max_write_buffers = 2
# rocksdb_max_open_files = -1
```

- Default Intel upstream is Intel PCS. The AMD KDS host defaults to
  `https://kdsintf.amd.com`. Request paths under `/vcek/` and `/vlek/` are
  forwarded unchanged. A legacy `.../vcek/v1` or `.../vlek/v1` suffix on the
  configured host is stripped.
- AMD KDS and NVIDIA RIM responses are cached for 30 days by default. Only
  successful `200` responses are stored; the full upstream URL, including the
  query string, is the cache key.
- `amd_kds_cache_ttl_seconds` is an upper bound, including for entries saved
  by older releases. A VCEK or VLEK certificate must be within its
  `notBefore`–`notAfter` window, as must every certificate in a PEM chain.
  A CRL must be within `thisUpdate`–`nextUpdate` and less than seven days old
  in the cache. At the end of a window the entry is no longer served. An
  out-of-window upstream response yields 502. Unreadable material or a CRL
  without `nextUpdate` is relayed but not stored. These are time checks, not
  signature verification.
- In LAZY mode, the scheduled sweep tries to refresh still-current AMD
  entries within 48 hours of their signed expiry or the seven-day CRL cap.
  A failed refresh leaves the existing copy usable only until its original
  deadline. The configured TTL alone does not trigger background traffic for
  unused chip IDs. REQ and OFFLINE only sweep expired entries.
- The NVIDIA RIM host defaults to `https://rim.attestation.nvidia.com`.
  Request paths under `/v1/rim/` are forwarded unchanged. A legacy `.../v1/rim`
  suffix on the configured host is stripped.
- The NVIDIA OCSP host defaults to `https://ocsp.ndis.nvidia.com`.
  `POST /ocsp` with `Content-Type: application/ocsp-request` is a read-through
  cache. The cache key is the SHA-256 of the full DER `requestList` (every
  CertID plus any `singleRequestExtensions`); `requestExtensions` are not part
  of the key, so requests that differ only in their OCSP nonce share one
  entry and are served from it, including in `req` and `offline` mode. A cached
  response carries the responder nonce of the request that filled it. This
  matches NVIDIA's Trust Outpost relying-party policy
  (`allow_trust_outpost_ocsp.rego`), which accepts a cached OCSP response whose
  nonce does not match; freshness is still guaranteed by the nonce in the GPU
  attestation evidence. Verifiers behind this proxy must use that policy.
  Entries expire at the
  signed `nextUpdate` (capped by `nvidia_ocsp_max_ttl_seconds`); responses
  without `nextUpdate` expire `nvidia_ocsp_default_ttl_seconds` (default one
  hour) after `thisUpdate`. Expired OCSP is never served. A response with an
  `unknown` certificate status (in any of its SingleResponses) is relayed but
  not stored; `good` and `revoked` are cached. This is the missing piece
  for using pccs-rs as a dstack `nvidia_attestation_proxy_url`.
- Each read-through kind (AMD KDS, NVIDIA RIM, NVIDIA OCSP) keeps at most
  `readthrough_max_entries_per_kind` entries (default 10000; CLI
  `--readthrough-max-entries-per-kind`, env
  `PCCS_READTHROUGH_MAX_ENTRIES_PER_KIND`; a value below 1 is treated as 1).
  When a kind is full, writing a new entry evicts the oldest-written one
  (FIFO); refreshing an existing entry renews its age. Expiry and the daily
  sweep still remove entries earlier.
- The NVIDIA NRAS host defaults to `https://nras.attestation.nvidia.com`.
  `POST /nvidia/nras/attest/gpu` is a **stateless CORS proxy** to
  `{host}/v3/attest/gpu`. `POST /nvidia/nras/v4/attest/gpu` is the same proxy
  for `{host}/v4/attest/gpu` (newer GPU evidence and a client-supplied
  `claims_version`, for example `"4.0"`). The JSON body is passed through
  unchanged. Responses are nonce-bound and are **not** stored in RocksDB.
  `Cache-Control: no-store` is applied to every `/nvidia/nras` response (and
  its preflight), including extractor errors and `413`.
  Examples:
  `curl -sS -X POST http://127.0.0.1:8081/nvidia/nras/attest/gpu -H 'Content-Type: application/json' -d '{"nonce":"…","evidence_list":[…]}'`
  `curl -sS -X POST http://127.0.0.1:8081/nvidia/nras/v4/attest/gpu -H 'Content-Type: application/json' -d '{"nonce":"…","evidence_list":[…],"claims_version":"4.0"}'`
- `api_key` is sent where Node sends it: on `pckcerts`, and on every request
  to `https://validation.api.trustedservices.intel.com/`. Never on CRL
  downloads.
- `proxy` is not supported. Startup fails if it is set.
- `refresh_schedule` is a 6-field cron (seconds first). Default: daily 01:00.
- SIGINT / SIGTERM shuts down gracefully (10s for in-flight requests) and
  closes RocksDB.

### Tokens

There is no default token. Empty or malformed `user_token_hash` /
`admin_token_hash` logs an ERROR at startup and every guarded request answers
`401`. Tokens are SHA-512 hex of the raw header value:

```bash
printf '%s' '<token>' | shasum -a 512
```

| Header        | Guards |
|---------------|--------|
| `user-token`  | `POST /platforms` |
| `admin-token` | `GET /platforms`, `PUT /platformcollateral`, `GET\|POST /refresh`, `PUT /appraisalpolicy` |

Collateral GETs are unauthenticated. `--dev-tokens` enables built-in hashes
for the raw tokens `user` / `admin` and logs a warning. Never in production.

### Timeouts and upstream limits

| CLI | env | TOML | default |
|-----|-----|------|---------|
| `--request-timeout-seconds` | `PCCS_REQUEST_TIMEOUT_SECONDS` | `request_timeout_seconds` | 15 |
| `--headers-timeout-seconds` | `PCCS_HEADERS_TIMEOUT_SECONDS` | `headers_timeout_seconds` | 10 |
| `--keepalive-timeout-seconds` | `PCCS_KEEPALIVE_TIMEOUT_SECONDS` | `keepalive_timeout_seconds` | 60 |
| `--upstream-max-concurrent` | `PCCS_UPSTREAM_MAX_CONCURRENT` | `upstream_max_concurrent` | 64 |
| `--upstream-max-attempts` | `PCCS_UPSTREAM_MAX_ATTEMPTS` | `upstream_max_attempts` | 6 |
| `--upstream-pool-idle-seconds` | `PCCS_UPSTREAM_POOL_IDLE_SECONDS` | `upstream_pool_idle_seconds` | 60 |

`request_timeout_seconds` bounds **receiving** a request (headers + body),
matching Node's `server.requestTimeout`. It does not cancel the handler: a
LAZY miss may wait on a 120s upstream budget, and `/refresh` walks the whole
cache.

`keepalive_timeout_seconds` is how long an idle client connection is held
open. Keep it at least as long as the reverse proxy's idle timeout (Caddy
defaults to 90s). `headers_timeout_seconds` only bounds a freshly accepted
connection.

Upstream requests: 120s total, 10s connect, 16 MiB response cap,
`upstream_max_attempts` tries (429/503 retried at most twice, honouring
`Retry-After`).

### Running behind a CDN

Intel collateral (TCB info, QE/QVE identity, PCK CRL, root CA CRL) is the same
few hundred objects for every client, so a CDN can serve most of it. By
default pccs-rs sends no `Cache-Control`, so nothing is cached. Opt in with:

| CLI | env | TOML |
|-----|-----|------|
| `--collateral-cache-max-age` | `PCCS_COLLATERAL_CACHE_MAX_AGE` | `collateral_cache_max_age_seconds` |

With `N` set, `GET`/`HEAD` on these routes (SGX v4 and v3, TDX v4: `tcb`,
`qe/identity`, `qve/identity`, `pckcrl`, `rootcacrl`) answer `200` with
`Cache-Control: public, max-age=N` and every other status with
`Cache-Control: no-store`, so a CDN never keeps a 404 or 5xx. The configured
value replaces any `Cache-Control` the response already carried. Unset keeps
today's behaviour; `0` is treated as unset (a startup warning is logged).

The Intel setting does not apply to `/pckcert`, AMD, NVIDIA, `/healthz`,
admin or write routes. AMD KDS GET/HEAD responses, including errors, always
send `Cache-Control: no-store` so the origin checks validity on every request.
Keep Cloudflare Cache Rules for `/vcek/*` and `/vlek/*` on bypass or honor
origin headers. If these paths were previously cached, remove any forced Edge
TTL and purge those objects once: new headers do not evict existing copies.
Check repeated requests for `no-store` and no `CF-Cache-Status: HIT`.

Cloudflare does not cache extensionless paths by default, so a Cache Rule is
required: match `GET` on `/sgx/certification/*` and `/tdx/certification/*`,
mark it eligible for cache, set Edge TTL to "use cache-control header if
present", and do not cache when the origin sends `no-store`. Exclude
`/pckcert` if you want to be explicit; the origin never marks it cacheable.

Trade-off: the CDN TTL adds up to `N` seconds on top of the cache refresh
interval before a new TCB info or CRL is visible to clients. Values between
600 and 1800 are a reasonable start.

### Caching modes

| Mode | GET miss | POST /platforms | Refresh | NRAS `POST /nvidia/nras/attest/gpu` and `POST /nvidia/nras/v4/attest/gpu` |
|------|----------|-----------------|---------|--------------------------------------|
| **LAZY** | Fetch upstream, store, return. v3 miss → 410. | Fill if unknown; a failed fill fails the POST | Allowed | Proxy online, not cached |
| **REQ** | `/pckcert` → 461 if unknown; other GETs → 404 | Queue, fill, drop this platform's row | Allowed | Proxy online, not cached |
| **OFFLINE** | Same as REQ. Never calls upstream. | Queue only | 503 | `503`, zero network |

A `/pckcert` miss for a *known* platform first runs PCK cert selection
against the cached pool. Concurrent misses on the same key are de-duplicated.
`GET\|POST /refresh` is serialised.

### RocksDB memory

| CLI | env | TOML | default |
|-----|-----|------|---------|
| `--rocksdb-block-cache-mb` | `PCCS_ROCKSDB_BLOCK_CACHE_MB` | `rocksdb_block_cache_mb` | 8 |
| `--rocksdb-write-buffer-mb` | `PCCS_ROCKSDB_WRITE_BUFFER_MB` | `rocksdb_write_buffer_mb` | 64 |
| `--rocksdb-max-write-buffers` | | `rocksdb_max_write_buffers` | 2 |
| `--rocksdb-max-open-files` | | `rocksdb_max_open_files` | -1 |

## Debian package

Release artifacts: `pccs-rs_<version>_amd64.deb` plus a tarball.

The package installs:

| Path | What |
|------|------|
| `/usr/bin/pccs-rs` | binary |
| `/etc/pccs-rs/config.toml` | conffile; dpkg will not overwrite local edits |
| `/lib/systemd/system/pccs-rs.service` | unit |

The unit uses `DynamicUser=yes` and `StateDirectory=pccs-rs`, so RocksDB
lands in `/var/lib/pccs-rs`. It binds `127.0.0.1:8081` unless you change
`host` / `port`. An in-place upgrade restarts the unit if it was running.
`dpkg --purge` removes `/var/lib/pccs-rs` and `/var/lib/private/pccs-rs`.

Caddy / nginx stay outside this package.

## Development

[prek](https://prek.j178.dev) runs the same hooks locally and in CI:
trailing whitespace, EOF, YAML/TOML/JSON, merge conflicts, large files,
line endings, and `cargo fmt --all`.

```bash
# once per clone
prek install

# run every hook on the whole tree
prek run --all-files

cargo fmt --check --all
cargo test
cargo build --release
```

`prek install` writes Git hooks into `.git/hooks`. A commit that fails a hook
is rejected; formatters that rewrote files need a `git add` and a retry.
CI runs `cargo fmt --check --all` and `prek run --all-files` on every PR.

### Benchmarks

```bash
./scripts/bench.sh
```

Or:

```bash
cargo build --release --bin pccs-rs --bin loadgen
./target/release/pccs-rs serve --http --port 18081 --db-path /tmp/pccs-bench --uri '' --seed fixtures/seed.json &
./target/release/loadgen --url http://127.0.0.1:18081 --duration 5 --concurrency 32
```

Local dumps go to `compare/out/` (gitignored). Mix is 70% `/pckcert` /
20% `/tcb` / 10% `/qe/identity` against seeded v4 data.

RocksDB RSS measured **27.1 MiB** on a 5s HTTP cache-hit bench (32 conc,
135k rps) with the shipped defaults. Node vs Rust compare:
[`docs/compare-results.md`](docs/compare-results.md).

## Caching details

In every mode a `/pckcert` miss for a known platform first runs PCK cert
selection locally; only if that fails does LAZY go upstream and REQ / OFFLINE
answer 404. A CRL or TCB-info refresh the upstream cannot satisfy is a `503`.

In REQ mode, TCB levels Intel reports as `"Not available"` are written to the
registration queue with state `1`, readable via `GET /platforms?source=reg_na`.

Intel PCS uses `pckcerts` + in-memory PCK selection; a PCCS upstream is a
single GET. Intel has no `rootcacrl` route: the URL is taken from the Intel
root CA CRL Distribution Point, falling back to
`https://certificates.trustedservices.intel.com/IntelSGXRootCA.der`.

Accepted sockets get `TCP_NODELAY` and 60s `SO_KEEPALIVE`. Upstream sockets
get the same, plus a pool of up to `upstream_max_concurrent` idle connections
per host, dropped after `upstream_pool_idle_seconds` (0 disables pooling).

### RocksDB key layout

`{type-prefix}{cityhash128(canonical fields) hex}` — keys lowercase. Values
JSON.

| Prefix | Canonical fields | Value |
|--------|------------------|-------|
| `platform/` | qeid / pceid | whole PCK cert pool + fmspc, ca, enc_ppid, platform_manifest, issuer chain, known raw TCB levels |
| `pckcert/` | qeid / pceid / cpusvn / pcesvn | selected PEM + SGX-TCBm, FMSPC, CA, issuer chain |
| `tcb/` | sgx\|tdx / version / fmspc / update | TCB JSON + issuer chain |
| `identity/` | qe\|qve\|tdqe / version / update | identity JSON + issuer chain |
| `pckcrl/` | ca | CRL bytes + issuer chain |
| `rootcacrl` | (literal) | CRL bytes |
| `crl/` | uri | CRL bytes |
| `amd-kds/` | complete upstream URL | response bytes, content headers, fetch time |
| `nvidia-rim/` | complete upstream URL | response bytes, content headers, fetch time |
| `nvidia-ocsp/` | SHA-256 hex of the DER `requestList` (not CityHash) | response bytes, content type, fetch time, expiry |
| `appraisal/` | fmspc | policy list (GET joins defaults) |
| `preg/` | qeid / pceid / cpusvn / pcesvn | registration queue |

Every read re-checks the stored record against the key it was fetched with; a
mismatch is a miss. Writes that Intel wrapped in a SQL transaction use a
RocksDB `WriteBatch`.

Databases written before `platform/` have `pckcert/` records but no platform
records. `GET /platforms?source=[fmspc]` is empty until platforms are
re-registered, re-seeded, supplied via `PUT /platformcollateral`, or — in
LAZY — fetched on first request. Exact-key `pckcert/` hits still work.
REQ / OFFLINE answer `461` for those platforms until refilled.

## What is implemented

- All 30 default v4 routes (SGX v3 + v4 + TDX v4), mounted at
  `/sgx/certification/v3`, `/sgx/certification/v4`, and `/tdx/certification/v4`
- AMD KDS-compatible `GET /vcek/{*path}` and `GET /vlek/{*path}` (VCEK, VLEK,
  `cert_chain`, and `crl`), forwarding path and query to the configured AMD KDS
  host (`amd_kds_uri`, default `https://kdsintf.amd.com`)
- NVIDIA RIM-compatible `GET /v1/rim/{*path}`, forwarding path and query to
  `rim.attestation.nvidia.com`
- NVIDIA OCSP cache `POST /ocsp` → `ocsp.ndis.nvidia.com` (nonce is not part of the key;
  expires at `nextUpdate`; non-LAZY miss is 404)
- NVIDIA NRAS CORS proxy `POST /nvidia/nras/attest/gpu` →
  `nras.attestation.nvidia.com/v3/attest/gpu` (no persistence; OFFLINE is 503)
- NVIDIA NRAS CORS proxy `POST /nvidia/nras/v4/attest/gpu` →
  `nras.attestation.nvidia.com/v4/attest/gpu` (same stateless behavior; JSON
  body including `claims_version` is passed through)
- Collateral-scoped CORS (`Access-Control-Allow-Origin: *` on Intel/AMD/
  NVIDIA collateral responses, OPTIONS preflight answered on those paths,
  `Expose-Headers` covers the Intel issuer-chain and `SGX-TCBm` headers) for
  browser clients such as dcap-qvl. Node PCCS sends no CORS headers at all;
  this is an intentional addition.
- Auth, Request-ID (always freshly generated), v3 Warning, Intel headers,
  `text/html` error bodies, body limit (413 `Content too large.`),
  `x-powered-by` not set
- LAZY / REQ / OFFLINE, real upstream client, cron refresh
- `POST /platforms` (JSON **object** only; arrays are `400`), `GET /platforms`
  (`reg` / `reg_na` / `[fmspc,…]`)
- `PUT /platformcollateral`, validated against
  `PLATFORM_COLLATERAL_SCHEMA_V3` / `_V4`
- `GET|POST /refresh` (`type=certs` re-fetches each platform's pool)
- `PUT|GET /appraisalpolicy` (SHA-384 id, upsert by id, one default per fmspc)
- Full PCK cert selection: TCB is read from the certificate, never from
  `tcbm`; PCESVN is a full integer
- Platform registration by `platform_manifest`
- Duplicated query parameters take the first value; signed TCB-info /
  enclave-identity bodies are stored and returned byte-for-byte

## License

Apache License 2.0. See [LICENSE](LICENSE).
