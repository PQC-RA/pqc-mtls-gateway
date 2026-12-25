<div align="center">

# PQC mTLS Gateway

**A production-shaped API gateway where the key exchange *and* both peers' authentication are post-quantum.**

X25519MLKEM768 or SecP384r1MLKEM1024 key agreement · ML-DSA-65 mutual authentication · native OpenSSL 3.5.10 LTS · no OQS

[![bring-up](https://github.com/PQC-RA/pqc-mtls-gateway/actions/workflows/bring-up.yml/badge.svg)](https://github.com/PQC-RA/pqc-mtls-gateway/actions/workflows/bring-up.yml)
[![checks](https://github.com/PQC-RA/pqc-mtls-gateway/actions/workflows/checks.yml/badge.svg)](https://github.com/PQC-RA/pqc-mtls-gateway/actions/workflows/checks.yml)
[![licence](https://img.shields.io/badge/licence-AGPL--3.0--only-A6391A)](LICENSE)
[![OpenSSL](https://img.shields.io/badge/OpenSSL-3.5.10-37414E)](https://openssl-library.org/)
[![FIPS 203/204](https://img.shields.io/badge/FIPS-203%20%C2%B7%20204-37414E)](https://csrc.nist.gov/pubs/fips/204/final)

*Artifact for the IEEE CSCN 2026 paper. Every figure below is reproducible from this repository.*

</div>

---

ML-KEM and ML-DSA are finalised and native in OpenSSL 3.5 onward, so the components exist. What is
poorly characterised is a **complete** deployment: post-quantum key exchange **and** post-quantum
authentication on **both** peers, with those certificates traversing a production edge.

This is one, measured. It terminates TLS 1.3 at an OpenResty edge linked against an unmodified,
side-installed OpenSSL 3.5.10 (LTS), with **no OQS provider and no patched library**. It enforces mTLS
with CRL revocation, and hands a short-lived attested identity to backends that do not need to be
post-quantum capable at all.

> [!NOTE]
> **The cryptography is not the expensive part. Size is.** CPU cost is about 2.9× a classical
> baseline; the handshake carries 9.3× the bytes. Everything that actually broke in this deployment
> broke on size, or on a policy that was never enforced. See [What breaks](#what-breaks).

---

## Results at a glance

Measured on the reference testbed: one LXC guest, i9-11950H (8 cores), 8 GiB, Ubuntu 24.04,
OpenSSL 3.6.2. Two campaigns are quoted and every row says which it belongs to: the camera-ready
run of **2026-08-04**, whose raw data is in `bench/2026-08/results/`, and the reference run of
**2026-07-30**, recorded in [`bench/EXPECTED-RESULTS.md`](bench/EXPECTED-RESULTS.md). Absolute
timings scale with the host; **byte counts and enforcement behaviour do not**, and those are the
figures to compare first.

| | Value | Configuration it belongs to |
|---|---:|---|
| Median TLS handshake, full edge | **4.26 ms** | live gateway with SNI, N=200, `time_appconnect − time_connect`, fresh process per connection · 2026-07-30 |
| Single-core CPU vs classical | **2.90×** | paired `s_server`/`s_time`, one core, resumption off, 9 windows · 2026-08-04 |
| Handshake bytes vs classical | **9.3×** | 21,277 vs 2,285 B, controlled arms, leaf-only both ways |
| ML-DSA-65 client leaf | **6,134 B** | DER on the wire |
| …URL-escaped into an HTTP header | **9,050 B** | past the 8,192 B default single-header buffer |
| Server flight, no staple | **11,071 B** | fits TCP's initial window (IW10 = 14,480 B) |
| Server flight, stapled | **20,540 B** | does not; costs **+51 ms ≈ 1 RTT** at 50.1 ms RTT |
| Client chain as deployed | **22,481 B** | full chain *including the root* |
| …leaf-only | **21,682 B** | RFC 8446 §4.4.2 permits omitting a trust anchor, a 35 % saving |

The CPU ratio is run-dependent: seven measurements across three hosts span **2.1×–3.1×**, so read
it as indicative. The mechanism behind it is not: swapping the hybrid group for standalone
ML-KEM-768 moves the CPU-normalised rate by ≈4 %, so the cost is dominated by **ML-DSA-65
authentication, not key exchange**.

The staple penalty is deliberately stated as a duration and a round trip rather than a percentage. A ratio
taken with a stopwatch that includes more shared network time reports a different number for the
same system. Durations and round-trip counts survive a change of instrument.

---

## Architecture

```mermaid
flowchart LR
  C["mTLS client<br/>ML-DSA-65 certificate"]
  GW["PQC Gateway<br/>OpenResty 1.31 · OpenSSL 3.5.10<br/>TLS termination · Lua policy"]
  BE["Backend service<br/>need not be PQ-capable"]

  subgraph CP["control plane"]
    MA["management-api<br/>certs · policy · audit"]
    RD[("redis<br/>policy + tokens")]
  end

  subgraph PK["PKI plane"]
    CU["pqc-ca-custodian<br/>only holder of the intermediate key,<br/>only writer of CA state, issues CRLs"]
    OC["ocsp-pq"]
    PD["pki-dist<br/>serves CA certs and CRLs<br/>to relying parties"]
  end

  KS[("custodian's own key and state<br/>mounted into no other container")]
  PUB[("public CA files<br/>chains · CRLs · no keys")]

  C -->|"X25519MLKEM768 · ML-DSA-65<br/>TLS 1.3 mutual auth"| GW
  GW -->|"RS256 JWT: CN · fingerprint · 60 s"| BE
  MA -->|"internal TLS :8081<br/>JWKS fetch and HMAC route push"| GW
  MA --> RD
  MA -->|"HMAC · sign · revoke"| CU
  GW -->|"staple fetch :9080"| OC
  CU --- KS
  CU -->|"publishes"| PUB
  PUB -.->|"trust bundle and CRL,<br/>read-only mount"| GW
  PUB -.-> PD
  PUB -.-> OC

  style GW fill:#37414E,stroke:#37414E,color:#ffffff
```

Seven services across four bridge networks. **One container, `pqc-ca-custodian`, holds the
intermediate CA key and is the only writer of CA state** (index, serial, CRL number, issued
certificates), on host directories mounted into no other container (ADR-024). It signs, records
revocations and issues every intermediate CRL itself: inside each revocation, daily, and at start.
It publishes the CA certificates and CRLs to a separate public directory that the gateway,
`ocsp-pq` and `pki-dist` mount read-only; nothing private is in it, so nothing needs masking. The
management API has no CA filesystem access at all; it goes through the custodian over an
HMAC-authenticated internal API. Note what the diagram shows as a store rather than a service: the
gateway does not fetch its trust bundle or its CRLs over the network, it reads them from that
public directory.

| Service | Role |
|---|---|
| `gateway` | OpenResty edge: PQC TLS termination, mTLS, CRL check, routing, JWT minting |
| `management-api` | NestJS control plane: certificate lifecycle, routing policy, CRL, audit |
| `pqc-ca-custodian` | The **only** holder of the intermediate CA key and the only writer of CA state; signs, revokes, issues every intermediate CRL and publishes the public CA files |
| `redis` | Durable routing-policy and enrollment-token store; refuses to start under `NODE_ENV=production` if absent |
| `ocsp-pq` | OCSP responder over the ML-DSA-65 chain, from the custodian's index snapshot |
| `pki-dist` | Serves CA certificates and CRLs over HTTP, unprivileged |
| `shadow-mock` | Bundled test backend, **dev only**, removed by `./scripts/teardown.sh --test-only` |

The management API is a separate repository, consumed here as a digest-pinned image:
[`PQC-RA/pqc-mtls-management-api`](https://github.com/PQC-RA/pqc-mtls-management-api). A plain
`git clone` of this repo is enough to deploy, with no submodules and no `--recursive`.

---

## Quick start

**Prerequisites:** a Linux host (Ubuntu 22.04 / 24.04 recommended) and root. Docker, Compose v2 and
the build toolchain are installed by the deploy script if missing.

```bash
git clone https://github.com/PQC-RA/pqc-mtls-gateway.git
cd pqc-mtls-gateway
sudo ./scripts/deploy.sh
```

Then confirm the handshake is genuinely post-quantum on both sides:

```bash
# sudo, because only root can read the admin key
echo | sudo OPENSSL_CONF=/etc/ssl/openssl.cnf /opt/openssl/bin/openssl s_client \
  -connect 127.0.0.1:443 -CAfile /var/lib/pqc-ca-public/ca-chain.crt \
  -cert ./admin-cert/gateway-admin.crt -key ./admin-cert/gateway-admin.key -tls1_3 2>&1 \
  | grep -E 'Negotiated|Peer signature'
# Peer signature type: mldsa65
# Negotiated TLS1.3 group: X25519MLKEM768
```

<details>
<summary><b>What <code>deploy.sh</code> actually does</b></summary>

1. **Fetches the base images**, PQ OpenSSL and OpenResty at the versions in `docker/base/versions.env`, by the digests in
   `base.lock`. Compiles an image from source instead if its pull is unavailable, or if
   `base.lock` names another version of it than `versions.env`; the build output shows it. CI
   checks that the two files agree (`scripts/check-base-pins.sh`).
2. **Installs PQ OpenSSL** to `/opt/openssl-<ver>`, aliased `/opt/openssl`, the path everything else
   resolves.
3. **Bootstraps the PKI**: ML-DSA-65 root → intermediate → server cert, OCSP cert, CRLs. The
   server IP is auto-detected into the certificate SAN. Skipped if a PKI already exists.
4. **Issues a bootstrap admin certificate** to `./admin-cert/` and writes its SHA-256 fingerprint
   into `ADMIN_CERT_FINGERPRINTS` in `.env`. No manual fingerprint step.
5. **Generates gateway secrets**, the RSA-2048 JWT signing keys, the ML-DSA-65 admin key
   (`admin-v2`) and the control-plane HMAC.
6. **Builds the images and starts the stack.**

Useful flags: `--server-ip IP` overrides SAN auto-detection; `--rebuild-artifacts` ignores the
published base image and builds PQ OpenSSL from source.

</details>

---

## What breaks

Three operational failure modes this deployment hit, all in the middleware rather than in the
cryptography, and **all three invisible to a configuration test and a health check**. They are the
subject of the paper; the harness in `bench/` reproduces the evidence for each.

### 1 · Application: certificate size overruns default header buffers

An ML-DSA-65 client certificate is 6,134 B. URL-escaped into a proxy header it becomes **9,050 B**,
past the **8,192 B** default single-header buffer of nginx *and* of the nginx backend behind it.

> **How it hides.** The TLS handshake succeeds. The failure surfaces only as a generic `HTTP 400`,
> with no mention of size, before any application logic runs. 100 % of authenticated requests fail
> while every component reports itself healthy.

**Fix.** `large_client_header_buffers 4 32k` at *every* hop that parses the header, paired with a
request-header timeout, since a larger buffer widens the slow-header DoS surface. The structural fix
is to keep certificates out of headers entirely, which is what this deployment now does. The
per-route `sendRawCert` option re-enables the old path for testing.

This is not an nginx quirk. Apache's `LimitRequestFieldSize` defaults to 8190, and comparable limits
across proxies, load balancers, WAFs and API gateways were all calibrated for 1–2 KB classical
certificates.

### 2 · Authentication: a post-quantum CA does not give post-quantum authentication

Chain validation checks that a leaf is *signed by* a trusted CA. It never constrains the leaf's
**own** subject key: in RFC 5280 path validation the subject key algorithm is an *output*, never an
input to a check. So an RSA-2048 client certificate issued by the legitimate ML-DSA-65 intermediate
chain-validates perfectly. TLS 1.3 client authentication is also algorithm-agile, so a server that
does not restrict the accepted signature algorithms advertises classical options in its
`CertificateRequest`.

> **How it hides.** An *invalid* directive is caught loudly: the configuration test fails and the
> worker refuses to start. An *omitted* one is not: it passes validation, starts, and runs
> unrestricted.

**The fix takes two enforcement points, not one.** At the handshake:

```nginx
ssl_conf_command ClientSignatureAlgorithms ML-DSA-65;
```

and a key-algorithm check at issuance. Either alone leaves a path open.
`bench/check-negative-controls.sh` mints an RSA and an EC leaf that the issuance path refuses to
produce, signing each out-of-band **with the real intermediate key**. It then routes that
certificate, so that any refusal is attributable to TLS rather than to policy, and asserts that the
handshake rejects it. A compliant client, offered ML-DSA-65 only, withholds its classical
certificate, so that refusal does not reach the guard itself. `bench/test8b/` does: a test-only
OpenSSL client, patched to send the classical certificate anyway, must be refused by the gateway,
and a plain `s_server` with the same certificate and CA must accept it without the guard and
refuse it with `-client_sigalgs ML-DSA-65`.

### 3 · Transport: OCSP stapling costs a round trip, not only bytes

Stapling works correctly for the ML-DSA-65 chain; the frequent claim that it does not is wrong. What
it costs is a round trip. The staple adds **9,469 B**, dominated by the embedded signer certificate,
taking the server's opening flight from 11,071 to **20,540 B**, past TCP's initial congestion window
(IW10 = 10 × 1448 = **14,480 B**).

> **How it hides.** Nothing fails. Every response is correct; the deployment simply pays one extra
> round trip, **+51 ms** at a measured 50.1 ms RTT. Invisible on a LAN, and it never appears in any
> log.

The packet capture in [`bench/2026-08/results/staple-cwnd.pcap`](bench/2026-08/results/staple-cwnd.pcap)
shows the flight stall at exactly 14,480 B and resume one round trip later.

**Fix.** The penalty belongs to the window, not to the algorithm. Raising `initcwnd` removes it, and
so does not stapling. The trade is revocation freshness against one round trip.

> **The rule all three share:** verify a security control by **observing the protocol**, not by
> reading the configuration.

---

## Issuing client certificates

In both modes the operator generates their own ML-DSA-65 key pair locally, so **the private key never
leaves the machine.**

<details open>
<summary><b>Admin-direct</b>: you hold admin credentials, and the enrollment token is created for you</summary>

```bash
sudo PQC_GATEWAY=https://127.0.0.1 \
PQC_CA_CHAIN=/var/lib/pqc-ca-public/ca-chain.crt \
PQC_ADMIN_CERT=./admin-cert/gateway-admin.crt \
PQC_ADMIN_KEY=./admin-cert/gateway-admin.key \
./scripts/issue-cert.sh <cn> <backend-url>
```

Passing a backend URL also creates the routing policy in the same step. With `sudo`, only root can
read the new key in `certs/<cn>/`, so run the test commands the script prints as root too.

**From a remote machine**, copy the admin credentials, the CA chain and the script:

```bash
scp root@<server>:<repo>/admin-cert/gateway-admin.{crt,key} .
scp root@<server>:/var/lib/pqc-ca-public/ca-chain.crt .
scp root@<server>:<repo>/scripts/issue-cert.sh .
chmod 600 gateway-admin.key

PQC_GATEWAY=https://<server-ip> PQC_CA_CHAIN=./ca-chain.crt \
PQC_ADMIN_CERT=./gateway-admin.crt PQC_ADMIN_KEY=./gateway-admin.key \
  ./issue-cert.sh <cn> <backend-url>
```

The **:8443 enrollment listener** presents the same ML-DSA-65 server certificate as `:443`, so
`ca-chain.crt` verifies both. `PQC_ENROLL_CA` overrides the chain used for `:8443` only; it is
needed only against a gateway that still runs the older classical `:8443` configuration.

</details>

<details>
<summary><b>Self-enrollment</b>: the operator has no admin credentials</summary>

An admin pre-issues a CN-constrained token out-of-band:

```bash
curl -sk --cacert $CA_CHAIN --cert $ADMIN_CERT --key $ADMIN_KEY -H "X-PQC-CSRF: 1" \
  -X POST "https://<server>/admin/certs/enrollment-tokens?cn=<cn>&ttl=86400"
# → { "token": "enroll_...", "expiresAt": ..., "allowedCn": "<cn>", "profile": "legacy" }
```

Without `&profile=` the token follows `DEFAULT_ENROLLMENT_PROFILE`. A client that does not
renew its own certificate needs `&profile=legacy`; with `client-30d` it stops working after
30 days unless it renews (see "Renewing client certificates").

The operator then enrolls autonomously against port 8443, with no mTLS client certificate:

```bash
ENROLLMENT_TOKEN=enroll_xxx PQC_GATEWAY=https://<server-ip> \
PQC_CA_CHAIN=./ca-chain.crt \
./issue-cert.sh <cn>
```

Tokens are single-use, TTL-bounded and atomically consumed. The CSR subject CN must match
`allowedCn` exactly; a mismatch returns 403 **without** consuming the token.

**Enrollment clients.** Port 8443 is post-quantum-only: TLS 1.3, X25519MLKEM768 or
SecP384r1MLKEM1024 with no classical fallback, and the ML-DSA-65 server certificate. A client
must offer one of those two groups and the `mldsa65` signature scheme and trust `ca-chain.crt`, which in
practice means OpenSSL 3.5 or later (`issue-cert.sh` uses it, or a Docker fallback that carries
it). Anything else fails in the TLS handshake, before any HTTP request, so the token is never
sent and never consumed; the gateway names the reason (`no_tls13`, `no_pq_group`,
`no_pq_sigalg`) in `pqc-enroll-handshake.log`. That excludes browsers as of 2026-10 (they offer the
hybrid group but no ML-DSA signature scheme), curl on OpenSSL 3.0, and, by the same reasoning,
stock Java 21 and LibreSSL curl. `bench/test-enroll-8443.sh` asserts both sides against a running
gateway.

</details>

<details>
<summary><b>How the script finds a PQ-capable OpenSSL</b> (including macOS)</summary>

1. **Native**, if a binary with ML-DSA-65 support is on `PATH`, at `/opt/openssl/bin/openssl`, or at
   `PQC_OPENSSL=<path>`. On macOS that is Homebrew's OpenSSL 3.5+:
   ```bash
   brew install openssl@3
   PQC_OPENSSL=/opt/homebrew/bin/openssl ./issue-cert.sh <cn> <backend-url>
   ```
   The script drives `openssl s_client` directly rather than `curl`, because system curl, whether
   macOS LibreSSL or an older Linux build, can neither negotiate X25519MLKEM768 nor load an
   ML-DSA-65 client certificate.
2. **Docker fallback**, only if no PQ OpenSSL is found: it re-execs inside the digest-pinned
   PQ-OpenSSL base image. Multi-arch, so Apple Silicon runs it natively, with no Rosetta and no
   registry login.

</details>

> [!IMPORTANT]
> `X-PQC-CSRF: 1` is required on **every mutating admin call**. A cross-site browser cannot set it,
> because its CORS preflight is blocked, so a CLI that sets it explicitly is authorised without
> needing a browser-console `Origin`. `issue-cert.sh` sends it for you; only hand-rolled `curl`
> needs it.

---

## Renewing client certificates

Off by default; on with `RENEWAL_ENABLED=1` in `.env` (custodian and management-api).
With `DEFAULT_ENROLLMENT_PROFILE=client-30d` an enrollment token created without
`?profile=` issues the renewable 30-day certificate; `?profile=legacy` still issues the
`CERT_VALIDITY_DAYS` certificate (365 days by default) for a client that cannot renew.
`scripts/issue-cert.sh` and `scripts/request-client-cert.sh` ask for `legacy` unless
`PROFILE=` says otherwise, because they install no renewal client.
A client then renews its own certificate over mTLS, without an administrator:

- **`POST /renew`** on the mTLS listener. The gateway checks the client's current
  certificate (valid, not revoked, not expired, checked per request) and attests it to the
  management-api with its own key (`secrets/renew-hmac.key`, made by
  `scripts/generate-gateway-secrets.sh`). The request carries a CSR for a **new** ML-DSA-65
  key and a signature by the **current** key over the CSR, the current serial and a time.
- **Profiles**, named by the enrollment token: `client-30d` (30-day leaves, renewed at 2/3 of
  their lifetime, refused before 1/2 with `too_early`) and `demo-120s` (two-minute
  leaves for demonstrations, only with `CUSTODIAN_DEMO_PROFILE=1`). Tokens without a profile
  issue the usual 365-day leaves.
- **One successor per certificate**, and a **365-day lineage cap** from the first enrollment;
  a retried request with the same key gets the same successor (a lost answer is not a second
  certificate). The predecessor is not revoked: it expires.
- **Enrollment tokens are reserved, then committed** only once the CA has signed: a failed or
  ambiguous signing no longer burns a token, and a retry with the same key gets the
  certificate already issued.
- The CA database runs with `unique_subject = no` (a successor overlaps its predecessor; the
  custodian keeps one active certificate per name itself). `scripts/setup-pki.sh` writes it
  for a new PKI; for an existing one see the upgrade notes.

`bench/item4/renew-client.sh` is a reference client: it keeps the pending key and CSR on disk
before sending (so a lost answer is retried with the same key) and swaps `identity.pem` in one
rename. A service must open new connections to use a renewed certificate.

---

## Migration listener

The strict listeners accept post-quantum clients only. To put the gateway in front of an existing
service whose clients are still mostly classical, a **migration listener** (off by default) serves
both on one port: ML-DSA-65 and X25519MLKEM768 to clients that offer them, the service's classical
certificate to the rest. It classifies every connection as `pq`, `pq-kex` (post-quantum key
exchange, classical identities) or `classical`, passes the class to the backend as `X-PQ-Class`
and to the access log, and keeps a per-client inventory on the control-plane listener. Nobody is
refused for being classical unless the per-client policy says `pq-required`.

Measured against real stacks (`bench/migration/`): CPython on OpenSSL 1.1.1 and 3.0 and Java 21
are served as `classical`; curl on OpenSSL 3.5 and Chromium 155 that trust the gateway's CA are
served fully post-quantum. Setup, the inventory API and the limits, including where the ML-DSA-65
certificate must not be served, are in [`config/nginx/migration/README.md`](config/nginx/migration/README.md).

---

## Edge links

For devices that cannot speak post-quantum TLS (Modbus/TCP, IEC 104, DNP3 over TCP): the
SCADA connects in plain TCP to a stream listener on the gateway (`config/nginx/stream/`, off by
default), which carries the connection over TLS 1.3 with X25519MLKEM768 and ML-DSA-65 on both
sides to an edge box (`config/edge/`, the gateway image with its own configuration) beside the
device. Both sides verify each other; the box lets only listed client fingerprints through;
revoking either side ends its open sessions within the shutdown timeout (measured 60 s and
11 s). `bench/edge/edge-link-test.sh` runs it end to end against a simulated Modbus device.
The rules a deployment must follow (two network ports, CRLs of the whole chain, clock, never
in a control path for a first trial) are in [`config/edge/README.md`](config/edge/README.md).

---

## Routing policies

A client certificate alone does not move traffic. The gateway routes each request by the client's
CN, so **every CN needs a policy**: backend, rate limit, allowed paths. Without one the gateway has
nowhere to send the request.

```bash
# Issue and route in one step, against the bundled test backend
./scripts/issue-cert.sh demo-service http://shadow-mock:80
```

Or manage policies directly over mTLS:

```bash
ADMIN="curl -sk --cacert ca-chain.crt --cert admin.crt --key admin.key -H X-PQC-CSRF:1"

$ADMIN -X PUT https://<server>/admin/policy/routes/demo-service \
  -H 'Content-Type: application/json' \
  -d '{"backend":"http://shadow-mock:80","rate_limit":{"rps":100,"burst":200},"allowed_paths":["/api/","/status/"]}'

$ADMIN https://<server>/admin/policy/routes/demo-service          # inspect
$ADMIN -X DELETE https://<server>/admin/policy/routes/demo-service # remove
```

Policies are persisted and survive restarts. Updates reach the data plane **without a worker
reload**, over the HMAC-authenticated control channel.

> The backend must resolve on a gateway network. `shadow-mock` is the bundled test service;
> `http://my-backend:8080` in any example is a placeholder. Replace it, or you will get a `502`.

---

## Reproducing the whole product on an isolated stand

> **Not available in this release.** `scripts/stand-up.sh` refuses to run: a stand built by it
> has the pre-ADR-024 design, and since ADR-024 `setup-pki.sh` moves the intermediate into the
> custodian's layout under `/var/lib/pqc-ca`, which on a host with a running deployment is that
> deployment's. TEMPORARY: the stand tooling is not ported to the custodian layout yet. Exit: it
> is, in its own PR, before the stand rehearsal ADR-024 requires ahead of the first production
> deployment. Owner: Rumen.
> The offline suites under `bench/adr024/` and `bench/lua/` do not need a stand. The description
> below is how it worked before.

Everything this repository ships can be stood up and tested from a clean clone, beside any
running deployment and without touching it:

```bash
# a clean Ubuntu 24.04 (VM or LXC with nesting) is enough: root, git, docker with compose
# (curl -fsSL https://get.docker.com | sh). An OpenSSL 3.5+ is installed from the base image
# when the host has none (scripts/install-host-openssl.sh).
sudo bench/images/build.sh                                            # test-only images
sudo scripts/stand-up.sh /srv/pqc-stand mystand 29443 28443 23000
source /srv/pqc-stand/stand.env
sudo -E bash bench/item4/run-stand-pass.sh /srv/pqc-stand-pass        # renewal, revocation, rollback
sudo -E bash bench/migration/migration-listener-test.sh /srv/mig-test  # migration listener
sudo -E bash bench/edge/edge-link-test.sh /srv/edge-test                # edge link (needs pqc-test-modbus:local, see the script)
sudo scripts/stand-down.sh /srv/pqc-stand
```

`stand-up.sh` builds every image from the checked-out commit under the stand's own tags, takes
the base images from `base.lock` and the management-api image pinned in `docker-compose.yml`,
makes a throwaway PKI, secrets and admin identity, and refuses production project names,
paths and ports. `run-stand-pass.sh` records the provenance (commit, image digests, config
hashes) and packs a key-free results bundle.

---

## Reproducing the paper's figures

`bench/` carries the harness, the raw per-sample data, the packet capture, and the commands that
recompute each published figure. [`bench/EXPECTED-RESULTS.md`](bench/EXPECTED-RESULTS.md) records
what every script returned on the reference testbed, so a re-run can be **checked rather than
trusted**. It also names the rig each figure belongs to, because a figure from one rig is not
comparable with a figure from another.

```bash
# 1. Issue the identity the live-gateway arms use, from the repository root.
#    Run all of this as root: only root can read the admin key.
if [ ! -f certs/bench-client/bench-client.crt ]; then
  PQC_GATEWAY=https://127.0.0.1 PQC_CA_CHAIN=/var/lib/pqc-ca-public/ca-chain.crt \
  PQC_ADMIN_CERT=./admin-cert/gateway-admin.crt \
  PQC_ADMIN_KEY=./admin-cert/gateway-admin.key \
  ./scripts/issue-cert.sh bench-client http://pqc-shadow-mock:80
fi

export EXPORT=$PWD/bench-identity && mkdir -p "$EXPORT"
cp certs/bench-client/bench-client.crt "$EXPORT/client.crt"
cp certs/bench-client/bench-client.key "$EXPORT/client.key"
cp /var/lib/pqc-ca-public/ca-chain.crt "$EXPORT/ca-chain.crt"

# 2. Run the whole harness.
cd bench && ./run-all.sh
```

`run-all.sh` checks the testbed and records it to `PROVENANCE.md`, builds the hermetic comparison
arms, runs the verification suite and the negative controls, measures wire bytes, throughput, the
live gateway and the three hermetic latency arms, then summarises with `stats.py`. It stops at the
first failure rather than carrying on with a broken arm, and refuses to proceed past a failed
`preflight.sh`.

> [!TIP]
> `preflight.sh` installs missing measurement tools and refuses to run on a testbed that would
> produce invalid numbers: a stopped container, a missing route, swap activity, or a load average
> above 1.0. **Read its output rather than skipping past it.** Several retracted figures in this
> project's history came from tools that did not crash.

It deliberately omits what needs root `netem`, a second machine, or a VPN, namely
`netem-sweep.sh`, `rtt-proof.sh`, `rtt-cwnd2.sh` and `concurrency-from-client.sh`. It also omits the
matched-PKI chain, which is a separate rig. [`bench/README.md`](bench/README.md) documents every
script, and `run-all.sh`'s header lists what it skips and why.

<details>
<summary><b>Running the steps individually</b></summary>

```bash
cd bench
./preflight.sh                     # must end "PREFLIGHT OK". If it does not, stop.
./gen-provenance.sh                # CPU/RAM/OpenSSL/HEAD → PROVENANCE.md

# The hermetic arms. throughput3.sh and wirebytes.sh measure THESE, not the live
# gateway, so skipping this makes both report FAILED / ERR for every row.
./setup-classical-arm.sh           # hybrid :4433 + classical :4434
./add-pure-arm.sh                  # pure ML-KEM-768 :4435

./verify-suite.sh                  # cert sizes, OCSP staple, PQC-only enforcement
./throughput3.sh 10 3              # three arms, CPU-normalised
./wirebytes.sh                     # handshake byte budget

# Latency, all four arms. Needs a PQC-capable curl, which the deploy provides;
# confirm with `curl -V` (expect OpenSSL/3.5 or later).
./measure-latency.sh gw-pqc-sni https://pqc-gw.local/api/v1/status \
    "$EXPORT" X25519MLKEM768 220 pqc-gw.local:443:127.0.0.1
./measure-latency.sh herm-pqc       https://127.0.0.1:4433/ hermetic/pqc       X25519MLKEM768
./measure-latency.sh herm-pure      https://127.0.0.1:4435/ hermetic/pqc       MLKEM768
./measure-latency.sh herm-classical https://127.0.0.1:4434/ hermetic/classical X25519
./stats.py *.dat
```

</details>

### Continuous integration

`bring-up.yml` deploys the entire stack from scratch on a clean runner on every pull request, on
every push to `main`, after a base-image publish and weekly on a schedule. It then asserts that
every image
shipping `/opt/openssl` resolves bare `openssl` to it, scans the built images for leaked secrets,
runs the smoke test, and drives an **end-to-end issuance test**: issue a certificate, route it, make
an mTLS request, assert the backend response, revoke. `checks.yml` runs hadolint, shellcheck,
actionlint and an OpenSSL version-consistency gate.

---

## Security model

| | |
|---|---|
| **Key exchange** | X25519MLKEM768 or SecP384r1MLKEM1024 (RFC 10024 hybrids: X25519 + ML-KEM-768, or P-384 + ML-KEM-1024, FIPS 203) on `:443` and `:8443`; the server prefers SecP384r1MLKEM1024 whenever the client lists it (`Groups SecP384r1MLKEM1024/X25519MLKEM768`, two tuples), which costs one HelloRetryRequest if the client key-shared only X25519MLKEM768; a client that does not list it (the OpenSSL default client list) gets X25519MLKEM768 with no HelloRetryRequest. SecP384r1MLKEM1024 is the CNSA 2.0 key-exchange pairing, but authentication stays ML-DSA-65, so this is **not** a CNSA 2.0 profile. The internal `:8081` channel stays X25519MLKEM768 |
| **Authentication** | ML-DSA-65 (FIPS 204) on **both** peers, throughout a three-tier PKI |
| **Revocation** | CRL checked in the data plane; OCSP responder over the ML-DSA-65 chain |
| **Admin authorisation** | client-certificate **SHA-256 fingerprint allowlist**, not subject fields and not OU |
| **Control channel** | HMAC-authenticated with a replay window, constant-time comparison |
| **Backend identity** | short-lived RS256 JWT carrying the CN and the certificate's SHA-256 fingerprint. The serial travels beside it as an unsigned `X-Client-Serial` header, so it is forwarded but not attested |

- Private keys for the CA, the server and JWT signing, the HMAC secret, client artifacts and build
  binaries are all
  **gitignored and never committed**. Each deployment generates its own CA and secrets; do not share
  key material between environments.
- **One holder of the CA key, one writer of CA state (ADR-024).** The intermediate key and the CA
  database belong to `pqc-ca-custodian` alone (its own uid 1003, host directories under
  `/var/lib/pqc-ca` that no other container mounts; layout in `scripts/lib/ca-layout.sh`). The
  gateway, `ocsp-pq` and `pki-dist` mount only the public directory `/var/lib/pqc-ca-public`,
  read-only; `ocsp-pq` also reads its own key and the custodian's index snapshot. `management-api`
  has no CA mount at all and goes through the custodian over an HMAC-authenticated internal API.
  The internal TLS trust anchors (ADR-022) are in their own public directory,
  `/etc/pki/pqc-trust` (root, 0755, certificates 0644), mounted whole and read-only into the
  gateway and `management-api`. **No container mounts anything from `/etc/pki/pqc-ca`**, not even
  one public certificate; the compose policy check refuses it.
  `bench/verify-suite.sh` section 6 (`bench/check-key-isolation.sh`) scans the whole filesystem of
  every container (image layers, writable layer, mounts, tmpfs) from the host and compares every
  private key by public key with the CA certificates, so no container but the custodian can hold
  any CA key; `scripts/check-compose-policy.sh` checks the compose file in CI.
- **Classical elements remain only on internal hops, and naming them is part of the result:** the
  RS256/RSA-2048 JWTs that ride every proxied request (Token 1, backend identity, and Token 2,
  cert lookup). That is a deliberate trade: an ML-DSA-65 signature adds 4,412 characters to a
  header, on every request, against backends that often cap headers at 8 KB, which would recreate
  the header-size problem this project exists to document. The admin token (`/admin/` only) and
  the internal `:8081` channel that carries the JWKS move to ML-DSA-65 (ADR-022, below); until a
  deployment switches `ADMIN_JWT_KID` to `admin-v2` and drops `admin-v1`, its admin token is RS256
  too.
  Until 2026-10 the `:8443` enrollment listener also presented a classical ECDSA P-256 certificate
  and accepted a classical fallback group; it is now post-quantum-only, like `:443`.

<details>
<summary><b>Admin authorisation, in practice</b></summary>

`deploy.sh` issues a bootstrap admin certificate and writes its fingerprint into
`ADMIN_CERT_FINGERPRINTS` in `.env`. To add another admin, issue a certificate, take its
fingerprint, append it comma-separated, and restart the control plane:

```bash
/opt/openssl/bin/openssl x509 -in admin.crt -noout -fingerprint -sha256 \
  | sed 's/.*=//; s/://g' | tr 'A-F' 'a-f'

docker compose up -d management-api
```

The allowlist **fails closed** if empty. `scripts/verify-admin-sha256.sh` checks the whole path from
a real certificate.

</details>

---

## Renewing the root CRL

The root CA key is not available to any container; it stays on the host in `/etc/pki/pqc-ca/root`,
which no container mounts. The custodian issues the **intermediate** CRL on its own (daily, on every
revocation and at start) but cannot sign the **root** CRL. That is an operator task, done where the
root key lives.

The root CRL is issued for 180 days (`default_crl_days` in `openssl-root.cnf`). Renew it at least
every 90 days. An expired root CRL inside the combined CRL fails chain validation at the handshake,
and every client is refused. On the host, as root:

```bash
O=/opt/openssl/bin/openssl; R=/etc/pki/pqc-ca/root; IN=/var/lib/pqc-ca/inbox
$O ca -gencrl -config $R/openssl-root.cnf -out $R/crl/root-ca.crl.new \
  && $O crl -in $R/crl/root-ca.crl.new -noout -verify -CAfile $R/certs/root-ca.crt \
  && mv -f $R/crl/root-ca.crl.new $R/crl/root-ca.crl \
  && install -m 0640 -o 0 -g 1003 $R/crl/root-ca.crl $IN/.root-ca.crl.new \
  && mv -f $IN/.root-ca.crl.new $IN/root-ca.crl          # the custodian's inbox
curl -sk --cacert /var/lib/pqc-ca-public/ca-chain.crt --cert admin.crt --key admin.key \
  -H "X-PQC-CSRF:1" -X POST https://127.0.0.1/admin/crl/renew   # publish it now
```

The custodian adopts a root CRL from its inbox on its next CRL (at the latest the next day) only if
it verifies against the root certificate, has not expired, has a higher CRL number, a lastUpdate
that is not earlier and not in the future, and lists every serial the published one lists (do not
prune expired entries); an older one can never replace a newer one. Run the root's clock right:
a root CRL dated in the future is not adopted until that time. If one was published anyway (by
hand, or by an earlier release), drop the corrected root CRL (higher number, current lastUpdate)
into the inbox: it replaces the future-dated one at the next pass or start. It reports
`pqc_ca_root_crl_next_update_seconds` and `pqc_ca_root_crl_rejected_total` on its `/metrics`, and
logs each adoption or refusal. Alert below 90 days left (schedule the renewal) and below 14 days
(renew now).

## The CA custodian (ADR-024)

- **CRLs.** Issued inside every revocation (the revoke answers 200 once a CRL carrying it is
  published, or 202 with the CRL pending while the custodian retries from 1 s to 60 s), daily with
  `-updatedb`, and at every start. Published atomically, the combined CRL intermediate first, the
  files named in certificate URLs in DER. If no CRL can be issued for 6 hours past schedule, the
  custodian exits so the restart policy acts. Watch `pqc_ca_crl_next_update_seconds` and
  `pqc_ca_crl_issue_failures_total` on its `/metrics`, and the gateway's
  `pqc_crl_next_update_seconds`: if no new CRL arrives within 7 days, nginx refuses every client.
- **When it is down,** the data plane keeps serving; signing, renewal and revocation answer 503.
  A revocation that cannot wait: `scripts/ca-break-glass-revoke.sh SERIAL [REASON]`, as root on the
  host, with the custodian stopped (it refuses otherwise). It records the revocation and publishes
  the next CRL exactly as the custodian would.
- **One writer.** The custodian holds `/var/lib/pqc-ca/state/.writer.lock` while it runs. Every
  host tool that writes CA state (`migrate-ca-state.sh`, the break-glass revocation,
  `ca-unique-subject.sh`, the bootstrap admin certificate in `deploy.sh`) takes it first and
  refuses if it cannot.
- **Key backend.** `CA_KEY_URI` names the key as an OpenSSL store URI; `file:` on the read-only key
  mount today, a PKCS#11 or other provider URI once an HSM is used.

---

## Upgrading to 2026-12 (b)

**OpenSSL 3.5.10 LTS** (from 3.6.5). On openssl-library.org (read 2026-12-08) the supported
series are 4.1, 4.0 and the 3.5 LTS (end of life 2030-04-08); 3.6 is not listed, and the page says
versions not listed are out of support.
Nothing in this repository needs a 3.6-only feature. This is a downgrade of the minor series, so
rebuild both base images (`scripts/build-all.sh`) and redeploy; a running gateway keeps 3.6.5
until then. **Key-exchange group preference:** `:443` and `:8443` now use
`Groups SecP384r1MLKEM1024/X25519MLKEM768` (two tuples) instead of one, so the server picks
SecP384r1MLKEM1024 whenever the client lists it, at the cost of one HelloRetryRequest for a client
that key-shared only X25519MLKEM768. Clients that do not list it are unchanged. The `:8081`
internal listener stays X25519MLKEM768.

## Upgrading to 2026-12

**OpenResty 1.31.9.1** (from 1.31.8.1; OpenSSL stays 3.6.5). Its nginx 1.31.9 core carries the
ten upstream security fixes of nginx 1.31.9, among them CVE-2026-123007 and CVE-2026-123633
(HTTP/2) and CVE-2026-118899 (a worker loop when reading a request body over TLS). The last one
does not depend on HTTP/2, so turning HTTP/2 off was never a mitigation for it. If you turned
HTTP/2 off as the interim mitigation for the first two, it can go back on. Rebuild with
`scripts/build-all.sh`: it replaces a `pqc-mtls-openresty-base:local` of another version, and the
gateway image refuses to build on a stale base.

## Upgrading to 2026-10

**OpenResty 1.31.8.1 and OpenSSL 3.6.5** (from 1.27.1.2 and 3.6.2). nginx 1.31.7+ fixes
CVE-2026-97629 (session forgery with TLS session tickets, nginx 1.23.2 to 1.31.6); OpenSSL
3.6.3 to 3.6.5 fix, among others, CMS, OCSP and CMP issues. `scripts/build-all.sh` replaces
`pqc-mtls-openssl-base:local` / `pqc-mtls-openresty-base:local` left from the old versions, and
every image asserts at build time that it carries the versions in `docker/base/versions.env`,
so a stale base image fails the build instead of shipping. OpenResty 1.31.8.1 bundles
release-candidate builds of its Lua modules (`ngx_lua` 0.10.32rc7, `ngx_stream_lua`
0.0.20rc3), as OpenResty ships them; the stand suites pass on them. If you deployed before
this release and turned TLS session tickets off as the interim mitigation, they can go back
on.

**The CA custodian becomes the only holder of the CA key (ADR-024).** A deployment made before
this release keeps its intermediate CA in the shared tree until it is migrated; `setup-pki.sh`
says so and does nothing by itself. The migration is a planned step with a rollback, and only the
admin path (enrollment, renewal, revocation) is down during it, for minutes:

**Before** (each one, or stop):

1. Deploy `management-api` from ADR-024 PR 3 first (it accepts the custodian's 202 and its CRL
   status).
2. Rehearse the whole switch, including the rollback, on a stand built like the deployment.
3. Back up: `scripts/backup-state.sh live`, and the encrypted key set.
4. Check out this release and run `scripts/generate-gateway-secrets.sh`: it gives the custodian
   HMAC secret to the custodian's own uid (1003:1001 0440). Without it the new custodian cannot
   read its secret and refuses to start. Then build this release's images with
   `scripts/build-all.sh` (the old system keeps running). They are tagged `adr024-4b`, so the
   previous release's images stay on the host, unchanged, for a rollback. Do not run
   `deploy.sh`: it refuses on a deployment from before ADR-024.
5. Issue a fresh CRL N with the old system (`docker exec pqc-crl-renewer touch
   /signals/renew-crl`), and check its `nextUpdate` is at least 6 days ahead.

**The switch** (enrollment, renewal and revocation are down while it runs; the data plane is
not, until step 5):

1. Stop `management-api`, `crl-renewer` and `pqc-ca-custodian`.
2. `scripts/migrate-ca-state.sh forward`: copies the key and state into the custodian's layout,
   and the internal TLS trust files into `/etc/pki/pqc-trust`, and verifies every copy. Nothing in
   `/etc/pki/pqc-ca` changes.
3. Start **only** the custodian: `docker compose up -d --no-deps pqc-ca-custodian`. It publishes
   CRL N+1.
4. `scripts/migrate-ca-state.sh check-next`: N+1 verifies, is numbered N+1, carries every serial of
   N, is first in the combined CRL and runs 6 or more days. **If it fails, do not go on:** stop
   the custodian, `scripts/migrate-ca-state.sh abort` (it sets the unused new layout aside and
   leaves `/etc/pki/pqc-ca` untouched), check out the previous release and recreate all its
   containers with `docker compose up -d --force-recreate`. A gateway
   started on a bad N+1 would un-revoke certificates (its revoked set starts empty).
5. Only now move the readers and the rest: `docker compose up -d` (recreates the gateway,
   `ocsp-pq`, `pki-dist` and `management-api`).
6. `scripts/migrate-ca-state.sh retire` (it also renames the old copies of the trust files in
   `/etc/pki/pqc-ca`), then remove the old `crl-renewer` container and the
   `pqc-signals`, `pqc-www-pki` and `pqc-logs-crl` volumes once the rollback window is over.
7. Rollback after step 5: stop the new containers, `scripts/migrate-ca-state.sh reverse` (it copies
   the state back, including the CRL number, the latest CRLs and the trust files as they are now,
   takes the larger serial and CRL number, checks nothing is un-revoked and no row is lost, and
   sets `/etc/pki/pqc-trust` aside), check out the previous release, and recreate all its
   containers: `docker compose up -d --force-recreate`. Not a plain `up -d`: it would restart the
   previous release's stopped `crl-renewer` (step 1 stops it, this release's `compose down` does not
   remove it, as it is not in this compose file) on a network that `compose down` deleted, and fail.
   It runs that release's own images, still on the host. `reverse` refuses a layout the old system
   has moved on from since forward (after an abort that went back to it): that one is set aside
   with `abort`, never restored. CI rehearses all of this on every PR that still makes the switch
   (`bring-up.yml`, job `cutover-rehearsal`): the previous release deployed, this release
   refused over it, the switch, and the rollback to a previous release that serves.

Keep the retired copy of the intermediate key for the rollback window, then destroy it and record
that.

**Client certificate renewal (off until enabled).** Generate the new secret
(`scripts/generate-gateway-secrets.sh` writes `secrets/renew-hmac.key`; without it `/renew`
answers 503), recreate the stack, and only then set `RENEWAL_ENABLED=1`. An existing CA
database must be switched to `unique_subject = no` with `scripts/ca-unique-subject.sh`, with
the custodian stopped (since ADR-024 the tool takes the custodian's writer lock and refuses
while it runs).

**Reloads now end old connections after 60 s.** `nginx.conf` sets
`worker_shutdown_timeout 60s`: after a reload, which happens on every CRL change
(every revocation and once a day), old workers close whatever they still hold
after 60 seconds. Before, they kept every open connection until it ended, so a
long-lived session (an edge link, a slow download) survived any revocation.
Responses that take longer than 60 seconds in total and straddle a reload are
cut; change the value in `nginx.conf` if you serve such responses. The
crl-renewer now signals a reload only when a published CRL actually changed.

**Admin token and `:8081` to ML-DSA-65 (ADR-022).** The admin token (`/admin/` only) can be
signed with ML-DSA-65 (RFC 9964, kid `admin-v2`) instead of RS256 (`admin-v1`), and carries
`jti`, `htm` and `htu`: management-api accepts each token once, for the method and path it was
minted for. The internal TLS CA and the `:8081` certificate move to ML-DSA-65, and `:8081` takes
TLS 1.3 with X25519MLKEM768 only, so a client of `:8081` (management-api, `bench/policy.sh`, the
migration inventory) needs OpenSSL 3.5 or later; Node 22 has it.

- **New deployment:** the internal CA and `:8081` are ML-DSA-65 from the start; the admin token
  stays `admin-v1` until `ADMIN_JWT_KID` says otherwise.
- **Existing deployment (RSA internal CA):** nothing changes by itself. `setup-pki.sh` and
  `deploy.sh` leave an RSA internal CA in place and print a warning, because management-api pins
  that CA (`NODE_EXTRA_CA_CERTS`, read only at start): a CA swapped under a running
  management-api makes every JWKS fetch fail, so every `/admin/` call answers 401 and route
  pushes fail. The move is the explicit, ordered steps below.
- **The trust file is a bundle during the move.** `REISSUE_INTERNAL_CA=1 scripts/setup-pki.sh`
  creates the ML-DSA-65 CA and leaf next to the RSA ones (`internal-tls-ca-mldsa.crt`,
  `internal-tls-mldsa.{crt,key}`; the RSA ones are kept as `internal-tls-ca-rsa.crt` and
  `internal-tls-rsa.{crt,key}`) and writes `internal-tls-ca.crt`, the file management-api pins,
  as a bundle of both CAs. The certificates are in `/etc/pki/pqc-trust`, replaced by rename (the
  directory is mounted, never single files); the CA keys stay in `/etc/pki/pqc-ca/internal-tls`.
  `:8081` keeps serving the RSA leaf. Once management-api has
  started on the bundle, `scripts/internal-tls-switch.sh mldsa` and `... rsa` switch the served
  leaf with a gateway reload only, no management-api restart. The switch refuses while
  management-api still runs on a CA set older than the bundle.

Order (each step has its rollback):

1. `scripts/generate-gateway-secrets.sh` (adds only `gateway-signing-key-admin-v2.key` and prints
   the SHA-256 of its public key; it stops with an error if it cannot, and
   `scripts/check-secrets.sh` names any secret file compose would miss) and
   `REISSUE_INTERNAL_CA=1 scripts/setup-pki.sh`. The new key, the ML-DSA-65 internal CA key and
   the `:8081` keys join the encrypted keys set together. Rollback: none needed, nothing running
   reads the new files yet.
2. management-api: `JWT_EXPECTED_KID=admin-v1,admin-v2` and `ADMIN_V2_PUB_SHA256=<hash>`, and
   recreate it (it now trusts both CAs). Rollback: the previous variables; the bundle stays.
3. `scripts/internal-tls-switch.sh mldsa` (gateway reload). Rollback:
   `scripts/internal-tls-switch.sh rsa`.
4. Gateway: `ADMIN_JWT_KID=admin-v2` (recreate the container: nginx reads it at start).
   Rollback: `ADMIN_JWT_KID=admin-v1`.
5. After the dual window: `ADMIN_JWKS_KIDS=admin-v2` on the gateway; `JWT_EXPECTED_KID=admin-v2`
   and `GATEWAY_TLS_LEAF_ALG=ML-DSA-65` on management-api (JWKS fetch, cert lookup and route push
   then accept only an ML-DSA-65 `:8081` certificate); `scripts/internal-tls-switch.sh drop-rsa`,
   then recreate management-api. From then on a rollback to RS256 or to the RSA `:8081` needs
   management-api reconfigured first.

Two properties to know during the window. The `jti` single-use cache is in management-api's
memory: a restart empties it, so a token captured on the gateway-to-API hop less than 60 s before
a restart can be replayed once after it. And management-api accepts `admin-v1` tokens without
`jti`, `htm` and `htu` (it checks them when present), so a gateway rolled back to code from
before this release keeps working; with `JWT_EXPECTED_KID=admin-v2` that ends.

The compose file names the new key as a Docker secret, so run
`scripts/generate-gateway-secrets.sh` once before `docker compose up`, or the stack does not
start. `/admin/` is now rate-limited per client certificate (20/s, burst 50). The internal TLS CA
keys (`internal-tls/`) are now masked in every container that mounts the CA tree. The gateway
logs `[cert-expiry] WARN` within 30 days of the end of a certificate it serves (`:8081` and
`:443`/`:8443` are issued for 365 days and not renewed automatically);
`scripts/check-cert-expiry.sh` does the same check on the host, with an exit status. Renew the
`:8081` leaf with `RENEW_INTERNAL_LEAF=1 scripts/setup-pki.sh` and a gateway reload.

A deployment made before this release needs these steps beyond `deploy.sh`:

1. **`:8443` is post-quantum-only and `/enroll-ca.crt` is gone.** Clients verify `:8443` with
   `ca-chain.crt`. Copies of `issue-cert.sh` from before 2026-10 fetched `enroll-ca.crt` from
   `:8443`, and any client run with `PQC_ENROLL_CA=enroll-ca.crt` (or `enroll-classical-ca.crt`)
   now fails verification: update the script and drop that variable. Clients need OpenSSL 3.5 or
   later (see "Enrollment clients" above).
2. **`ocsp-pq` runs as uid 1002.** Its key must be `640 root:1002` before the new container starts,
   or the responder cannot read it. `setup-pki.sh` does this, also on an existing PKI, and
   `deploy.sh` runs it before `docker compose up -d`. If you bring the stack up by hand, run
   `scripts/setup-pki.sh` first.
3. **`crl-renewer` runs with `cap_drop: ALL` plus `DAC_OVERRIDE`**, and masks `ocsp/` and
   `root/private`. Rebuild its image (`deploy.sh` does): the poll interval, retry and marker fixes
   are in its entrypoint.
4. **nginx logs now persist** on the `pqc-logs-nginx` volume instead of tmpfs, so client IP
   addresses and certificate subjects (CNs) survive container recreation. Each log rotates at
   10 MiB with five compressed generations (`LOG_ROTATE_*`); set your retention to match your
   policy.
5. **Fix the CA profile by hand** and revoke anything the old profile let through (below).
6. **Renew the root CRL on the host**, now and every 90 days ([Renewing the root CRL](#renewing-the-root-crl)).

<details>
<summary><b>Upgrading a deployment made before 2026-10: fix the CA profile by hand</b></summary>

New deployments render a CA configuration that never copies extensions from a CSR and signs every
client leaf with the minimal `v3_m2m_leaf` profile (`CA:FALSE`, `digitalSignature`, `clientAuth`).
An **existing** CA keeps the configuration it was created with, and the old one copied every
extension a CSR asked for: a holder of an enrollment token could obtain a certificate marked
`CA:TRUE` or valid for `serverAuth`, with any SAN. `scripts/setup-pki.sh` warns when it finds the old
setting but does not change an existing CA. Edit `intermediate/openssl-intermediate.cnf` in the CA
directory, in `[ CA_default ]`:

```ini
copy_extensions   = none
x509_extensions   = v3_m2m_leaf
```

and add the `[ v3_m2m_leaf ]` section from `pki/templates/openssl-intermediate.cnf`. No restart is
needed: the custodian reads the file on every signing. Check with one enrollment whose CSR asks
for `basicConstraints=critical,CA:TRUE`: the issued leaf must say `CA:FALSE`.

Then look for certificates the old setting already let through. This lists every still-valid leaf
in the CA index that is a CA, is valid for server authentication, OCSP signing or any purpose, or
carries a SAN, skipping the gateway's own server and OCSP certificates, which legitimately do:

```bash
O=/opt/openssl/bin/openssl; CA=/etc/pki/pqc-ca
skip="$($O x509 -in /etc/ssl/pqc/server-mldsa65.crt -noout -serial) $($O x509 -in $CA/ocsp/ocsp-pq.crt -noout -serial)"
awk -F'\t' '$1=="V"{print $4}' "$CA/intermediate/db/index.txt" | while read -r s; do
  case "$skip" in *"serial=$s"*) continue ;; esac
  f="$CA/intermediate/issued/$s.pem"
  $O x509 -in "$f" -noout -ext basicConstraints,extendedKeyUsage,subjectAltName 2>/dev/null \
    | grep -qE 'CA:TRUE|Server Authentication|OCSP Signing|Any Extended Key Usage|Subject Alternative Name' \
    && echo "REVOKE $s $($O x509 -in "$f" -noout -subject)"
done
```

Revoke every serial it prints through the admin API, which also regenerates the CRL:

```bash
curl -sS --cacert $CA/ca-chain.crt --cert ./admin-cert/gateway-admin.crt --key ./admin-cert/gateway-admin.key \
  -H "X-PQC-CSRF: 1" -H "Content-Type: application/json" -X POST https://127.0.0.1/admin/certs/revoke \
  -d '{"serial":"<serial>","reason":"cessationOfOperation"}'
```

</details>

---

## Repository layout

```
config/nginx/         gateway configuration and the Lua data plane
  lua/policy_router.lua    CN → backend resolution, JWT minting, header allowlist
  lua/crl_worker.lua       CRL polling and the revocation fast path
  lua/revocation_check.lua the same revocation check for locations without a router
  lua/client_cert_expiry.lua per-request client-certificate expiry check
docker/               image definitions, including the PQ OpenSSL base
scripts/              deploy, PKI bootstrap, certificate issuance, tests
bench/                measurement harness, raw samples, packet capture
  EXPECTED-RESULTS.md      what every script returned on the reference testbed
  2026-08/                 the camera-ready campaign
pki/                  OpenSSL CA configuration templates
```

<details>
<summary><b>Script reference</b></summary>

| Script | Purpose |
|---|---|
| `scripts/deploy.sh` | One-shot deployment of the full stack from a bare Linux host |
| `scripts/teardown.sh` | `--test-only` removes shadow-mock and test certs; `--all` removes services, volumes, host PKI and OpenSSL |
| `scripts/issue-cert.sh` | Issue an ML-DSA-65 client certificate, self-enrollment or admin-direct, native PQ OpenSSL or Docker fallback |
| `scripts/setup-pki.sh` | Bootstrap the ML-DSA PKI, and assert the deployed CAs carry ML-DSA keys |
| `scripts/generate-gateway-secrets.sh` | JWT signing keys and the control-plane HMAC |
| `scripts/migrate-ca-state.sh` | Move a running deployment's intermediate CA into the custodian's layout, and back (ADR-024) |
| `scripts/ca-break-glass-revoke.sh` | Revoke while the custodian cannot run (host, custodian stopped) |
| `scripts/check-compose-policy.sh` | Static ADR-024 checks of the compose file (CI) |
| `scripts/verify-admin-sha256.sh` | Verify the admin fingerprint allowlist end to end |
| `scripts/test-stack-smoke.sh` | All containers running and healthy |
| `scripts/test-issuance-e2e.sh` | Issue → route → mTLS request → 200 → revoke, against a live gateway |
| `bench/run-all.sh` | The whole measurement campaign |
| `bench/check-negative-controls.sh` | The checks that must fail closed, including the classical-leaf handshake bypass |
| `bench/migration/migration-listener-test.sh` | The migration listener in a throwaway gateway; `REAL_CLIENTS=1` adds CPython (OpenSSL 1.1.1, 3.0), Java 21, curl (OpenSSL 3.5) and Chromium |

</details>

<details>
<summary><b>Configuration reference</b></summary>

Deploy-specific values live in a **`.env`** at the repository root, which Compose substitutes into
`docker-compose.yml`. It holds real per-deployment values and is **gitignored, so never commit it**.
The value-less template is `.env.example`; `deploy.sh` copies it for you.

| Where | Key | Purpose |
|---|---|---|
| `.env` | `ADMIN_CERT_FINGERPRINTS` | Admin authorisation allowlist. Auto-written by `deploy.sh`; fails closed if empty |
| `.env` | `CORS_ALLOWED_ORIGINS` | Web origins allowed to call the management API. Empty means no cross-origin access |
| compose | `JWT_EXPECTED_ISSUER` / `JWT_EXPECTED_AUDIENCE` | JWT validation pinning |
| `secrets/` | `gateway-signing.key` | RSA-2048 JWT signing key (generated, gitignored) |
| `secrets/` | `gateway-signing-key-admin-v2.key` | ML-DSA-65 admin JWT key, kid `admin-v2` (generated, gitignored); its public key's SHA-256 is `ADMIN_V2_PUB_SHA256` |
| `.env` | `ADMIN_JWT_KID` / `ADMIN_JWKS_KIDS` | admin token signer and the admin kids in the JWKS (gateway, ADR-022) |
| `.env` | `JWT_EXPECTED_KID` / `ADMIN_V2_PUB_SHA256` / `GATEWAY_TLS_LEAF_ALG` | admin kids accepted, admin-v2 key pin, `:8081` leaf type (management-api, ADR-022) |
| `secrets/` | `control-plane-hmac.key` | Control-channel HMAC secret (generated, gitignored) |

</details>

---

## Citing this work

```bibtex
@inproceedings{doynov2026pqcmtls,
  author    = {Doynov, Rumen and Nenova, Maria and Shestakov, Alexander},
  title     = {Deploying Post-Quantum Mutual {TLS} 1.3 with {ML-KEM} and {ML-DSA}:
               An Operational and Standards-Readiness Study of a Native-OpenSSL Gateway},
  booktitle = {2026 IEEE Conference on Standards for Communications and Networking (CSCN)},
  year      = {2026},
  address   = {London, United Kingdom},
  publisher = {IEEE},
  note      = {Poster. Artifact: \url{https://github.com/PQC-RA/pqc-mtls-gateway}}
}
```

**Acknowledgment.** This work was supported by project BG05SFRP001-3.004-0025-C01, “DUNIZVICT”.

---

## Licence

**AGPL-3.0-only.** Full text in [LICENSE](LICENSE).

```
pqc-mtls-gateway: a mutual-TLS API gateway with post-quantum client authentication
Copyright (C) 2026 Alexander Shestakov
Copyright (C) 2026 Rumen Doynov

This program is free software: you can redistribute it and/or modify it under the
terms of the GNU Affero General Public License, version 3, as published by the Free
Software Foundation.

This program is distributed in the hope that it will be useful, but WITHOUT ANY
WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A
PARTICULAR PURPOSE. See the GNU Affero General Public License for more details.

You should have received a copy of the GNU Affero General Public License along with
this program. If not, see <https://www.gnu.org/licenses/>.
```
