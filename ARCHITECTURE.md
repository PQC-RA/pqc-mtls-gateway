# PQC TLS Gateway, Architecture

## Overview

A post-quantum mutual-TLS API gateway running as a Docker Compose stack. It terminates client connections with TLS 1.3 using a hybrid post-quantum key exchange (X25519MLKEM768) and ML-DSA-65 certificate authentication, enforces per-client routing and rate-limit policy, and hands off a cryptographically-attested client identity (RS256 JWT) to backend services. A full PKI, OCSP responders, a CRL renewer, and a NestJS management API are co-deployed in the same stack.

---

## Services

| Service | Role |
|---|---|
| **gateway** | OpenResty edge, PQC TLS termination, mTLS enforcement, per-client policy routing, JWT minting |
| **management-api** | NestJS control plane, certificate lifecycle, enrollment tokens, routing policy, CRL, audit |
| **ocsp-pq** | OCSP responder for the ML-DSA-65 chain |
| **pki-dist** | Serves CA certificates and CRLs over HTTP |
| **pqc-ca-custodian** | Sole holder of the intermediate CA private key; exposes a narrow signing and revocation interface |
| **redis** | Backing store for routing policy state |
| **shadow-mock** | Test backend |

---

## Network topology

Four Docker bridge networks partition trust boundaries:

| Network | Members | Purpose |
|---|---|---|
| `pqc-edge` | gateway | External-facing TLS termination |
| `pqc-internal` | gateway, shadow-mock | Proxy to registered backends |
| `pqc-pki` | gateway, ocsp-pq, pki-dist, pqc-ca-custodian, management-api | PKI services |
| `pqc-mgmt` | gateway, management-api, redis | Control-plane communication |

The management API binds only to `127.0.0.1:3000` and is never directly reachable from outside the host.

---

## Port layout

| Port | Protocol | Purpose |
|---|---|---|
| 443 | TLS 1.3 + mTLS | Main data/admin plane, `ssl_verify_client on`, ML-DSA-65 server cert, ML-DSA-65 client cert required |
| 8443 | TLS 1.3 | Enrollment bootstrap, post-quantum-only: X25519MLKEM768 or SecP384r1MLKEM1024 key exchange and the ML-DSA-65 server cert, no client cert; proxies only the CSR-signing route |
| 8081 | TLS (internal) | Gateway control plane, HMAC-authenticated, restricted to loopback and 172.16.0.0/12 (the default Docker bridge range), never published to host. Also serves the JWKS and `/metrics` (`pqc_crl_age_seconds`, seconds since the CRL worker last confirmed a good CRL; -1 if it never has) |

---

## PKI hierarchy

```
ML-DSA-65 Root CA                          (ports 443 and 8443)
└── ML-DSA-65 Intermediate CA
    ├── Gateway TLS server certificate  (SAN: server IP + domain names)
    ├── OCSP signing certificate
    └── Client certificates  (issued to service operators)

ECDSA P-384 enroll-classical-ca            (optional; not served by default)
└── enroll-classical leaf  (same SANs as the ML-DSA server cert)
```

Both client-facing listeners (443 and 8443) present the ML-DSA-65 server certificate, and the PQ hierarchy uses ML-DSA-65 for all keys and signatures (NIST PQC standard, lattice-based). TLS key exchange uses X25519MLKEM768 (hybrid classical + ML-KEM-768 post-quantum) everywhere; the client-facing listeners (443 and 8443) also accept SecP384r1MLKEM1024 (P-384 + ML-KEM-1024, RFC 10024), the client's preference deciding. The remaining classical elements are the internal RS256/RSA-2048 JWTs that ride every proxied request (backend identity and cert lookup) and, until a deployment switches to `admin-v2` (ADR-022), the admin token. The internal-TLS chain of `:8081` is ML-DSA-65 on a new deployment; an existing one moves to it with an explicit, ordered step (README, ADR-022). `scripts/setup-pki.sh` still generates a separate self-signed ECDSA `enroll-classical-ca` and leaf (`scripts/gen-enroll-classical-cert.sh`). The default configuration does not serve them; they exist so a deployment that needs browser enrollment can switch :8443 back to classical server authentication, the configuration this listener had until 2026-10: the `ssl_certificate`, `ssl_certificate_key` and `Groups` lines of the `:8443` server block in `config/nginx/nginx.conf` at commit `87ad02a` (see [TLS and mTLS](#tls-and-mtls)).

The intermediate CA private key is held solely by the `pqc-ca-custodian` container (its own uid 1003, read-only key mount), which is also the only writer of CA state and issues every intermediate CRL (ADR-024). Its key and state live on host directories mounted into no other container (`scripts/lib/ca-layout.sh`). It publishes the CA certificates and CRLs to a public directory that the gateway, OCSP responder and pki-dist mount read-only; no private key is in it, so nothing is masked. The management-api has no CA mount and requests every signature and revocation over the custodian's interface. The root CA key stays on the host and is used only offline.

---

## TLS and mTLS

The design principle is: **post-quantum key exchange and authentication on the authenticated plane (:443), where a classical group is rejected outright.** The enrollment listener (:8443) gets the same server authentication and key exchange, since the enrollment token crosses it. One classical dependency remains, on internal hops: the RSA-2048 keys signing the RS256 identity tokens handed to backends and to cert-lookup on every request (an ML-DSA-65 signature would add 4,412 header characters to each). The admin token can be ML-DSA-65 (`admin-v2`, ADR-022), and the internal-TLS chain that carries the JWKS fetch is ML-DSA-65. Symmetric HMAC-SHA256, on the control-plane and custodian channels, is not affected by quantum search in the way asymmetric primitives are.

**Data/admin plane, port 443 (fully ML-DSA mutual TLS):**

- **Key exchange:** X25519MLKEM768 (hybrid classical + ML-KEM-768 post-quantum) or SecP384r1MLKEM1024 (P-384 + ML-KEM-1024, the CNSA 2.0 key-exchange pairing); the server prefers SecP384r1MLKEM1024 whenever the client lists it (`Groups SecP384r1MLKEM1024/X25519MLKEM768`, two tuples: one HelloRetryRequest if the client key-shared only X25519MLKEM768), and a client that does not list it gets X25519MLKEM768 with no HelloRetryRequest
- **Authentication:** ML-DSA-65 certificates on both sides, server cert presented by the gateway, client cert presented by service operators (`ssl_verify_client on`; `ssl_conf_command ClientSignatureAlgorithms ML-DSA-65` restricts client auth to ML-DSA-65)
- **Protocol:** TLS 1.3 only, older versions are not negotiated
- **CRL enforcement:** Two layers. nginx's `ssl_crl` rejects a revoked certificate at the TLS handshake; it refreshes on the reload the gateway's entrypoint runs when the CRL file itself changes. To cover the time before that reload, `crl_worker.lua` re-reads the combined CRL every second in each worker, and every location on :443 (the routed prefixes, `/admin/` and `/`) closes the connection without a response (444) for a revoked serial. The custodian publishes the CRL inside the revoke call, so a revocation reaches the data plane after one CRL signing and one worker re-read. Each CRL file is published atomically (written beside its destination, then renamed), so a reader never sees a half-written CRL. `bench/crl-fastpath.sh` asserts the Lua layer fires on all three locations and times it from the revoke call; `bench/adr024/run-custodian-crl-unit.sh` tests the custodian as the CRL issuer offline.
- **Expiry, per request:** nginx checks the client certificate's validity once, at the handshake, so a busy keep-alive connection could keep using a certificate after its notAfter while fresh connections were refused. `client_cert_expiry.lua` compares `$ssl_client_v_end` with the current time on every request in every :443 location (the routed prefixes, `/admin/` and `/`), using OpenSSL's rule (expired once now >= notAfter), and answers 495, which nginx sends as the same `400 The SSL certificate error` a fresh connection gets. On HTTP/1.1 the connection is then closed; on HTTP/2 the stream is refused and so is every further stream on that connection. A notAfter that does not parse is refused (fail closed).
- **TLS telemetry:** the JSON access log (`pqc-mtls-access.log`) records, per request, the negotiated key-exchange group three ways (`kex`, read from the connection's own SSL object; `group`, nginx's `$ssl_curve` mapped to a name; `kex_native`, `$ssl_curve` itself, which prints the hybrid group as its codepoint `0x11ec`), the client and server CertificateVerify schemes (`client_sig`, `server_sig`, empty on a resumed session by protocol), the client certificate's key type (`client_key`), `resumed` and `sni`. It is filled at server level, so requests refused before a location is chosen (no certificate, failed verification) are described too. A ClientHello that cannot be served (neither X25519MLKEM768 nor SecP384r1MLKEM1024, no TLS 1.3) never becomes a request; `tls_hello.lua` logs one warn line naming the reason and what was offered, and nginx's own reason goes to `pqc-mtls-handshake.log`. No certificates, keys or tokens are logged. `/var/log/nginx` is the named volume `pqc-logs-nginx`, so logs survive a container recreate; the gateway entrypoint rotates any log over 10 MiB and keeps five compressed generations (`LOG_ROTATE_*`). `bench/check-tls-log-evidence.sh` asserts the entry for each case.

**Enrollment bootstrap plane, port 8443 (post-quantum-only, no mTLS):**

- **Key exchange:** X25519MLKEM768 or SecP384r1MLKEM1024 only, no classical fallback.
- **Server authentication:** the same ML-DSA-65 server certificate as :443; clients verify it with `ca-chain.crt`.
- **No client certificate:** operators enroll *before* they have a cert; the single-use, CN-constrained enrollment token is the sole authorization.
- **Who can enroll:** a client that offers X25519MLKEM768 and the `mldsa65` signature scheme, in practice one built on OpenSSL 3.5 or later. Browsers as of 2026-10 offer the hybrid group but no ML-DSA signature scheme, so they cannot verify the server certificate; `bench/test-enroll-8443.sh` reproduces that offer and asserts the refusal, and does the same for curl on OpenSSL 3.0, which has no ML-KEM. Stock Java 21 and LibreSSL curl lack both algorithms and are expected to fail the same way. Such a client fails in the handshake, before any HTTP request, so the token is never sent and never consumed. `tls_hello.lua` logs the refusal reason (`no_tls13`, `no_pq_group`, `no_pq_sigalg`) to `pqc-enroll-handshake.log`, and every request that does arrive is in `pqc-enroll-access.log` with the same TLS fields as :443.
- **Why not classical server auth any more:** until 2026-10 this listener presented a classical ECDSA P-256 certificate (and accepted X25519) so that a browser could load an enrollment page. The token crosses this channel, and a classical server signature is the one part of the exchange a future quantum adversary could forge as a live MITM, so the channel now matches :443. The cost is browser enrollment; `scripts/issue-cert.sh` enrolls without a browser.

---

## Admin authorization

Admin API access is authorized by **client-certificate SHA-256 fingerprint**, not by any subject field in the certificate. An operator cannot self-authorize by requesting `OU=admin` in a CSR. The allowlist (`ADMIN_CERT_FINGERPRINTS`) is set in the compose environment; it fails closed when empty.

The gateway validates the admin's mTLS certificate, mints a short-lived JWT (RS256 `admin-v1`, or ML-DSA-65 `admin-v2` per `ADMIN_JWT_KID`) carrying the certificate's SHA-256 fingerprint, a single-use `jti` and the method and path (`htm`, `htu`), and injects it as a Bearer token on the proxied request. The management API maps the `kid` to its algorithm through a fixed table, verifies the signature against the gateway's JWKS (the `admin-v2` key pinned by SHA-256), checks the claims, then checks the fingerprint against the allowlist.

---

## Certificate issuance and enrollment

### Two-party self-enrollment model

The design separates authorization (admin) from key generation (operator) so the operator's private key never leaves their machine.

1. **Admin** creates a single-use, CN-constrained enrollment token via the admin API on port 443 (mTLS required). The token records the exact CN the operator is allowed to enroll.
2. **Admin** hands the token to the operator out-of-band (secure channel).
3. **Operator** generates their own ML-DSA-65 key pair locally and creates a CSR with the authorized CN.
4. **Operator** submits the CSR and token to the enrollment endpoint on port 8443. No client certificate is required here, the token is the sole authorization. The POST body must use the field name `enrollmentToken` (not `token`) for the enrollment credential.
5. The management API verifies the CSR self-signature, **rejects the CSR with HTTP 400 if its public-key algorithm is not ML-DSA-65 (enforced before token consumption or signing, fail-closed)**, extracts the CN, checks it against the token's CN constraint atomically (Redis Lua script; in-memory fallback for single-instance), and signs the CSR with the intermediate CA. The CA never copies extensions from a CSR (`copy_extensions = none`): every leaf it signs gets the minimal `v3_m2m_leaf` profile (CA:FALSE, digitalSignature, clientAuth, key identifiers, nothing else), whatever the CSR asked for, so a token holder cannot obtain a CA certificate, a server certificate or an arbitrary SAN. The fuller `v3_client` profile is used only when asked for explicitly, for the admin certificate. `unique_subject = yes` still allows one active certificate per CN; reissue is revoke, then re-enroll.
6. A CN mismatch returns 403 **without consuming the token**, so the legitimate operator can still use it. A stolen token cannot be used for a different CN.

### CN constraint security property

Because the gateway uses the client certificate CN as the routing key, a forged CN could redirect traffic to the wrong backend. The CN constraint on enrollment tokens prevents this: the admin explicitly authorizes exactly one CN per token, and the constraint is enforced atomically before signing.

---

## Request routing (data plane)

For every inbound request on port 443:

1. Gateway terminates TLS; nginx verifies the client certificate against the CA chain and CRL.
2. A Lua policy router reads the client's CN from the verified certificate subject.
3. The router looks up the CN in a shared-memory route table (populated by the control plane).
4. It enforces: path allowlist, per-client rate limit (per-second fixed-window counter in shared memory), CRL status, and the client certificate's expiry (per request, see below).
5. On success, it sets the upstream backend address and proxies the request.
6. The gateway mints a short-lived RS256 JWT carrying the client CN and the SHA-256 fingerprint of its certificate, and injects it as an identity header so backends can trust the caller's identity without re-verifying the certificate.

---

## Control plane (zero-reload routing)

Route updates do not require an nginx reload:

- The management API POSTs the full route document to the gateway's internal control plane endpoint (`gateway:8081/update-routes`), authenticated with an HMAC-SHA256 body signature.
- The control plane Lua handler validates the payload, writes it to shared memory immediately (visible to all worker processes), and atomically persists it to disk for restart recovery.
- On gateway restart, the `init_by_lua_block` reloads the persisted route document from disk so routing is available before the management API re-pushes.
- The data plane reads only from shared memory on each request, no disk I/O per request.

---

## Security posture

**In place:**
- `no-new-privileges` and `cap_drop ALL` on every service, with a minimal `cap_add` only where a process must bind a privileged port or drop its workers to an unprivileged uid; read-only root filesystem with tmpfs for writable paths on the gateway, OCSP responder, management-api and CA custodian
- Admin authorization by certificate fingerprint (not subject fields), self-authorization via CSR is structurally impossible
- Enrollment tokens: single-use, TTL-bounded, CN-constrained, atomic consumption
- Control plane: HMAC-authenticated, restricted to 127.0.0.1 and 172.16.0.0/12 — the Docker bridge range this stack uses, not all of RFC 1918. A deployment on a different Docker pool must widen `allow` in `nginx.conf`. Not published to the host
- All secrets (CA keys, JWT signing key, HMAC secret) are gitignored and generated locally per deployment; no secret sharing between environments
- CA private keys are held only by `pqc-ca-custodian`, which exposes a narrow signing interface on the PKI network. The management-api never reads them; its only PKI mount is the public trust directory `/etc/pki/pqc-trust` (read-only, as a directory: the internal TLS CA it pins in `NODE_EXTRA_CA_CERTS`). No container mounts anything from `/etc/pki/pqc-ca` (ADR-024 §3)
- **Post-quantum-only client authentication is enforced at two independent points, and both are required:**
  - *Handshake:* `ssl_conf_command ClientSignatureAlgorithms ML-DSA-65` restricts the CertificateRequest to ML-DSA-65. Without it the gateway advertises the full classical signature-algorithm list, and a classical-keyed certificate signed by the post-quantum intermediate authenticates successfully. Chain validation alone does not enforce a post-quantum client key. The file-form command name is `ClientSignatureAlgorithms` and the value token is `ML-DSA-65`; the form `ClientSigAlgs id-ml-dsa-65` is invalid and makes nginx fail to start under OpenSSL 3.6.2
  - *Issuance:* `assertCsrKeyAlgorithmAllowed` refuses to sign any CSR whose public key is not ML-DSA-65, fail-closed and before token consumption, so a classical-keyed client certificate cannot be issued in the first place
- OCSP stapling is enabled and verified for the ML-DSA-65 chain (`ssl_stapling on; ssl_stapling_verify on`). nginx/OpenResty 1.27.1.2 with OpenSSL 3.6.2 fetches from the responder, verifies the ML-DSA-65 signature on the response and staples it inline
