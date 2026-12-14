# Chiffon Server Identity & Update Protocol Specification (v1 / `0.3.0-alpha.2`)

This directory freezes the cross-client wire contracts shared between **Chiffon Updater** (in-game NeoForge mod), **Chiffon HandshakeServer / Workbench**, **Chiffon CLI**, and the future standalone **Chiffon Launcher** (Java / Rust / TypeScript).

## 1. Layered Architecture (L0 / L1 / L2)

| Layer | Canonical Endpoint / Artifact | Signing Authority | Caching | Role & Authority Boundary |
| :--- | :--- | :--- | :--- | :--- |
| **Bootstrap** | `/.well-known/chiffon.json` + `.sig` (`schema_version = 1`) | **Key A** (Ed25519 raw bytes) | `no-cache, no-store, must-revalidate` | Entry discovery anchored by `chiffon://` or `chiffon-http://` URI (`?k=<keyA>`). Carries optional `launcher` pointer (ignored by `0.1.x`/`0.2.x` clients). |
| **L0 (Static Showcase & Multi-Profile)** | `/pack/chiffon-launcher.json` + `.sig` (`schema_version = 1`) | **Key A** (Ed25519 raw bytes) | `no-cache, no-store, must-revalidate` | Static branding (`display_name`, `tagline`, `accent_color`, `links[]`), banners, multi-profile channels (`profiles[]`), and optional `status_url` pointer. |
| **L1 (Authoritative Control Plane)** | `/pack/handshake` | **Key B** (Ed25519, strictly distinct from Key A) | `no-store` (rolling short TTL) | **Sole online authority** for active release version, `release_sha256`, live notices, download auth policy, and `maintenance` mode. |
| **L2 (Advisory Status Proxy)** | `/api/v1/status` | **Unsigned** (`"advisory_only": true`) | `no-cache, no-store, must-revalidate` (server-side TTL 5–120s + Single-Flight) | Display-only real-time player counts, MOTD, latency, and node health. **MUST NEVER** carry release URLs, manifest hashes, or update commands, and **MUST NEVER** expose internal `host`/`port` topology. |

### JSON Schemas
- [chiffon-bootstrap-v1.schema.json](chiffon-bootstrap-v1.schema.json)
- [chiffon-launcher-v1.schema.json](chiffon-launcher-v1.schema.json)
- [server-status-v1.schema.json](server-status-v1.schema.json)

---

## 2. Core Trust Boundaries

1. **Woken ≠ Trusted (`SourceTrustEvaluator`)**:
   - Importing a `.mrpack` or clicking a `chiffon://` URI only pins the server's Key A public key for signature verification — it does **NOT** grant download permission.
   - Before downloading the first file of any pack, the client MUST verify Ed25519 signatures, analyze download origin composition (Modrinth official/mirror vs. self-hosted `.jar` mods), and require explicit local player confirmation persisted exclusively in player-local `config/chiffon-updater-user.json` (`trusted_sources`).
   - Server-controlled manifests (`release.json`, `chiffon.json`, `chiffon-launcher.json`, `config/chiffon-updater.json`) are **strictly forbidden** from providing any pre-approve or skip-trust flag.
2. **L2 Never Participates in Update Decisions**:
   - `/api/v1/status` MUST always set `"advisory_only": true`.
   - Public `/api/v1/status` accepts **only** optional `?target=<whitelisted_id>` matched against server-side static `status_targets`. Arbitrary `host`/`port` query parameters MUST be rejected with HTTP `400` (anti-SSRF).
   - When L1 maintenance mode is enabled, `/api/v1/status` returns `"status": "MAINTENANCE"` with localized message/ETA and performs **zero** live SLP socket probes.
   - Velocity/proxy aggregation: when one or more targets declare `primary = true`, top-level `online_players` and `max_players` sum **only** reachable `primary` targets (`"aggregation_mode": "primary_only"`) to prevent double-counting proxy + backend subservers.

---

## 3. Dual Bootstrap Schemes (`chiffon://` & `chiffon-http://`)

- **`chiffon://<host>[:<port>][/<path>]?k=<base64url(keyA_spki)>`**:
  - Strictly HTTPS-only for `/.well-known/chiffon.json`, `chiffon-launcher.json`, `release.json`, `pack.toml`, mirrors, and external links.
  - `allow_signed_http = true` in an HTTPS `chiffon.json` is rejected.
- **`chiffon-http://<host>[:<port>][/<path>]?k=<base64url(keyA_spki)>`**:
  - Binds an immutable `SignedHttpOrigin(host, effectivePort)`.
  - Cleartext HTTP is permitted **only** for URLs whose `(host, effectivePort)` **exactly matches** the bound `SignedHttpOrigin` AND whose host is in `allowed_hosts` (e.g. standalone SakuraFRP / LAN hosting).
  - All mirrors, third-party CDN URLs, `links[].url`, and `banners[].link_url` remain strictly `https://`.
  - Raw-byte Ed25519 signature verification on `chiffon.json`, `chiffon-launcher.json`, and `release.json` remains **100% mandatory**.

---

## 4. Launcher Coordination Contract (`-Dchiffon.managedByLauncher=true`)

When an external launcher (such as `chiffon-launcher`) has already synchronized the instance via `dev.chiffonupdater:chiffon-core` and launches Minecraft, it passes the JVM system property:

```text
-Dchiffon.managedByLauncher=true
```

In-game Chiffon Updater detects this flag and enters **Launcher-Managed Bypass Mode**:
- Skips duplicate startup pre-flight update downloads / restart loops;
- Retains optional informational UI access without fighting the launcher over managed files or lock files.

---

## 5. Ed25519 Raw-Byte Golden Test Vectors

All Ed25519 signatures in Chiffon are computed over the **exact untouched UTF-8 wire bytes** of the target JSON file (never canonicalized or re-formatted before signing/verification; any single-byte whitespace or formatting change MUST invalidate the signature).

Machine-readable vectors live in [golden-vectors.json](golden-vectors.json) and are verified continuously by `ProtocolGoldenVectorTest`.

### Deterministic Test Key Pair (RFC 8032 §7.1 Vector 1 — Test Only, NEVER Use in Production)

| Field | Value |
| :--- | :--- |
| `key_id` | `golden-key-a-1` |
| 32-byte Seed (hex) | `9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60` |
| 32-byte Raw Public Key (hex) | `d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a` |
| PKCS#8 Private Key (Base64) | `MC4CAQAwBQYDK2VwBCIEIJ1hsZ3v/VpguoRK9JLsLMREScVpezJpGXA7rAMcrn9g` |
| X.509 SPKI Public Key (Base64) | `MCowBQYDK2VwAyEA11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=` |
| SPKI SHA-256 Fingerprint | `06e3fd8fda29bb60ab59557de61edb0aecdb231134be30e75b455f8e1b792fa9` |

### Vector 1: `chiffon-launcher.json` (L0 v1)
- **Payload SHA-256**: `c9a3a070ff1d52ffc4a09ebc83f995db2b58f9f993225b86665a389d761ea507`
- **Ed25519 Signature (Base64)**: `EQHtiJk30viMX5CzY7wGmmlWZz5r5SJ4KGP6wjFJqiOv+SMrgwJrJ+bHxr/rVhTqoqlDJLmP6CHO6m2++lcFDQ==`

### Vector 2: `release.json` (v1)
- **Payload SHA-256**: `eedbd422e70f8d7e02a5cc1a1005db3a8ecb0c4f8ec0f5c399697ffdf51d2673`
- **Ed25519 Signature (Base64)**: `y5NJ+Rck7Q4lpBO8uotcu/gG4CplVAeLWNXBXpvN82tsxLaq5DjJ3kxqO2a8mcsCiPaGhxIh5oajq1/6ovN0Dw==`

### Cross-Language Verification Rules
1. Decode `raw_payload_base64` to exact raw bytes `B`.
2. Compute `SHA-256(B)` and assert exact lowercase hex equality with `payload_sha256`.
3. Sign `B` using RFC 8032 pure Ed25519 with the deterministic private key and assert exact Base64 equality with `signature_base64`.
4. Verify `(B, signature_base64)` against the SPKI public key → MUST pass.
5. Flip any 1 byte (or alter whitespace/newline) in `B` → MUST fail verification.
