# murm-client

**Local-first, privacy-hardened client for the [Murm protocol](https://github.com/mi66mc/mips) (`MIP-01` through `MIP-11`).**

Built as a modular Rust workspace (`murm-core` + `murm-cli` + responsive **Tauri v2** desktop & mobile-ready application) with zero external network requests from the UI layer, local post-quantum **ML-DSA-65 (NIST FIPS 204)** multi-profile key custody, SQLite caching, offline `.murm` bundles, and fail-closed Tor SOCKS5 routing.

---

## Highlights

- **Strict Protocol Compliance (`MIP-01` – `MIP-04`)**
  - Custom strict JSON parser rejecting duplicate object keys at any depth, floating-point numbers, lone UTF-16 surrogates, and out-of-range integers outside `-(2^53 - 1) ..= (2^53 - 1)` without lossy floating-point conversion.
  - Exact RFC 8785 **JCS UTF-16** canonicalization, SHA-256 event ID computation, 9-field MIP-01 envelope (`public_key` 1,952 B / 2,603 base64url chars, `signature` 3,309 B / 4,412 base64url chars), compact 64-hex `signer` fingerprint (`SHA256("murm-signer-v1\0" || raw_public_key)`), and pure **NIST FIPS 204 ML-DSA-65** (`ctx = ""`) hedged signing & constant-time verification with `"murm-event-v1\0"` domain separation.
  - Full `kind: 1` publication support: stable slugs, immutable complete revisions, structured `header.references`, withdrawals (`status: "withdrawn"`, `content: null`), restoration, deterministic `view: current` conflict resolution, and local anti-rollback high-water state.
- **Permissionless Proof-of-Work (`MIP-02`, `MIP-03`)**
  - Multi-threaded native Rust miner for both **event-bound `header.pow`** and **submission-bound `Murm-Pow`** (`"murm-pow-v1\0"`), automatically handling `422 pow_required` relay challenges off the UI thread.
- **Multi-Profile Local Key Custody (`MIP-08`)**
  - Store and switch between multiple independent ML-DSA-65 (FIPS 204) signing identities derived from 32-byte seeds (`identities/<signer>.json`).
  - Optional passphrase encryption on disk using **Argon2id + XChaCha20-Poly1305** with zeroizing in-memory key storage (`zeroize`), independent per-profile lock/unlock, and explicit separation between public `signer` IDs and secret backup seeds.
- **Anti-Censorship, Relay Discovery & Fail-Closed Privacy (`MIP-06`, `MIP-09`)**
  - Supports clearnet **HTTPS**, disposable **`stealth-https`** capability-path bridges (preserving secret prefixes on requests while redacting them in logs/UI), and Tor v3 **`.onion`** core relays.
  - **Signed Relay Discovery (`GET /relays` / `kind: 4`) & User Relay Lists (`kind: 5`):** cryptographically verifies non-expired public `kind: 4` relay announcements, offers 1-click relay addition, and publishes signed `kind: 5` outbox/inbox hints while refusing to leak `stealth-https` capability paths.
  - **Fail-closed SOCKS5 (`socks5h://`)** with remote DNS resolution and HTTP `3xx` redirects disabled — never silently falls back to direct clearnet on proxy failure.
  - **Offline-first outbox queue** and streaming line-by-line **`.murm` NDJSON** bundle export/import (`application/x-murm-bundle+ndjson`) with strict byte/line bounds and per-line cryptographic verification.
  - **Hardened WebView:** strict Tauri CSP (`connect-src 'none'; img-src 'self' data:`), zero raw HTML rendering (XSS-safe CommonMark + GFM tables + footnotes + math + clickable `[@id]` citations), and automatic blocking of external Markdown images or profile avatars to prevent reader IP leaks.
- **Key Delegation & Revocation (`MIP-10`)**
  - Master-signed **`kind: 6`** device delegation grants (`allowed_kinds`, `can_withdraw`, non-transitive; forbids delegating kinds `4`, `6`, `7`) and **`kind: 7`** revocations (persisted regardless of arrival order).
  - **Revocation-safe precedence:** revisions signed by `master` or an active delegate always beat a revoked delegate regardless of revision number (defeating `MAX_SAFE_INTEGER` lock-out attacks).
- **Author Profiles & Threaded Comments (`MIP-11`)**
  - Signed **`kind: 0`** public author profiles (`name`, `display_name`, `about`, `website`, `links`) displayed alongside verified public keys (never hiding the key).
  - Signed **`kind: 2`** threaded CommonMark comments with `reply_to` / `root` nesting, `view: current` revisions, withdrawal anti-resurrection, and on-demand relay fetching.
- **Responsive Desktop & Mobile-Ready UI**
  - Master-detail editorial layout on desktop (`>= 900px`) with quick sidebar profile switcher and privacy mode indicator; single-pane flow with bottom tab bar and safe-area insets on narrow/mobile screens (`< 900px`), plus light/dark/system themes.
  - `src-tauri` already exposes `#[cfg_attr(mobile, tauri::mobile_entry_point)]` for Tauri v2 mobile targets.

---

## Repository Layout

```text
murm-client/
├── Cargo.toml                        # Rust workspace root
├── crates/
│   ├── murm-core/                    # Reusable pure-Rust protocol SDK
│   │   ├── src/
│   │   │   ├── json/                 # Strict MIP-01 JSON parser, safe-int number parser & JCS UTF-16
│   │   │   ├── event.rs              # MIP-01 9-field envelope & MIP-02 SHA-256 / ML-DSA-65 (FIPS 204) signing
│   │   │   ├── pow.rs                # Multi-threaded event-bound & submission-bound PoW miner
│   │   │   ├── publication/          # MIP-04 kind:1 models, reference validation & view:current
│   │   │   ├── social.rs             # MIP-11 kind:0 profiles & kind:2 threaded comments
│   │   │   ├── discovery.rs          # MIP-06 kind:4 relay announcements & kind:5 user relay lists
│   │   │   ├── delegation.rs         # MIP-10 kind:6/7 delegation grants, revocations & resolver
│   │   │   ├── keys.rs               # Multi-profile ML-DSA-65 keystore (Argon2id + XChaCha20-Poly1305)
│   │   │   ├── store/                # SQLite schema, events, relays/outbox, per-profile stars/drafts, MIP-03/04/10/11 queries
│   │   │   ├── transport/            # MIP-03/06 HTTP client (/info, /relays, /events/*), stealth-https & fail-closed SOCKS5/.onion
│   │   │   └── bundle.rs             # MIP-06 streaming .murm NDJSON import/export
│   │   └── tests/protocol_vectors.rs # MIP-01..11 protocol vectors & revocation-safe precedence tests
│   └── murm-cli/                     # Minimal CLI sharing the same local SQLite & profiles
└── apps/
    └── desktop/                      # Responsive Tauri v2 + React + TypeScript application
        ├── src/
        │   ├── hooks/                # Centralized Tauri client state & query pagination hook
        │   ├── components/           # Sidebar, MobileTabBar, Feed/My Posts/Starred, AdvancedFilters, Reader + Comments, Composer, Relays + Discovery, Identities + Profiles + Delegations, Settings
        │   ├── styles/               # Modular stylesheets (tokens, layout, feed, reader, forms, social, responsive)
        │   └── markdown.tsx          # Safe zero-XSS CommonMark + GFM + [@id] citations renderer
        └── src-tauri/
            └── src/
                ├── state.rs          # Multi-profile in-memory keystore & AppState
                └── commands/         # Modular Tauri commands (identity, relays, publications, social, discovery)
```

---

## Prerequisites

- **Rust** toolchain (`rustc` / `cargo` — edition 2024)
- **Node.js** (18+) & **npm**
- Platform prerequisites for [Tauri v2](https://v2.tauri.app/start/prerequisites/) (e.g. MSVC Build Tools + WebView2 on Windows, WebKitGTK on Linux, Xcode Command Line Tools on macOS)
- *(Optional)* A running Tor SOCKS5 proxy (e.g. `127.0.0.1:9050` or Tor Browser on `127.0.0.1:9150`) for `.onion` relays or Tor Fail-Closed mode
- *(Optional)* A running [`murm-relay`](https://github.com/mi66mc/murm-relay) instance to publish and sync against

---

## Quick Start

### 1. Run the Tauri App (Desktop)

```bash
cd apps/desktop
npm install
npm run tauri dev
```

Inside the app:
1. Open **Identity** to create (or import) one or more ML-DSA-65 (FIPS 204) signing profiles.
2. Open **Relays** to add a local `murm-relay` (e.g. `http://127.0.0.1:8080`), a `stealth-https` bridge, or a `.onion` core relay, and inspect `/info`.
3. Open **Privacy & Settings** to enable **Tor Fail-Closed Mode**, tune PoW limits, or configure timestamp coarsening.
4. Click **New Publication** to draft, preview, sign, and publish (or save offline and export as a `.murm` bundle).

### 2. Use the Minimal CLI

Both `murm-cli` and the Tauri app share the same OS local data directory (`murm.db` and `identities/`).

```bash
# Create or import signing profiles
cargo run -p murm-cli -- keygen --label personal
cargo run -p murm-cli -- keygen --label work
cargo run -p murm-cli -- profiles
cargo run -p murm-cli -- use personal
cargo run -p murm-cli -- whoami

# Configure, inspect, and discover relays (MIP-03 / MIP-06)
cargo run -p murm-cli -- relay add http://127.0.0.1:8080 --name local
cargo run -p murm-cli -- relay info http://127.0.0.1:8080
cargo run -p murm-cli -- relay discover http://127.0.0.1:8080

# Publish a MIP-11 kind:0 public author profile
cargo run -p murm-cli -- profile set --name ana --display-name "Ana Silva" --about "Researcher"
cargo run -p murm-cli -- profile show

# Publish, revise, or withdraw a kind:1 publication
cargo run -p murm-cli -- publish hello-murm \
  --title "Hello Murm" \
  --topics intro,murm \
  --language en \
  --body "# Hello\n\nSigned locally with ML-DSA-65 (FIPS 204)."

cargo run -p murm-cli -- withdraw hello-murm

# Post or list MIP-11 kind:2 threaded comments
cargo run -p murm-cli -- comment add --reply-to <event_id> --body "Great notes."
cargo run -p murm-cli -- comment list <event_id>

# Grant or revoke a MIP-10 kind:6/7 device delegation
cargo run -p murm-cli -- delegate grant <device_signer_hex> --kinds 0,1,2,5 --no-withdraw
cargo run -p murm-cli -- delegate revoke --delegate <device_signer_hex>

# Sync from all enabled relays and list local view:current cache
cargo run -p murm-cli -- sync
cargo run -p murm-cli -- list

# Export / import offline .murm NDJSON bundles
cargo run -p murm-cli -- bundle export backup.murm
cargo run -p murm-cli -- bundle import backup.murm
```

Set `MURM_PASSPHRASE` (or pass `--passphrase`) when encrypting or unlocking passphrase-protected profiles via CLI.

---

## Testing & Verification

```bash
# Run murm-core unit tests and MIP-01..09 protocol vectors
cargo test -p murm-core

# Type-check the full Rust workspace (core + CLI + Tauri backend)
cargo check --workspace

# Type-check and build the frontend bundle
cd apps/desktop
npm run build
```

---

## Security & Privacy Notes

- **Truthful local guarantees:** Signatures prove integrity and control of the signing key, not content truth or global relay replication (`MIP-05`).
- **No silent clearnet fallback:** When **Tor Fail-Closed Mode** is enabled—or whenever targeting any `.onion` host—requests are forced through `socks5h://` (remote DNS over Tor) with redirects disabled. If the proxy is unavailable, the request fails closed and local events remain queued in the offline outbox.
- **No external media leaks:** Markdown `![alt](url)` references are never fetched automatically; the reader displays a privacy placeholder with a copy-URL action instead.
- **Draft status:** The Murm protocol MIPs are currently in `draft` status. Do not treat this early MVP as a security-audited release.

---

## Related Repositories

- **Protocol Specifications:** [`mi66mc/mips`](https://github.com/mi66mc/mips)
- **Reference Relay & Stealth Bridge:** [`mi66mc/murm-relay`](https://github.com/mi66mc/murm-relay)

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE) for full terms.
