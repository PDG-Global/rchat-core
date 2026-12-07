# rChat

[![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL%20v3-blue.svg)](https://www.gnu.org/licenses/agpl-3.0)
[![Rust](https://img.shields.io/badge/Rust-1.88%2B-orange.svg)](https://www.rust-lang.org)

rChat is a self-hosted end-to-end encrypted messenger. Messages are encrypted on your phone and decrypted only by the person you send them to. The relay in between passes on ciphertext it cannot read, and keeps no lasting record of who talks to whom.

This repository contains the relay (`rchat-server`) and the client library (`rchat-core`: cryptography, protocol, transport and the C FFI that native apps link). The native apps themselves are maintained separately and are not part of this repository.

Since 2.0, rChat speaks **protocol v3** only (a hard cutover from v2).

## Architecture

- **X3DH v3** key agreement — a post-quantum hybrid of X25519 and ML-KEM-768 (FIPS 203) — where both sides contribute ephemeral keys
- **Post-quantum message requests**: first-contact requests are encrypted with X25519 and ML-KEM-768 together
- **Hybrid post-quantum TLS key exchange** (X25519MLKEM768) between apps and the relay; authentication remains classical (Ed25519 for the relay identity and connection proofs), which is enough against record-now-decrypt-later
- **Double Ratchet** for continuous key rotation and forward secrecy
- **XChaCha20-Poly1305** authenticated encryption
- **Ed25519 / X25519** for signatures and key agreement
- **Signed key bundles and TLS-bound connection proofs**, so the relay cannot swap in keys of its own
- **Mutual-intent circuits**: a conversation opens only when both sides ask for it
- **Blinded pairing**: known contacts re-pair with a token that changes every 10 minutes and after every pairing; the relay keeps no record of which two identities a conversation joins once both have been gone about ten minutes
- **Optional steady-rate sending**: a fixed stream of same-size packets while the app is open, so message timing reveals less; files, voice notes and long texts are sent outside the steady-rate shape
- **File messages, disappearing messages and background delivery** (local notifications; no third-party notification server)
- **Relay invites**: one link or QR code carries the relay address and pins its identity
- **Per-relay decoy website** for anything that is not the relay's WebSocket path, and **TLS 1.3 session tickets** (memory only; every connection still proves itself)
- **Sealed, padded relay payloads**
- **Persistent sealed sessions** with guarded recovery, gated by a P-256 device key (hardware-backed where the phone has secure hardware)
- **A relay that terminates TLS 1.3 itself**, over a single WebSocket connection

## What the relay sees

Messages and requests are end-to-end encrypted. The relay passes on ciphertext it cannot decrypt and holds no message keys.

It is not blind to metadata. While it is running, the relay can see which accounts are connected, when, and from which IP address. While a conversation is open, its memory links the two members; once both have been gone about ten minutes, nothing it keeps names the pair, and waiting blind requests name no one. An ask to open a circuit names its target in plaintext and is held for up to about ten minutes at a time — this happens at first contact, and again for a lost session, a key rotation or the daily fallback — so even between established contacts the relay can see which account is trying to reach which at that moment. A first-contact request names its target and is held, with a keyed pair tag, until delivered or for at most 72 hours. Messages for someone who is offline are held encrypted in memory for at most 72 hours and deleted once delivered. The relay writes none of this to its logs. Someone watching the relay live can still see two connected accounts pair at the same moment.

The full threat model is at [docs.r-chat.net/security](https://docs.r-chat.net/security/).

## Repository Structure

```
rchat/
  Cargo.toml         Relay package and binaries
  Cargo.lock
  src/               rchat-server: the relay (and its test clients)
  shared/rchat-core/ Client library: crypto, protocol, transport, C FFI
```

## Building

Requires Rust 1.88+. The client library builds BoringSSL, so it also needs cmake and a C toolchain.

```bash
cd rchat

# Build the relay
cargo build --release --bin rchat-server

# Run the relay tests
cargo test

# Build and test the client library
cd shared/rchat-core
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

### Cross-compilation

Install [cargo-zigbuild](https://github.com/rust-cross/cargo-zigbuild) and [zig](https://ziglang.org/):

```bash
# macOS (Apple Silicon)
cargo zigbuild --release --target aarch64-apple-darwin --bin rchat-server

# macOS (Intel)
cargo zigbuild --release --target x86_64-apple-darwin --bin rchat-server

# Linux x86_64
cargo zigbuild --release --target x86_64-unknown-linux-gnu --bin rchat-server

# Linux ARM64
cargo zigbuild --release --target aarch64-unknown-linux-gnu --bin rchat-server

# Linux ARMv7
cargo zigbuild --release --target armv7-unknown-linux-gnueabihf --bin rchat-server

# Linux RISC-V
cargo zigbuild --release --target riscv64gc-unknown-linux-gnu --bin rchat-server

# Linux musl (static)
cargo zigbuild --release --target x86_64-unknown-linux-musl --bin rchat-server
cargo zigbuild --release --target aarch64-unknown-linux-musl --bin rchat-server

# FreeBSD x86_64
cargo zigbuild --release --target x86_64-unknown-freebsd --bin rchat-server
```

## Running the relay

Create the relay identity key once, then start the relay:

```bash
rchat-server --config /etc/rchat/server.toml --init-relay-identity
rchat-server --config /etc/rchat/server.toml
```

Then print an invite (as the service user) and share it with the people who will use the relay. `--print-invite` needs the relay's public host name: set `host` under `[server.decoy]`, or list the domain under `[server.acme] domains`. The app scans or opens it, which sets the relay address and pins the relay's identity in one step:

```bash
rchat-server --config /etc/rchat/server.toml --print-invite
```

An invite contains the relay's secret WebSocket path: anyone with it can reach your relay, but cannot read messages. Share it only with people you want on the relay.

## Documentation and downloads

- Documentation: [docs.r-chat.net](https://docs.r-chat.net)
- Relay binaries with SHA-256 checksums: [r-chat.net/downloads](https://r-chat.net/downloads)

## Licensing

rChat is dual-licensed:

- **AGPL-3.0** for open-source use
- **Commercial license** for proprietary use, service providers, or when AGPL obligations cannot be met

See [LICENSE](LICENSE) and [LICENSE-COMMERCIAL.md](LICENSE-COMMERCIAL.md).

Commercial licensing: license@pdg-global.com

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## Security

Report vulnerabilities privately to security@pdg-global.com. See [SECURITY.md](SECURITY.md).

## About

PDG Global Limited (Hong Kong)

- Website: https://r-chat.net
- GitHub: https://github.com/PDG-Global/rchat-core
