# Midnight key delivery (Preview scaffold)

Hybrid key delivery for Triple Cipher Mail, matching
`plans/midnight-dust-key-delivery.plan.md`:

- Ephemeral relays hold **recipient-encrypted** k-of-n shares (default **2-of-3**)
- Chain carries a **recipient-encrypted locator** only (stubs for Preview)
- Client encrypts before upload, wipes after use; budgeted relay cover traffic
- **No mainnet spend** in this scaffold — mock/dev e2e only

## Workspace

| Crate | Role |
|-------|------|
| `key-delivery-core` | Types, Shamir 2-of-3, envelopes, wipe helpers |
| `key-delivery-relay` | Ephemeral HTTP put/get/delete-on-claim + TTL |
| `key-delivery-scheduler` | Delays, cover budget, encrypt-before-upload |
| `key-delivery-locator` | Single-tx / bulletin stubs + re-request + full-key gate |
| `key-delivery-provider` | Client→provider API (axum) |
| `key-delivery-e2e` | Mock/dev end-to-end test |

## Quick start

```bash
cd util/midnight-key-delivery
cargo test --workspace
cargo run -p key-delivery-relay -- --bind 127.0.0.1:8787
cargo run -p key-delivery-provider -- --bind 127.0.0.1:8788 --relay http://127.0.0.1:8787
```

## Non-goals (this PR)

- Real Midnight Compact/Wallet SDK submit
- Mainnet / Preview funded txs
- TOFU / safety numbers UI
- Economics Compact treasury
