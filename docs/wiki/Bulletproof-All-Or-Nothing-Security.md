# Bulletproof All-or-Nothing Security (`f = 1` Root Host Immunity)

<p align="center">
  <img src="https://raw.githubusercontent.com/superlexicon/heartwood/main/docs/assets/security-onion-defense.svg" alt="6 Concentric Rings of All-or-Nothing Security" width="100%"/>
</p>

## Engineered for the AI-Accelerated Threat Landscape

In `SecurityProfile::AllOrNothing`, Heartwood refuses to boot if **any** cryptographic invariant (per-node disk DEK, `M >= 2` superadmin multisig, mandatory PFS wire encryption, authenticated `/blobs` uploads, `<= 32 MiB` document cap, or multi-provider failure-domain diversity) is missing.

### What Happens If an Attacker Achieves `root` on Node 5?

Suppose an advanced attacker exploits a zero-day in a cloud hypervisor or Linux kernel on **Node 5 (`OCI`)** and dumps **100% of Node 5's disk, environment variables, and live process RAM**:

| What the Attacker Tries on Compromised Node 5 | Why It Mathematically Fails in Heartwood |
| :--- | :--- |
| **Read customer PII (`tax_id`, `vault_note`, KYC docs) from RAM or disk** | Columns marked `@e2ee` are padded to `64`-byte `HWP1` blocks and encrypted *on the client device* under the user's `mlock`ed `UserDataKey`. **Zero user or admin private keys exist on any validator.** |
| **MITM `GET /auth/v1/e2ee/role-keys` with a rogue `X25519` key** | `heartwood-client-core` verifies offline that every role key carries a valid `M`-of-`N` (`2`-of-`3`) `UpsertAdminRoleCert` signed by the client's pinned genesis Superadmin `Ed25519` public keys. |
| **Decrypt client PFS traffic sent to Nodes 1–4** | PFS session tickets are **never** derived from `platform_secret`; they are sealed to each target node's auto-rotating **15-minute volatile `mlock` RAM `X25519` key** (`pin_to_responder_node: true`). |
| **Decrypt `.hwd` or replicated `.chk` blob files stolen from Nodes 1–4** | Every validator encrypts both `.hwd`/`dag.wal` and `LocalChunkStore` `.chk` chunks under its **own isolated local `disk_encryption_key`** (with atomic online DEK rotation). |
| **Forge a wallet credit or alter a user's balance in the BFT DAG** | Honest Nodes 1–4 independently verify the end user's `Ed25519` signature (bound to `x-hw-pfs-session`) against their compiled `.hws` schema and reject forged DAG commands. |
| **Blackhole honest users via false-flag `ReportValidatorThreats`** | `1` rogue validator (`< 2f + 1`) caps strictly at `PenaltyBox` (never `HardDrop`), where `Ed25519`-authenticated users bypass PoW with zero friction. |

---

## Run the 5-Node Red-Team Attack Gauntlet Yourself

Every single defense above is proven against a live 5-provider HTTPS cluster in [`crates/heartwood/tests/red_team_attack_gauntlet.rs`](https://github.com/superlexicon/heartwood/blob/main/crates/heartwood/tests/red_team_attack_gauntlet.rs):

```bash
cargo test -p heartwood --test red_team_attack_gauntlet -- --nocapture --test-threads=1
```
