# Why Heartwood Replaces 16 Infrastructure Layers

<p align="center">
  <img src="https://raw.githubusercontent.com/superlexicon/heartwood/main/docs/assets/stack-collapse-infographic.svg" alt="16 Fragile Cloud Services Collapsed into 1 Heartwood Binary" width="100%"/>
</p>

## Complexity Is the #1 Enemy of Both Uptime and Security

Over the last decade, deploying a "production-grade" transactional application came to mean stitching together **16 distinct systems**:

1. **CDN Edge** (terminating TLS and inspecting traffic in cleartext)
2. **Cloud WAF** (static regex rules disconnected from real application identity)
3. **Reverse Proxy** (`Nginx` / `Envoy` forwarding unencrypted HTTP inside the VPC)
4. **Load Balancer** (polling `/health` endpoints with multi-second failure detection lag)
5. **Kubernetes / Docker Mesh** (thousands of lines of YAML, CNI overlays, sidecars, and control-plane upgrades)
6. **VPN / Bastion Hosts** (perimeter tunnels where one phished laptop grants lateral network access)
7. **External Identity & MFA** (`Auth0` / `Entra` bearer JWTs + `Twilio` SMS / email OTP vulnerable to infostealers and SIM-swaps)
8. **Imperative API Microservices** (`Node.js` / `Go` / `Python` servers holding God-mode `.env` DB credentials and hand-written RBAC `if` checks)
9. **In-Memory Cache** (`Redis` / `ElastiCache` introducing cache-invalidation split-brain)
10. **Primary SQL DBMS** (mutable balance columns, plaintext host RAM, and primary/replica failover stalls)
11. **NoSQL Document Store** (maintained separately just to serve nested JSON views to mobile/web apps)
12. **Time-Series Database** (`InfluxDB` / `Timescale` fed via fragile dual-writes)
13. **Message Broker & WebSocket Tier** (`Kafka` / `RabbitMQ` + push servers duplicating row-level visibility rules)
14. **Object Storage** (`AWS S3` / `MinIO` buckets for KYC documents and media)
15. **Nightly Backup Pipelines** (snapshot jobs with hours of data-loss `RPO` and multi-hour restore `RTO`)
16. **Schema Migration Runners** (`Flyway` / CI jobs racing against Blue/Green container rollouts)

---

## The Heartwood Design Pattern: Vertical Integration + Horizontal BFT Distribution

Heartwood asks a foundational question: **What happens when the Edge Shield, PFS Transport, PKI Auth, Declarative API Server, Realtime SSE Broker, Encrypted Document Vault, and Storage Engine are compiled into a single deterministic state machine replicated across 5 independent clouds?**

- **No Reverse-Proxy Cleartext Gap:** Clients establish an ephemeral `X25519 + ChaCha20-Poly1305` PFS envelope directly with validators. Even if you place an untrusted CDN or anycast router in front for DDoS absorption, it never sees plaintext queries, request bodies, responses, or SSE events.
- **No VPNs or Hidden Admin Ports:** User calls, `1`-of-Admin operational calls, and `M`-of-`N` (`M >= 2`) Superadmin governance calls all run over the **single hardened HTTPS port (`443`)**, protected by offline `Ed25519` hardware-backed signatures and a Priority Admin Lane.
- **No Kubernetes Required:** Production deployment is literally **5 bare Linux VMs** (`systemd` running `heartwood`) across 5 separate cloud failure domains (`AWS`, `GCP`, `Azure`, `Hetzner`, `OCI`).
- **No SQL vs. NoSQL vs. Redis Trade-Off:** You store normalized, ACID-constrained tables (`FOREIGN KEY`, `UNIQUE`, `LEDGER(MIN 0)`, `timeseries`), query them in **`~1.5 µs`** directly from wait-free CoW RAM snapshots, and expose nested JSON `projection` views and `SSE` change streams automatically.
