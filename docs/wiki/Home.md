<p align="center">
  <img src="https://raw.githubusercontent.com/superlexicon/heartwood/main/docs/assets/heartwood-hero-banner.svg" alt="Heartwood — One Binary. Five Independent Clouds. Zero Infrastructure Maze." width="100%"/>
</p>

# Welcome to the Heartwood Wiki

**Heartwood** is the first **vertically integrated and horizontally distributed Byzantine-Fault-Tolerant (`Mysticeti-BFT`) application framework**. It collapses **16+ separate cloud infrastructure layers** into **one 100% pure-Rust binary** running on `5+` independent bare Linux VMs—paired with a single pure-Rust + Flutter client cryptography core across macOS, iOS, Android, Linux, Windows, and Web.

---

## Explore the Visual Chapters

1. **[Why Heartwood Replaces 16 Infrastructure Layers](Why-Heartwood-Replaces-16-Layers.md)**  
   How one binary eliminates CDNs/WAFs, reverse proxies, load balancers, Kubernetes/Docker clusters, VPNs, API servers, Auth0/SMS MFA, Redis, SQL, NoSQL, time-series DBs, message brokers, S3 buckets, backup pipelines, and migration runners.
2. **[Achieving Near-Zero Downtime, `0 ms` RTO & `0` RPO](Zero-Downtime-Zero-RTO-Zero-RPO.md)**  
   How leaderless all-peer `Mysticeti-BFT` causal DAG consensus survives node crashes, active host compromises, rolling schema upgrades, and bad application logic deployments (`M`-of-`N` live `AS OF LSN` rewind) with zero interruption.
3. **[Bulletproof All-or-Nothing Security (`f = 1` Root Breach Immunity)](Bulletproof-All-Or-Nothing-Security.md)**  
   Inside Heartwood's 6 concentric cryptographic rings—Dual-Key self-custody, `64`-byte padded client `@e2ee`, `mlock` RAM keys, volatile PFS wire tickets, preemptive cross-node L7 PoW shielding, and the 54-test Red-Team verification suite.
4. **[One Declarative `.hws` File & Verified Cluster Benchmarks](One-HWS-File-And-Benchmarks.md)**  
   How a 25-line `.hws` file compiles your entire SQL/NoSQL/API/SSE backend and achieves `1.1–3.5 µs` in-RAM reads (`280k–676k QPS`) and `3.6x–5.6x` faster hot-wallet throughput than MariaDB Galera with `0` deadlock aborts.

---

## Publishing This Directory to GitHub's Native `Wiki` Tab

Once you enable the **Wiki** tab in your GitHub repository settings (and create the initial placeholder page in the GitHub UI so `heartwood.wiki.git` is initialized), sync all visual Wiki chapters with:

```bash
git clone git@github.com:superlexicon/heartwood.wiki.git /tmp/heartwood-wiki
cp docs/wiki/*.md /tmp/heartwood-wiki/
cd /tmp/heartwood-wiki && git add . && git commit -m "Publish visual Heartwood product wiki" && git push
```
