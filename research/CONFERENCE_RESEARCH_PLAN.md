# Conference research plan: Cyphra SDK

Status checked 7 December 2026. The paper-facing implementation/evidence snapshot is [`PAPER_CONTEXT.md`](PAPER_CONTEXT.md). Update it whenever code or measurements change.

## Paper scope

Working title:

> Cyphra: Engineering and Measuring a Hybrid X25519/ML-KEM-768 Sealed-Message SDK

The defensible scope is systems/security engineering and measurement of a reusable SDK envelope, its encrypted local store, and an optional relay boundary. The work does not introduce a cryptographic primitive and should not be presented as a complete messaging protocol. The social-media post that motivated the project alleges a break of RSA-2048; that claim is unverified and must not appear as fact or as the paper's premise.

### Research questions

1. What implementation and wire-size cost does mandatory X25519 + ML-KEM-768 add to signed message sealing and opening, compared with single-component research baselines and a library-level sealed-box API?
2. Which misuse barriers are present in the SDK API (explicit sender trust, context, fixed suite, strict parser, encrypted local store), and which lifecycle failures remain outside it?
3. What local SQLCipher, Argon2id, and loopback relay costs appear under a reproducible workload on different machines?

The main contribution must be stated in terms of what the released artifact and measurements actually establish. A hybrid construction using standardized algorithms is not itself a new primitive or a security proof.

## Venue and timing

As checked on 7 December 2026, the most plausible near-term main-conference target is **USENIX Security '27 Cycle 2**: mandatory registration is 19 January 2027 and paper submission is 26 January 2027. The CFP calls for completed, scientifically sound papers, allows 13 pages of body text, requires an Open Science appendix, requires the LaTeX template, and requires an AI-use statement in HotCRP. Double-blind review requires anonymous artifact links without identifying metadata; the public repository must not be linked directly in a blinded submission. The remaining schedule is tight; submit only if the results and limitations survive internal review. [Official CFP](https://www.usenix.org/conference/usenixsecurity27/call-for-papers)

**NDSS 2027** is closed to new papers: its fall-cycle paper deadline was 19 August 2026 and author notification was 2 December. The 5 January 2027 major-revision date applies only to submissions already invited to revise. Artifact and poster calls remain separate opportunities; check their current instructions before choosing them. [Official NDSS call](https://www.ndss-symposium.org/ndss2027/submissions/call-for-papers/), [submissions page](https://www.ndss-symposium.org/ndss2027/submissions/)

**IEEE S&P 2027 Cycle 2** submission closed on 17 November 2026. It is not a live deadline for this version of the paper. [Official CFP](https://sp2027.ieee-security.org/cfpapers.html)

Re-check dates, page limits, AI-use rules, artifact policies, anonymity instructions, and concurrent-submission requirements before registration. Deadlines can be updated.

## Evidence gates

### Gate 1: implementation claims

- Run the whole test suite on Python 3.10–3.13 and Linux/macOS.
- Run strict mypy and Ruff in CI.
- Review wire vectors, independent HKDF verification, parser bounds, all KEM transcript fields, message mutations, bundle trust, anonymous flow, SQLCipher wrong-key/rekey behavior, and relay opacity.
- Document the static-key compromise, classical signature, missing ratchet/prekeys, local replay scope, Python zeroization boundary, and relay metadata exposure.

### Gate 2: measurements

The harness uses the same benchmark call shape for Cyphra, X25519-only, ML-KEM-768-only, and PyNaCl SealedBox + Ed25519. Baselines have separate wire formats and algorithms; report them as engineering comparisons, not as equivalent security protocols. The default matrix is 1, 256, 4 KiB, 64 KiB, and 1 MiB payloads, 10,000 timed operations after 100 warmups for each microbenchmark, p50/p95/p99 plus bootstrap intervals, and recorded package versions.

Measurements include key generation, seal/open, primitive operations, wire size, sampled process RSS and Python allocation peaks, local SQLCipher insert and indexed point-read, Argon2id derivation, and an opaque WebSocket submit/receive loop. Throughput is completed local submit/receive exchanges divided by operation-phase wall time at concurrency 32; it is not a network capacity claim. SQLCipher uses 256-byte messages to bound database growth. The ML-KEM binding does not report hardware acceleration.

The first full run completed from clean tag `v0.4.0-rc.1` on an Apple M5 arm64 Mac. A second full run completed on a GitHub-hosted Ubuntu 24.04 x86-64 VM (AMD EPYC 9V74, 2 visible vCPUs, CPython 3.10.22), checking out exact clean release tag `v0.4.0` at commit `88e4bddca8d3c2655d1790221d6360be90f147bf`. Raw JSON, manifests, generated tables, figures, and the Mac compact summary are committed under [`results/`](results/). The measurements use the same 68-record workload and settings; both runs are single observations with cumulative per-process RSS.

Run each benchmark only from a clean tagged commit. Preserve raw JSON and manifest, commit hash, OS, CPU, Python and dependency versions, and generated analysis. The two current results support descriptive comparisons between these recorded hosts only. They do not support pooled confidence intervals, hardware-normalized performance claims, or machine-independent trends; repeat each host and add physical hardware before making broader claims.

The Ubuntu 24.04 x86-64 workflow at [`.github/workflows/research-benchmark.yml`](../.github/workflows/research-benchmark.yml) [completed successfully](https://github.com/Anupam1707/PostQ/actions/runs/47691187674) with `release_tag=v0.4.0`. The manifest confirms the exact release commit and a clean tree; the archived raw measurements, manifest, and analysis are now checked into `research/results/`. This Actions-hosted VM adds an independent OS/architecture environment, but its virtualized CPU is not a controlled physical-machine comparison.

### Gate 3: misuse study

The checked-in study snippets use the same nominal 256-byte message task for Cyphra, PyNaCl SealedBox, and manually composed X25519/HKDF/AES-GCM. A fourth ML-KEM-only snippet deliberately demonstrates that a KEM derives a shared key but does not encrypt a message. The script prints physical LOC, nonblank LOC, byte count, the explicitly enumerated security-decision count, and installed versions. LOC and decision counts are descriptive integration surface only; they do not measure security or programmer error rate. Any user study would need a separate ethics review and protocol.

## Threat-model boundary for the paper

The relay can observe identities used for routing, time, sizes, and public bundles, and can drop, replay, reorder, or replace packets. The receiver must authenticate the sender bundle independently of the relay. The threat model assumes endpoints, cryptographic backends, and passphrases are not compromised while in use. The paper must not claim metadata privacy, post-quantum authentication, forward secrecy after static-key compromise, Signal equivalence, FIPS validation, formal proof, or independent audit.

## Six-week submission plan

| Dates (2026–27) | Work | Exit criterion |
| --- | --- | --- |
| 6–8 Dec | Freeze API, v2 transcript, claim boundary, threat model, and first clean-tag Mac run | Source tag, vectors, paper snapshot, and first raw result exist (completed early) |
| 9–16 Dec | Complete CI matrix; reproduce the Mac run and inspect outliers and baseline semantics | Matrix result, repeat-run comparison, and documented deviations |
| 17–23 Dec | Analyze cross-host variation, review RSS design, and plan within-host repeats or physical Linux measurements | Explicit per-host uncertainty and a decision on further replication |
| 24 Dec–4 Jan | Security review, attack matrix, measurement replication, artifact cleanup | No unsupported claim; all paper tables regenerate |
| 5–11 Jan | Draft paper, figures, Open Science appendix, disclosure/ethics, AI-use statement | Complete manuscript with author review |
| 12–18 Jan | Mock review and submission feasibility decision | Register only if evidence and author list are stable |
| 19 Jan | USENIX Cycle 2 registration | Tentative title, authors, abstract, topics submitted |
| 20–25 Jan | Final review and artifact freeze | PDF and artifact appendix pass a clean reproduction |
| 26 Jan | Submission decision | Submit a complete paper or select a later venue |

If the second machine, attack review, or authors' review is not completed, defer rather than present a one-machine SDK benchmark as a broad security result. A poster, artifact track, or later cycle is preferable to a rushed or inflated claim.

## Artifact checklist

- pinned dependencies and supported Python matrix;
- v2 wire specification, vectors, test suite, and threat model;
- benchmark command, raw results, environment manifests, analysis and figure generator;
- misuse-study snippets, LOC script, and parameter/version notes;
- updated SBOM and license inventory;
- clean source tag and reproducibility instructions;
- anonymized source/artifacts if the selected venue requires them;
- venue-specific AI-use statement and disclosure/ethics section.
