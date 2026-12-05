# Conference research plan: Cyphra SDK

Status: evidence-backed SDK plan, updated 5 December 2026

Paper synchronization source: [`PAPER_CONTEXT.md`](PAPER_CONTEXT.md). Update that snapshot first whenever the SDK implementation or release state changes.

## Positioning

Working title:

> Cyphra: An Evidence-Driven Evaluation of Hybrid X25519/ML-KEM-768 Messaging SDKs Under Harvest-Now-Decrypt-Later Threats

The current artifact is `cyphra 0.3.1`, an SDK-only package with no interactive terminal client or high-level application coordinator. It has 57 passing tests, a committed benchmark harness and generated raw result set, but no formal proof, independent audit, or production deployment study. The paper should be positioned as systems/security engineering and measurement, not as a new cryptographic primitive. NIST standardized ML-KEM in FIPS 203, and SP 800-227 now gives guidance for using KEMs; the contribution must therefore be the protocol engineering, threat-model clarity, reproducible implementation, and measurements around a real SDK rather than “we invented post-quantum encryption.”

The attached social-media post is useful motivation for migration planning, but its claim that a frontier lab cracked RSA-2048 is unverified and must not appear as a premise, result, or citation. The paper should say “harvest now, decrypt later” and “future cryptanalytic risk,” with sources and assumptions stated explicitly.

## Research question

How much security-relevant and operational cost does a mandatory PQ/T hybrid envelope add to a reusable relay-blind messaging SDK, and which protocol features are required before the SDK can claim asynchronous forward secrecy?

### Research questions

1. **Security composition:** Does combining fresh X25519 and ML-KEM-768 outputs with a domain-separated KDF preserve confidentiality when either one of the component assumptions fails, subject to the stated threat model?
2. **Systems cost:** What are the message-size, key-generation, encapsulation, decapsulation, latency, throughput, memory, and SQLCipher-at-rest costs compared with X25519-only and ML-KEM-768-only baselines?
3. **Active attacks:** Which implementation failures are caught by bundle signatures, fingerprint approval, authenticated associated data, replay state, and strict parsing—and which require protocol redesign?
4. **Lifecycle properties:** What happens after a recipient static KEM key, signing key, device database, or relay is compromised? In particular, can the current envelope claim forward secrecy or post-quantum authentication?
5. **Deployability:** Can an application integrate the SDK without giving the relay plaintext, private keys, or derived message keys, while still supporting replaceable HTTP/WebSocket transports?

## Claims we can responsibly make

- The SDK implements a PQ/T hybrid key-establishment construction using X25519 and ML-KEM-768, with AES-256-GCM for message content and Ed25519 for current identity/envelope signatures.
- The relay sees metadata and opaque payloads but does not need the message plaintext or private key material.
- SQLCipher protects local database contents when the database key and passphrase remain secret.
- The implementation and artifacts are reproducible under the documented environment.

## Claims we must not make yet

- “Signal-equivalent” or “complete E2EE protocol.” The current SDK has no Double Ratchet and no one-time PQ prekey lifecycle.
- “Post-quantum authentication.” Ed25519 is not a post-quantum signature. A future ML-DSA or hybrid authentication track must be evaluated separately.
- “Forward secrecy after endpoint compromise.” Static recipient KEM material can expose recorded envelopes if the relevant private key is later compromised.
- “Anonymous” or “metadata-private.” Identity IDs, timing, sizes, and routing metadata remain observable.
- “FIPS-validated” or “production secure.” Using a FIPS-standard algorithm is not the same as having a validated cryptographic module or an independently reviewed protocol.

## Baselines and experiments

### Baselines

Implement the same envelope API and AEAD framing for:

- X25519-only;
- ML-KEM-768-only;
- X25519 + ML-KEM-768 hybrid (the SDK default);
- optional PQXDH-inspired prekey variant after the lifecycle work below.

Keep the baseline code behind an explicit research-only module. It must never be selectable by the production default or silently negotiated on the wire.

### Performance matrix

The committed harness at [`research/bench/`](bench/) measures 1, 256, 4 KiB, 64 KiB, and 1 MiB plaintext sizes with 10,000 operations after warm-up for each recorded microbenchmark:

- identity/key-bundle generation;
- per-message encapsulation and decapsulation;
- encryption and decryption latency (p50, p95, p99);
- serialized envelope bytes and expansion factor;
- peak resident memory during key generation and message processing;
- messages/second under concurrent transport load;
- SQLCipher insert, read, reopen, and wrong-key failure behavior;
- CPU and battery proxy measurements on one laptop and one ARM device if available.

Report Python version, OS, CPU model, library versions, random-seed policy, warm-up policy, sample count, confidence intervals, and whether the ML-KEM backend is hardware-accelerated. The current macOS/Python 3.10 raw result is [`results/macos-python310.json`](../results/macos-python310.json), its manifest is [`results/macos-python310.manifest.json`](../results/macos-python310.manifest.json), and the generated analysis is [`results/macos-python310.md`](../results/macos-python310.md) with [`results/macos-python310.svg`](../results/macos-python310.svg). These are measurements from one machine, not universal performance claims.

### Security evaluation

Build a negative-test matrix for:

- classical-only downgrade and unknown suite values;
- public-bundle substitution and signature forgery;
- recipient/key-ID mismatch;
- envelope header, routing, nonce, KDF-salt, ciphertext, and signature tampering;
- replay, duplicate message IDs, stale timestamps, and future timestamps;
- malformed base64, oversized frames, invalid lengths, and resource exhaustion;
- relay sender spoofing and offline recipient behavior;
- wrong SQLCipher key and plaintext leakage into files, logs, or relay frames;
- key rotation and stale-bundle behavior.

Use property-based and mutation tests where they provide more coverage than hand-written cases. Add a protocol-state model for registration, bundle lookup, approval, submission, receipt, decryption, and rotation.

### Protocol/lifecycle work required before a stronger paper

1. Add signed, bounded-lifetime prekeys and one-time X25519/ML-KEM prekeys for asynchronous initiation.
2. Define atomic server-side consumption and replay semantics for one-time prekeys.
3. Add a ratcheting session layer or explicitly scope the paper to the initial message envelope.
4. Decide whether identity authentication remains Ed25519 or becomes a documented classical/PQ hybrid with ML-DSA; benchmark signature size and verification cost before changing the default.
5. Add key rotation, revocation, device binding, and recovery semantics.
6. Specify a compromise matrix covering relay compromise, database theft, endpoint compromise, signing-key compromise, KEM-key compromise, and malicious-directory behavior.

These items are not “polish”; they determine which security properties the paper can claim.

## Candidate venues and timing

The most realistic near-term target is **USENIX Security '27 Cycle 2** if the team can produce a complete, reproducible systems paper. The official CFP lists mandatory registration on 19 January 2027 and paper submission on 26 January 2027, with a 13-page body limit and a required Open Science Appendix. The venue explicitly solicits systems security, network security, protocol analysis, applied cryptography, and security measurement work.

**NDSS 2027** is a useful fit for network/distributed-systems security, but its fall-cycle paper deadline has passed; the plan should track its poster/artifact opportunities and the next cycle rather than force a late submission. **IEEE S&P 2027 Cycle 2** also had a November 2026 submission deadline, so it is a later-cycle target unless the organizers open a new opportunity.

Do not optimize for a venue before the evidence exists. A workshop, poster, artifact track, or student research symposium is a better outcome than overclaiming a production protocol in a top-tier paper.

## Six-week execution plan

| Window | Deliverable | Exit criterion |
| --- | --- | --- |
| 1–5 Dec 2026 | Freeze threat model, claim boundary, protocol version, and baselines | One-page threat model approved; no unsupported RSA-crack premise |
| 6–15 Dec | Complete benchmark harness and lifecycle design | Reproducible CLI/JSON output; compromise matrix reviewed |
| 16–23 Dec | Implement prekey/rotation or narrow the paper to the envelope | Tests cover every claimed property and every non-goal is explicit |
| 24 Dec–4 Jan | Run performance, storage, transport, and attack experiments | Raw results, environment manifest, and scripts committed |
| 5–11 Jan | Draft paper, figures, artifact appendix, and ethics section | Internal review finds no unmeasured claim |
| 12–18 Jan | Mock review and reproducibility pass | Fresh machine reproduces key tables and figures |
| 19 Jan | USENIX registration decision | Register only if the abstract and author list are stable |
| 26 Jan | Submission decision | Submit a complete paper or switch to workshop/poster/artifact track |

If the lifecycle work cannot be completed by the first experiment gate, make the paper explicitly about **a measurable hybrid envelope SDK** and leave asynchronous forward secrecy as future work. That is a defensible paper; an inflated security claim is not.

## Artifact checklist

- pinned `pyproject.toml`/lock file and Python version;
- benchmark and attack-test commands with machine-readable output;
- raw measurements plus analysis notebooks/scripts;
- protocol diagrams and state machine;
- threat model and compromise matrix;
- reproducible SQLCipher setup instructions;
- anonymous artifact repository for double-blind review;
- SBOM/dependency inventory and license review;
- disclosure/ethics statement covering cryptographic misuse and relay abuse;
- a short limitations document that reviewers can find without reverse-engineering the code.

## Primary reading list

- [NIST FIPS 203: ML-KEM](https://csrc.nist.gov/pubs/fips/203/final)
- [NIST SP 800-227: Recommendations for Key-Encapsulation Mechanisms](https://csrc.nist.gov/pubs/sp/800/227/final)
- [IETF RFC 9794: Terminology for Post-Quantum Traditional Hybrid Schemes](https://datatracker.ietf.org/doc/rfc9794/)
- [IETF RFC 9954: Hybrid Key Exchange in TLS 1.3](https://datatracker.ietf.org/doc/rfc9954/)
- [Signal PQXDH specification](https://signal.org/docs/specifications/pqxdh/)
- [USENIX Security '27 Call for Papers](https://www.usenix.org/conference/usenixsecurity27/call-for-papers)
- [NDSS Symposium 2027 Call for Papers](https://www.ndss-symposium.org/ndss2027/submissions/call-for-papers/)
- [IEEE S&P 2027 Call for Papers](https://sp2027.ieee-security.org/cfpapers.html)

Re-check all venue dates and requirements immediately before registration; conference pages can change after this plan is written.
