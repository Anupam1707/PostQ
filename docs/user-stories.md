# SDK integration stories

These stories describe responsibilities at the library boundary. They do not define a user interface or application workflow.

## Cryptographic composition

- As an SDK integrator, I can generate a hybrid private key and signed public bundle without importing an application coordinator.
- As an SDK integrator, I must provide a recipient bundle, authenticated sender key, and context to produce a signed sealed box.
- As an SDK integrator, I must provide a trusted expected sender and the same context to open an authenticated message.
- As an integrator with an explicitly anonymous use case, I can select separately named anonymous seal/open functions.
- As a security reviewer, I can verify that unsupported suite versions, malformed encodings, bad signatures, wrong recipients, and context mismatches fail closed.

## Local data

- As an SDK integrator, I can persist sealed-box bytes in SQLCipher using an Argon2id-derived key.
- As an SDK integrator, I can check the encrypted store format, reject duplicate message IDs, and rotate the SQLCipher key.
- As an operator, I can upgrade Argon2id settings while keeping their parameters in application-owned configuration.

## Networking

- As an SDK integrator, I can implement the transport protocol for my own service or use the optional HTTP/WebSocket examples.
- As a relay operator, I can route opaque payload bytes without a message decryption key while recognizing that routing metadata remains visible.
- As a security reviewer, I can inspect relay modules independently from the cryptographic and SQLCipher packages.

## Evidence

- As a maintainer, I can run the test suite, strict type checks, and linter on Linux and macOS with supported Python versions.
- As a researcher, I can regenerate machine-readable benchmark results from a clean tagged commit and report the source hash and environment.
- As a paper author, I can separate tested implementation claims, measured claims, proposed work, and out-of-scope claims in `research/PAPER_CONTEXT.md`.
