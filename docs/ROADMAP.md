# v1.0 release gates
v1.0.0-rc.1 is a research release candidate, not stable v1.0.
Implemented reference: VIM1 encrypted manifest and payload, ML-KEM-768 / ML-DSA-65, SHA-256, pinned CVNSS4.0, selective document lookup, fixed and Gear CDC, dedup, CLI, local MCP source, website, synthetic benchmark.
Gear CDC is independent and is not FastCDC. New reader accepts legacy VIM1; old reader may reject archives with many small chunks. No new codec is introduced.
Required before stable: external security review, dependency hash locking, fuzz and crash tests, reproducible corpus benchmarks, MCP end-to-end client validation, author key attestation, format interoperability and scalability. Remaining scope: B27 and KiFa codec adapters, LOUDS/Roaring, transactional CoW journal, semantic quantization, Rust/WASM, remote authenticated gateway and ViStream ingestion. Do not describe these as implemented.
