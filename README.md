# vim — Vietnamese Native AI Memory Engine
**Phát triển: Long Ngo · v1.2.0-rc.1 research release candidate**
Small Model — Large Compressed Memory — On-Demand Intelligence.

Intelligence = Reasoning + Memory + Knowledge Retrieval + Action.
VIM1 is an independent experimental format, not HyperFold-compatible. CVNSS4.0 is the immutable language projection; original bytes remain authoritative. The converter is reused verbatim from Bila-G2P (Git blob 1d9d336bf19d8aa59807761cf02f99f35718748e, Apache-2.0). Chữ VN song song 4.0 do Kiều Trường Lâm và Trần Tư Bình đồng sáng tác; bản quyền tác giả số 1850/2020/QTG ngày 25/3/2020 (attribution supplied by project maintainer).
 
## Run
Python 3.10+, Node.js 22+, cryptography 51.0.1 with a PQ-capable backend.
```sh
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
python examples/demo.py
```
The demo uses ephemeral keys, never a claimed Long Ngo identity. Real signing keys must be generated and protected by the maintainer outside this repository. Verify a pinned trusted public key, never one supplied by an untrusted archive.

## SDK
See vim_engine.py and examples/demo.py. pack(path, documents, signing_key, recipient_public_key) accepts logical document names mapped to bytes. Vault(path, trusted_signer, recipient_private_key) authenticates the encrypted index before reading any payload. search(query, mode="folded", top_k=5) supports exact (NFC casefold substring), folded (accent-insensitive), and cvss (CVNSS projection of CQN input). CVSS collisions are candidates, not semantic equivalence. read(name) returns exact original bytes. verify_all() reads every block, unlike selective search.
 
## Security
SHA-256 is integrity, not identity. ML-DSA-65 authenticates the manifest and header; ML-KEM-768 + HKDF-SHA256 establishes a per-archive AES-256-GCM key. Both index and payload are encrypted. Fixed nonce counter is scoped to a fresh KEM encapsulation and random archive salt. No legacy downgrade. No private keys in Git.
See docs/VIM1.md and docs/SECURITY.md. The source attestation script generates a SHA-256 inventory and optionally signs/verifies it with a separately trusted ML-DSA key. No maintainer signature has been issued.
 
## Current limits
Bounded, local, immutable snapshot; no filesystem extraction, remote service, FastCDC, Roaring, B27 codec integration, semantic embedding, journal, production crash recovery, or independent pentest. Fixed 64 KiB or independent Gear CDC (16–64 KiB) chunks, zlib/raw, exact dedup, Python trigram posting sets. Index resides in memory. Limits intentionally small; no production-readiness or compression superiority claims. API is a reference SDK, not a published package.
 
## Ecosystem
CVNSS4.0/Bila-G2P -> VIM1 -> ViPath/KiFa -> TinyKk/ViNano -> ViCore/MCP.
B27, Vcorplus and ViStream are future integration targets, not bundled implementations.

## Source integrity and maintainer attestation
[Published SHA-256 inventory](docs/source-sha256-v0.1.0.json) covers the original implementation commit named in that file, not subsequent fixes. `tools/attest.py manifest` hashes exact Git blobs from HEAD, independent of checkout line endings. Sign only a reviewed commit using a private ML-DSA-65 seed stored outside the repo; use an independently authenticated raw public key to verify. Example commands:

```sh
python tools/attest.py manifest source-manifest.json
python tools/attest.py sign source-manifest.json --key /secure/longngo.seed --signature source.sig
python tools/attest.py verify source-manifest.json --key /trusted/longngo.pub --signature source.sig
```
The paths are examples, not provisioned keys. Test keys are ephemeral and do not attest Long Ngo's identity.

## v1.0.0-rc.1 extensions
MIT for original vim code; vendor converter remains Apache-2.0. CLI: `python vim_cli.py --help`. Generate keys in a new directory OUTSIDE the repository, protect the directory and seeds (Windows ACLs require operator verification). Never commit keys. `python vim_cli.py keygen ../vim-keys`. Pack: `python vim_cli.py pack memory.vim knowledge.txt --signer-seed ../vim-keys/signer.seed --recipient-public ../vim-keys/recipient.pub --strategy gear`. Read/search/info/verify accept `--trusted-signer ../vim-keys/signer.pub --recipient-seed ../vim-keys/recipient.seed`. SDK pack defaults fixed for compatibility; gear is independent CDC, not FastCDC. Legacy reader may reject new high chunk counts. 
Local read-only MCP: `python -m pip install -r requirements-mcp.txt`; set VIM_ARCHIVE, VIM_TRUSTED_SIGNER, VIM_RECIPIENT_SEED to absolute paths then run `python vim_mcp.py` via stdio. No remote service or automatic tool actions. MCP requires interoperability testing. Benchmark: `python examples/bench.py` synthetic smoke data only. Website: `index.html` with assets in `site/`; serve with `python -m http.server 8000`. Existing Pages deployment is configured for main / root. Public URL: https://xulytiengviet.github.io/Demand/.
See [release gates](docs/ROADMAP.md). No stable or audited claim.

## Archive Studio / ViOS
[Online studio](https://xulytiengviet.github.io/Demand/#studio) works locally in Chromium; selects, packs, downloads, reopens, searches and restores files. [VIMWEB1 format](docs/VIMWEB1.md). Portable .vimw is integrity-only (not encrypted/signed). Convert to authenticated VIM1 with `python vim_web_bridge.py memory.vimw memory.vim --signer-seed ../vim-keys/signer.seed --recipient-public ../vim-keys/recipient.pub`. Same browser modules in ViOS. No upload to server, no host shell access. Search scans UTF-8 text, not an inverted index. Keep original archives and keys separately.

## Adaptive browser compression
VIMWEB2 (vim.web/2) adds compressed metadata, B27F browser implementation based on pinned B27 record spec, CVNSS exact inverse check, and a distinct vios.trit/1 pack5 record profile. FAST/BALANCED/DEEP; RAW/DEFLATE fallback. All emitted codecs use DEFLATE or raw; Brotli is deliberately excluded for Chromium/Node portability. Existing VIMWEB1 readable; UI chooses smaller of legacy and new container. No guaranteed reduction. [Format](docs/VIMWEB2.md). Python bridge requires Node 22 for V2. No B27N/WASM claim.

## CVNSS-first Agent profile (v1.2 RC)
New recommended AI data contract: [vim.agent/1](docs/VIM-AGENT.md). Identical logical catalog for .vim and .vimw, explicit .cvss input (no CQN conversion), original SVG code and optional CVNSS captions. Qwen-SVG-inspired typed source adapter; no rendering/model inference. Browser defaults to agent profile; legacy remains available. Native CLI: python vim_agent.py --help. Native SDK and read-only MCP agent_* tools. Direct CVNSS search, separate from legacy CQN projection. ASCII checks do not certify GOLD or tokenizer/model compatibility. Limits and RC validation gates remain.
