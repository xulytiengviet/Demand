# VIMWEB1 / vim.web/1 — Long Ngo, MIT
Portable local browser archive, extension .vimw. Not VIM1 (.vim), not encrypted, not signed, not PQC. SHA-256 detects accidental corruption; an attacker can recompute it. Use only for non-sensitive data. For authenticated encrypted storage convert to VIM1 with the trusted native SDK.
 
Binary layout (big endian):
- 0..7: ASCII VIMWEB1 followed by LF.
- 8..11: unsigned 32-bit manifest UTF-8 byte length.
- 12..43: SHA-256 raw bytes of manifest.
- 44..44+n-1: UTF-8 JSON manifest. Fields format=VIMWEB1, abi=vim.web/1, security=integrity-only, documents[], blocks[].
- Remaining: contiguous raw or RFC1950 zlib/DEFLATE blocks. Block offsets relative to payload start; no trailing bytes.
 
documents: name (logical basename, unique), size, sha256 (lowercase hex original bytes), blocks (zero-based IDs in order).
blocks: sha256, size, offset, stored, codec (raw/deflate). Fixed 64 KiB chunks, tail shorter; dedup by SHA-256. Compression used only when smaller. Empty files have zero blocks.
Limits: 512 files, 1 MiB per file, 16 MiB total original, 2 MiB manifest. No paths, executable extraction, server upload, or persistent browser storage. Reading one file validates only its blocks; verify checks all. Search scans UTF-8 files and folds marks/đ; not a stored inverted index, PDF parser or CVNSS converter. File names are untrusted data.
 
ViOS browser ABI independent of vios.trit/1. Same ES modules are vendored in ViOS, no CDN or host/guest bridge. Chromium secure context (HTTPS or loopback), CompressionStream/DecompressionStream and Web Crypto required. Native Python bridge validates all file bytes before VIM1 packing using recipient public key and signer private key. It does not attest the original .vimw author.
