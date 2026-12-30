# Security Policy

## Supported Versions

Security fixes are applied to the latest minor release on `main`.

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues.

Instead, report vulnerabilities privately via **GitHub Security Advisories** ("Report a vulnerability" in the repository's **Security** tab). Include:

- A description of the issue and potential impact (e.g., path traversal, symlink escape, decompression bomb, panic/DoS).
- Minimal reproduction steps or a minimal archive fixture.
- Affected crate version and target platform.

We aim to acknowledge reports within 72 hours and coordinate disclosure once a fix is ready.

## Security Design Goals

- `#![forbid(unsafe_code)]` enforced across the workspace with zero C FFI dependencies.
- Constant-memory streaming with bounded header, allocation, and recursion limits.
- TOCTOU-free dirfd-relative extraction (`*at` syscalls via `rustix`) with path traversal and symlink-escape protections.
