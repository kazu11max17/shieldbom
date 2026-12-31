# Contributing to ShieldBOM

Thank you for your interest in contributing to ShieldBOM! This document explains how to get started.

## Development Setup

```bash
# Clone the repository
git clone https://github.com/kazu11max17/shieldbom.git
cd shieldbom

# Build
cargo build

# Run tests
cargo test

# Lint and format
cargo clippy -- -D warnings
cargo fmt --check
```

Requires Rust 1.89 or later. CI uses the latest stable version.

Known-answer tests scan small SBOMs against the live OSV.dev, NVD and CISA KEV APIs, so they
need network access and are skipped by `cargo test`. They check that specific CVEs are or are
not reported, not the total count (which changes as NVD is updated). Run them with
`cargo test -p shieldbom --test known_answer_live -- --ignored --test-threads=1`.

## Making Changes

1. **Open an issue first** if your change is non-trivial. This avoids wasted effort if the change doesn't align with the project direction.
2. Fork the repository and create a feature branch from `master`.
3. Write tests for your change.
4. Run the full check suite before submitting:
   ```bash
   cargo fmt
   cargo clippy -- -D warnings
   cargo test
   ```
5. Submit a pull request with a clear description of what and why.

## What We're Looking For

- Bug fixes with regression tests
- Reports of vulnerabilities that ShieldBOM misses or reports wrongly, with a small SBOM that shows it
- Fixes that keep existing features working (dependency updates, changes in OSV.dev, NVD or CISA KEV)
- Documentation improvements

## Code Style

- Follow standard Rust conventions (`cargo fmt` enforces formatting)
- Keep functions focused and small
- Prefer explicit error handling over `.unwrap()`
- Add doc comments for public APIs

## Reporting Bugs

Open a GitHub issue with:
- ShieldBOM version (`shieldbom --version`)
- OS and architecture
- Steps to reproduce
- Expected vs actual behavior
- The SBOM file that triggered the issue (if possible; issues are public, so remove confidential information first)

## License

By contributing, you agree that your contributions will be licensed under the Apache License 2.0.
