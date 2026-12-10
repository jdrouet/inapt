# Contributing to inapt

Thank you for your interest in contributing to inapt! This document outlines contribution opportunities and guidelines for getting started.

## Getting Started

### Prerequisites

- Rust (latest stable)
- Docker (for E2E tests)
- SQLite

### Development Setup

```bash
# Clone the repository
git clone https://github.com/your-org/inapt.git
cd inapt

# Build the project
cargo build

# Run tests
cargo test

# Run with development config
cargo run
```

### Code Quality

Before submitting a PR, run the checks CI runs. CI sets `RUSTFLAGS=-Dwarnings`, so a warning fails the build:

```bash
export RUSTFLAGS=-Dwarnings
cargo fmt --all --check
cargo check --all-features --tests --workspace
cargo clippy --all-targets --all-features --tests --workspace
cargo test --workspace
cargo audit      # Security audit
```

### Running E2E Tests

The E2E tests need Docker and network access to GitHub. CI runs them on every pull request as the `e2e` check, authenticated with the workflow's own `GITHUB_TOKEN`. To run them locally:

```bash
cargo test --locked --features e2e-docker --test e2e_apk_repository --test e2e_apt_repository
```

Without a token, inapt calls the GitHub API anonymously, which allows 60 requests per hour per IP address. When the quota runs out, the sync fails and the APK test reports `example (no such package)`.

Set `GITHUB_TOKEN` to authenticate:

```bash
GITHUB_TOKEN="$(gh auth token)" cargo test --locked --features e2e-docker --test e2e_apk_repository --test e2e_apt_repository
```

A token with no extra scopes is enough, because the tests only read public repositories. The tests write the token only into the generated inapt config, never into the image or the logs. An unset or empty `GITHUB_TOKEN` keeps the anonymous behaviour.

The Debian client images are pinned to their multi-arch index digest. The weekly `pin drift` workflow opens one issue per image when its tag moves. To bump a pin, run `docker buildx imagetools inspect --raw debian:<tag> | sha256sum`, prefix the hash with `sha256:`, and replace the digest in `tests/e2e_apt_repository.rs`. GitHub disables scheduled workflows after 60 days without repository activity, so the check can stop silently.

## Contribution Opportunities

Below are areas where contributions would be valuable.

### Testing Improvements

#### 1. Integration Tests
**Effort: Medium | Impact: Medium**

Add mid-level integration tests between unit and E2E tests.

**Requirements:**
- Test adapter interactions without external dependencies
- Mock GitHub API responses
- Test database migrations
- Test configuration parsing edge cases

---

#### 2. Error Scenario E2E Tests
**Effort: Medium | Impact: Low**

Expand E2E test coverage for failure modes.

**Scenarios to test:**
- GitHub API rate limiting
- Network timeouts
- Malformed `.deb` files
- Database corruption recovery
- Invalid GPG key handling

---

### Documentation Improvements

#### 1. Configuration Schema
**Effort: Low | Impact: Low**

Add JSON schema for configuration validation.

**Requirements:**
- Document all configuration options
- Provide editor autocomplete support
- Validate configuration at startup

---

#### 2. Database Migration Guide
**Effort: Low | Impact: Low**

Document how to handle database migrations when upgrading.

**Topics:**
- Backup procedures
- Manual migration steps
- Rollback instructions
- Schema version checking

---

## Code Style Guidelines

- Follow standard Rust conventions (`rustfmt`)
- Use `anyhow::Result` for error handling
- Add tracing instrumentation to new functions
- Write tests for new functionality
- Keep functions small and focused
- Document public APIs

### Testing Conventions

- Test function names should follow the pattern `fn should_do_this_when_that()`
  ```rust
  #[test]
  fn should_return_empty_list_when_no_packages_found() { ... }
  
  #[test]
  fn should_fail_when_database_connection_lost() { ... }
  ```

### Database Queries

- **Do not use `sqlx::query_*!` macros** - Use the non-macro variants instead (`sqlx::query`, `sqlx::query_as`, etc.)

### Comments

- **Do not use banner comments** (decorative separators like `// -----`, `// =====`, or boxed headers) — use `///` rustdoc comments on the item instead
  ```rust
  // Bad
  // ---------------------------------------------------------------------------
  // APK Repository Service
  // ---------------------------------------------------------------------------
  pub struct ApkRepositoryService { ... }
  
  // Good
  /// Core domain service for synchronizing APK packages.
  pub struct ApkRepositoryService { ... }
  ```

### Error Handling

- Do not use single letters for error variables
- Use `err` or `error` instead of `e` for readability
  ```rust
  // Bad
  .map_err(|e| anyhow::anyhow!("Failed: {e}"))
  
  // Good
  .map_err(|err| anyhow::anyhow!("Failed: {err}"))
  ```

### Code Coverage

Generate code coverage reports with:
```bash
cargo llvm-cov
```

## Architecture Notes

inapt follows a hexagonal (ports & adapters) architecture:

- **Domain Layer** (`src/domain/`): Core business logic, independent of external systems
- **Adapters** (`src/adapter_*/`): Implementations for external systems (HTTP, GitHub, SQLite, etc.)
- **Traits** (`src/domain/prelude.rs`): Interfaces that adapters implement

Architectural decisions and their reasons are recorded in [docs/adr/](docs/adr/). Read them before proposing a change that reverses one.

When adding new features:
1. Define any new traits in the domain layer
2. Implement adapters for external integrations
3. Keep the domain layer free of framework dependencies

## Submitting Changes

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/my-feature`)
3. Make your changes
4. Run the checks listed in [Code Quality](#code-quality)
5. Commit with a descriptive message
6. Push to your fork
7. Open a Pull Request

### GitHub Actions

Pin every action in `.github/workflows/` to a full commit SHA, with the tag it resolves to as a comment on the same line:

```yaml
- uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
```

Dependabot checks the actions weekly and updates the SHA and the comment together. It updates the comment only when the comment is on the same line ([Dependabot docs](https://docs.github.com/en/code-security/dependabot/ecosystems-supported-by-dependabot/supported-ecosystems-and-repositories)).

`dtolnay/rust-toolchain` publishes no versioned releases, only a `v1` tag that its maintainer moves to a newer commit from time to time. Dependabot handles that pin differently:

- While the pinned SHA is still the `v1` commit, Dependabot opens no PR, even when `master` has newer commits.
- When `v1` moves, the pinned SHA loses its tag. Dependabot then opens a PR that bumps it to the latest commit on `master` and keeps the `# v1` comment. That commit can be ahead of `v1`.

When you review that PR, compare the commit it targets with the commit `v1` points to, which `git ls-remote https://github.com/dtolnay/rust-toolchain refs/tags/v1` prints. If they differ, replace the SHA with the `v1` commit: a pin on an untagged commit keeps getting Dependabot PRs whenever `master` moves.

### Commit Message Format

Use conventional commits:
- `feat:` New features
- `fix:` Bug fixes
- `docs:` Documentation changes
- `style:` Formatting changes that do not affect the meaning of the code
- `refactor:` Code refactoring
- `perf:` Performance improvements
- `test:` Test additions or fixes
- `build:` Build system or dependency changes
- `ci:` CI configuration and workflow changes
- `chore:` Other changes that do not modify source or test files
- `revert:` Reverts of a previous commit

### Pull Request Title

Pull request titles **must** follow the conventional commits format:
- `feat: add health check endpoint`
- `fix: handle empty package list gracefully`
- `docs: update configuration reference`

This ensures consistent changelog generation and release notes.

### Changelog

`CHANGELOG.md` is generated by [release-plz](https://release-plz.dev) from commit messages when a release is prepared. Do not edit it by hand.

## Questions?

Feel free to open an issue for discussion before starting work on larger features. This helps ensure your contribution aligns with the project direction and avoids duplicate effort.
