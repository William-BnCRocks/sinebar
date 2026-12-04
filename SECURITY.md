# Security Policy

## Supported Versions

Sinebar is under active pre-1.0 development targeting Zig `0.17.1+`. Until the first tagged release is cut (while `build.zig.zon` declares `.version = "0.0.0"`), security fixes are applied directly to `main`. Once release tags are published (bumping `.version` in `build.zig.zon` at each tag), security fixes apply to `main` and the latest tagged `0.x.y` release:

| Version / Branch | Supported |
| :--- | :--- |
| `main` (current development tip) | Yes |
| Latest tagged `0.x.y` release (once tagged in `build.zig.zon`) | Yes |
| Older pre-1.0 commits and superseded `0.x.y` tags | No |

## Security Scope

Sinebar is a zero-dependency Zig verification, simulation, shrinking, and differential testing library. It ships no network listeners, cryptography, or TLS implementation. Security-relevant surfaces include:

- Binary trace (`SBTR`) and pipe protocol (`SBPP`) framing/decoding on untrusted or malformed inputs (`src/trace.zig`, `src/diff.zig`).
- Out-of-process child spawning, pipe I/O, and watchdog teardown (`src/diff.zig`).
- Deterministic fault injection and allocator wrapping (`src/fault_alloc.zig`, `src/env.zig`).
- Build-time audit matrix wiring (`build.zig`).

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues, pull requests, or discussions.

Instead, report vulnerabilities privately using **[GitHub Private Vulnerability Reporting](https://github.com/William-BnCRocks/sinebar/security/advisories/new)**.

When submitting a report, please include:

1. Affected module(s) (for example: `src/trace.zig`, `src/diff.zig`, `src/fault_alloc.zig`, `src/env.zig`, `src/shadow.zig`, `src/shrink.zig`, or `build.zig`).
2. A minimal reproduction (such as a malformed trace/frame byte slice or Zig unit test).
3. Impact assessment (out-of-bounds memory access, integer overflow, uncontrolled process/resource leak, or assertion panic on untrusted input).

## Response Expectations

- **Initial acknowledgment:** within 48 hours.
- **Triage & remediation plan:** within 7 days.
- **Fix & advisory publication:** coordinated with the reporter once a patch and regression test are verified via `zig build audit`.
