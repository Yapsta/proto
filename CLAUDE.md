# yapsta-proto

Yapsta's native wire protocol (ALPN `yapsta/1`) as a Rust crate: the protobuf
messages in `proto/yapsta/v1/`, the error codes, the version constants, the
frame codec, the voice datagram header and the identity primitives. No sockets,
no TLS. Yapsta Server, Yapsta Client and Yapsta Bot build against it; the
specification is `docs/PROTOCOL.md`.

## Rules

- **The wire is add-only.** Fields and enum values are only added, never
  renumbered, retyped or repurposed. `tests/wire_surface.txt` and the golden
  bytes in `tests/golden.txt` check it; record an addition with
  `YAPSTA_BLESS=1 cargo test --test wire_surface --test messages`.
- **Versioning** (README "Versioning"): MINOR is the newest protocol minor
  (`MINOR_VERSION`); PATCH counts every other release (fixes, docs, Rust API
  additions that leave the wire unchanged). Nothing that breaks the Rust API
  before a MAJOR. A tag is the maintainers' to cut.
- Protocol changes land here first (the `.proto`, the code, `docs/PROTOCOL.md`,
  `CHANGELOG.md`), then a release, then the consumers move to the new tag.
- Secrets and user text never reach a `{:?}`: hand-written redacting `Debug`
  (`src/debug.rs`).

## Commands

```sh
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
scripts/check-file-sizes.sh
cargo deny --locked check
```

## Plans and reviews

Code structure: .claude/references/code-structure.md (size limits, splits, tests, docs).
A plan names every file it grows past the soft limit (800 lines / 40 KiB) and how it
splits it. A PR review applies § 5 of that standard: files over the limits, functions
over ~80 lines, nesting deeper than 3, public items without `///` docs.
