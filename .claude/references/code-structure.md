# Code structure standard

Shared by the Yapsta repos. People and coding agents read this code every day, so we
keep files small enough to read whole, edit without conflicts, and review properly.
`scripts/check-file-sizes.sh` enforces the size rules. Reviewers check the rest.

## 1. Size limits

| | Soft (warn) | Hard (fail) |
|---|---|---|
| File (any hand-written source or doc) | 800 lines or 40 KiB | 1500 lines or 64 KiB |
| Function | about 60–80 lines | 150 lines, with a stated reason |
| Nesting in a function body | 3 levels | 4 levels: flatten with `let … else`, early `return`/`continue`, or a helper |

- A file past the hard limit fails CI unless `scripts/file-size-allowlist.txt` lists
  it. An allowlisted file may not grow past its recorded size. The allowlist only
  shrinks: remove a line or lower its numbers whenever a file gets smaller.
- A change that would take a file past the soft limit splits the file first, or its
  plan says why not.
- Exempt: lockfiles, generated code (`openapi.json`, `schema.d.ts`, build output),
  `licenses/`, test fixtures and data, `CHANGELOG.md`, and vendored `.claude/skills/`.

## 2. Modules

- **One responsibility per module.** You can name it in a few words, and its `//!`
  doc says what it owns. A file named `mod.rs`, `utils.rs` or `misc.rs` that does
  everything is a smell.
- **Split by domain, not by kind:** `session/voice.rs`, `session/personal.rs`, not
  `session/helpers.rs`. Use `foo.rs` with a `foo/` directory, or `foo/mod.rs` if the
  repo already uses that; keep the style each crate already has.
- **Big `impl` blocks.** Child modules can each add an `impl State` block and still
  reach the struct's private fields, because Rust privacy follows modules. Split a
  3000-line `impl` across `state/*.rs` this way. Widen visibility only to
  `pub(super)` or `pub(crate)`.
- **Actors.** Keep the `select!` loop short: each arm calls a named method
  (`self.on_talk(msg)`). Loop-local state lives in a struct, not in dozens of `let`
  bindings ([Actors with Tokio](https://ryhl.io/blog/actors-with-tokio/)).
- **Split a crate** when part of it has its own dependencies, its own consumers,
  or a compile time that slows every edit, or when a module tree inside it passes
  about 15k lines. Keep crates flat under `crates/`
  ([Large Rust Workspaces](https://matklad.github.io/2021/08/22/large-rust-workspaces.html)).

## 3. Tests

- Unit tests sit beside their area. Once a `mod tests` block passes about 300 lines,
  move it to `foo/tests.rs` (`#[cfg(test)] mod tests;`), and split that file by
  topic (`foo/tests/voice.rs`) under the same limits.
- Integration tests are grouped by domain. Do not add new `tests/*.rs` binaries
  just to split a file, because each one links separately. Use
  `tests/<area>/main.rs` with `mod` files instead, and put shared helpers in
  `tests/common/` or the testkit
  ([Delete Cargo Integration Tests](https://matklad.github.io/2021/02/27/delete-cargo-integration-tests.html);
  [The Book, ch. 11.3](https://doc.rust-lang.org/book/ch11-03-test-organization.html)).

## 4. Docs

- Every public item has a `///` doc that says what it is for and its contract:
  errors, panics, and invariants
  ([API Guidelines: Documentation](https://rust-lang.github.io/api-guidelines/documentation.html),
  C-FAILURE). Every module and crate has a `//!` doc.
- A library crate turns on `missing_docs = "warn"` once it is clean. Generated
  modules get `#[allow(missing_docs)]`.
- Long design docs follow the same file limits. Split them into `docs/<topic>/*.md`
  with an index, and keep section numbers (`§ 6.3`) stable so existing references
  still work.

## 5. Agent files

- `CLAUDE.md` stays short (under ~150 lines): invariants, commands, and one-line
  pointers to references. Put details in `.claude/references/*.md`
  ([Claude Code memory docs](https://code.claude.com/docs/en/memory)). `AGENTS.md`
  (read by Codex) is a few lines that point to `CLAUDE.md` and to this file
  ([agents.md](https://agents.md/)).
- Plans name every file the change grows past the soft limit, and how they split
  it. Reviewers flag files over the limits, functions over ~80 lines, nesting
  deeper than 3, and public items without docs.

## 6. Splitting without changing behaviour

1. **Pure move PR first.** Cut items into new files and add `mod`/`use` lines. The
   only edits allowed are visibility (`pub(super)`) and paths. No logic, renames,
   or reformatting beyond `cargo fmt`. Title it `refactor(move): …`.
2. One split per PR, small enough to review in one sitting. Check it with
   `git diff --stat` and `git diff -M --color-moved=dimmed-zebra`: moved lines
   should show as moved.
3. Every test passes, the test count is unchanged, and public APIs are unchanged
   (no consumer edits).
4. Logic refactors, such as breaking up a long function, come in later PRs with
   their own review.
5. Land splits between feature tickets, never under an open PR that touches the
   same file.

## 7. Lints (pedantic-lite)

Lints go in `[workspace.lints.clippy]` (or `[lints.clippy]`) at `warn`. CI's
`-D warnings` turns them into errors:
`manual_let_else`, `redundant_else`, `needless_continue`, `if_not_else`,
`items_after_statements`, `unnested_or_patterns`. These flatten nesting and keep
items in order, and they are mostly auto-fixable. A lint with more than ~25
existing hits stays out; note it in the PR. After a crate's splits land, add
`too_many_lines` (`too-many-lines-threshold = 100` in `clippy.toml`) to that
crate, with an `#[expect(clippy::too_many_lines, reason = "…")]` on each
remaining offender.

Precedent for a hard file limit with explicit exemptions: rustc's `tidy` fails on
files over 3000 lines unless they carry `ignore-tidy-filelength`
([tidy style.rs](https://doc.rust-lang.org/nightly/nightly-rustc/src/tidy/style.rs.html)).
