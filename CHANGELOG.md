# Changelog

Notable changes to `yapsta-proto`. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versions are
`MAJOR.MINOR.PATCH` with MAJOR the protocol's ALPN major (`yapsta/1`), MINOR
the newest protocol minor this crate defines (`MINOR_VERSION`) and PATCH every
other release (README.md, Versioning).

## [Unreleased]

## [1.11.8] - 2026-12-23

### Added

- `replace_key_packages` (command 92, `ReplaceKeyPackages`): the server drops
  every KeyPackage it holds for the session's device and stores the given
  ones instead, so a device that lost its MLS store gets rid of the stale
  packages that claims kept handing out (#39). The KeyPackage rules of
  PROTOCOL.md § 6.19 move to the new docs/KEY_PACKAGES.md. Additive within
  minor 11: `MINOR_VERSION` stays 11, and an older server answers `INVALID`.
- `mls`: the caps on a commit's proposals as constants, and
  `commit_within_caps`.

### Changed

- PROTOCOL.md § 6.18 "The relay": the reference relay is open, so operators
  set only `push_relay_url`; `push_relay_key` exists for relays that require
  one (Yapsta/server#657). Documents the existing behaviour; no wire change.
- PROTOCOL.md § 6.19 "Commits": a commit may carry up to 640 proposals, of
  which at most 64 are not Removes (it was 64 of any kind), so a group in
  which more than 64 leaves lapse at once can still be committed to (#32).
  The rules are in the new docs/MLS_COMMITS.md. No message changes; an older
  server still refuses the larger commit.

## [1.11.7] - 2026-12-07

### Changed

- The decoded-size walk (`decoded_bound`, `decoded_bound_within`) takes a
  cheaper step per entry: a field found without a search when its message
  numbers fields densely, one-byte keys and lengths read inline, and no
  walk into an empty nested entry. Refusing a MiB of empty entries,
  repeated or alternating between two fields, takes under 1 ms in release
  (Yapsta/server#586). The bound is the same for every frame; no wire or
  API change.
- PROTOCOL.md § 6.19 "Attachments": the encrypted attachment blob layout is
  fixed in the new docs/BLOBS.md, which the section links (Padmé padding with a `0x80` marker, AES-256-GCM under a fresh key
  per file and per thumbnail with an all-zero nonce and no associated data,
  the upload as ciphertext and tag, SHA-256 of the upload as the digest, and
  how a reader checks it), as the first client to ship encrypted files
  writes it (Yapsta/client #106). A later layout needs a new field or
  message. Documents the existing format; no wire change.

## [1.11.6] - 2026-11-30

### Changed

- PROTOCOL.md § 6.19 "Adding an account": an adder that shares no DM with
  the account takes the lookup grant for its device list and KeyPackages
  with `reserve_dm` first, which `add_dm_member` does not use. Documents
  the existing rule; no wire change.
- The schema is split by domain into `proto/yapsta/v1/*.proto` (envelope,
  common, auth, space, chat, voice, moderation, media, bots, dm, push), all
  in package `yapsta.v1`. The generated code is the same; no wire or API
  change. `PROTO_SOURCE` holds the same definitions, file by file, with
  each file's import lines.
- The repository adopts the shared code-structure standard: a file-size
  check in CI, pedantic-lite lints and `missing_docs`.

## [1.11.5] - 2026-11-30

### Added

- `Space.dm_retention_days` (field 16, `optional uint32`, both forms): how
  many days the server keeps DM messages, 0 = forever, absent when the
  server does not say. A client that keeps DM history on the device prunes
  it by this value (PROTOCOL.md § 6.17, "DM retention"). Additive within
  minor 11: `MINOR_VERSION` stays 11, and an older client ignores the field.

## [1.11.4] - 2026-11-29

### Added

- `DeviceKey::sign_mls_credential(server_id, account_pub, mls_pub,
  expires_at)`: signs the certificate of a device's MLS signature key, the
  signature in the `0xF001` LeafNode extension (PROTOCOL.md § 6.19), with the
  device key, so a client no longer re-derives that key itself.
  `MlsCredentialCert` gives the signed bytes (`to_bytes`) and checks a
  certificate with `verify_strict` (`verify`). No wire change.
- Golden vectors for the `0xF001` certificate in `tests/identity.rs`: fixed
  seed, device secret, MLS key and expiry, the exact signed bytes and the
  signature, checked against an independently derived device key.
- `frame::decoded_bound_within(body, max)`: `decoded_bound` held to a
  limit. At or under `max` it returns the same bound; over it, the walk
  stops as soon as the bound so far passes `max` and returns `TooLarge` with
  `len` a lower bound on the frame's bound, so refusing a frame costs only
  the walk up to that point. No wire change.
- `FrameCodec::last_decoded_bound()`: the `decoded_bound` of the frame the
  last successful decode returned, so a receiver that charges memory by the
  bound need not walk the frame again.
- `FrameCodec::take_refused_decoded()`: whether a frame was refused for its
  decoded size (not its length prefix); clears the mark, as
  `take_refused_server_body` does.

### Changed

- `FrameCodec::decode` checks the decoded size with `decoded_bound_within`.
  A frame over the decoded limit is refused once the walk shows it, so a
  frame that is also malformed further on is now `TooLarge`, not `Invalid`,
  and the `TooLarge` error's `len` is a lower bound on the frame's bound, no
  longer the bound itself. Frames under the limit decode as before.
- The bound walk returns at once for an empty nested message: an empty
  repeated entry no longer costs a pass over its message's fields, and a
  MiB of them is walked whole about a fifth faster. The bound is the same
  for every frame.

## [1.11.3] - 2026-11-28

### Added

- `reset_mls_group` (command 91), `ResetMlsGroup{dm_id, commit}`: when no
  device of an MLS DM's group still counts, a current device of a member
  replaces the group with a new one under the same DM, by the epoch-0 commit
  of a new, random group id, checked as a new group's first commit is; the
  reply is `Ack` (PROTOCOL.md § 6.19 "Resetting"). `MlsEntry.entry` gains
  `group_reset` (9), `MlsGroupReset{account_id}`, the first entry of a reset
  group's log, naming the member whose device reset it. § 6.19 gives when a
  reset is allowed (`CONFLICT` otherwise), who may send it, the commit's
  checks, the server's single step (old log, proposals, rejoin requests,
  leaves and cursors dropped; positions keep increasing; `group_reset`, then
  the Welcomes; `dm_updated` with the new `mls_group_id`), devices left out,
  stored messages, the rate limits (per device and DM 3 an hour, burst 2;
  per DM 3 a day) and what clients show. It replaces the sentence that left
  the reset unspecified. Additive within minor 11, under `MLS_DMS`.
- Redacting `Debug` for `MlsGroupReset` (never who reset the group); the
  command's commit is redacted by `MlsCommit`'s own. Golden examples of the
  command and the entry, and the command's minor and metrics name.

### Fixed


- PROTOCOL.md § 6.19: `device_lists` also returns the caller's own list when it
  names itself, as servers already do; a device needs its own account's list.

## [1.11.2] - 2026-11-27

### Added

- `UploadAttachmentRequest.encrypted` and `UploadUrlRequest.encrypted`
  (field 2 of each): an upload a client encrypted for an MLS DM, stored as
  `application/octet-stream`, never sniffed or thumbnailed, at the client's
  padded size, under the same caps, quotas, free-disk floor and rate
  (PROTOCOL.md § 6.5 "Encrypted uploads", § 6.19 "Attachments"). An MLS DM
  message takes only the sender's encrypted uploads (at most 10, thumbnails
  included); a channel or plaintext DM message naming one is `INVALID`.
  Golden examples of both paths; a plaintext upload's bytes are unchanged.
- `request_mls_rejoin` (command 90), `RequestMlsRejoin` and
  `MlsRejoinReason` (`LOST_STATE`, `FORK`; open): a device that lost its MLS
  state, or whose group forked, asks the members to add it again with a
  fresh KeyPackage (PROTOCOL.md § 6.19 "Rejoining"). `MlsEntry.entry` gains
  `rejoin_requested` (8), `MlsRejoinRequested`, which the group's other
  devices get. The server's checks and effects, the members' response and
  the rate limits (per device and DM 3 an hour, burst 2; per DM and account
  10 a day) are in § 6.19. § 6.19 "Delivery and the log" also says a client
  acknowledges an entry whose kind it does not know. Additive within minor 11, under `MLS_DMS`.
- Redacting `Debug` for both new messages (the KeyPackage by length, never
  the asking account or device); a golden example of each, the command's
  minor and metrics name, and the reasons' numbers.
- `DmContent`, the plaintext inside an MLS DM's ciphertext (PROTOCOL.md
  § 6.19 "Content"): a sender-chosen 16-byte `id` and one body (`DmText`,
  `DmEdit`, `DmDelete`, `DmReaction`, `DmGroupName`), with
  `EncryptedAttachment` and `EncryptedThumbnail` for files' keys, digests,
  names and types. The sender's padding recipe and the receiver's drop
  rules are in § 6.19. Additive, within minor 11: `MINOR_VERSION` stays 11,
  and the server never decodes it.
- `DmMessageKind.DM_MESSAGE_KIND_GROUP_NAME = 5`, the clear kind of a group
  DM's name change.
- `Message.delete_id` (field 20): on an MLS DM's `DELETE`, the server id of
  the message it dropped, so a receiver can check the delete's inner target.
  § 6.19 also fixes what `Message.attachments` holds for an MLS DM (only
  each upload's `id` and padded `size`).
- Redacting `Debug` for every new message (lengths and counts only; a
  file's size and a custom reaction's emoji id not at all); tests
  for each body's round trip and committed bytes, an unknown body and emoji
  kind, the kinds' numbers and the `Debug` output; a golden example of
  `GROUP_NAME`.

### Changed

- PROTOCOL.md § 6.19 "Commits": only the account a step adds (every member at
  epoch 0) must hold a leaf after the commit, so a member whose devices all
  lapsed no longer blocks every commit; a Remove may also name a leaf whose
  certificate has expired; clients renew their leaf certificate in a path or
  Update. "Adding an account": an `add_dm_member` to an MLS group that cannot
  apply is one reason-neutral `INVALID`, never acknowledged. Documentation
  only; no wire change.

## [1.11.1] - 2026-11-24

Protocol minor 11, part 2: end-to-end encrypted DMs with MLS, behind
`Capability.MLS_DMS` (PROTOCOL.md § 6.19).

### Added

- `CAPABILITY_MLS_DMS = 2`; commands `reserve_dm` (86),
  `publish_key_packages` (87), `submit_mls_commit` (88) and `ack_mls` (89); requests
  `device_lists` (21), `claim_key_packages` (22) and `mls_log` (23) with
  their responses (15–17); the server-only `Envelope.body` `mls`
  (`MlsDelivery`, 21).
- `DmEncryption`, `DmMessageKind`, `MlsCommit`, `MlsEntry`,
  `MlsExternalSender` and the KeyPackage and device-list messages.
- Fields: `Dm` 7–9 (`encryption`, `successor_dm_id`, `mls_group_id`),
  `Message` 17–19, `SendDmMessage` 5–7, `OpenDm` 2–3, `CreateGroupDm` 3–4,
  `AddDmMember` 3, `Error.mls_epoch` (5), `Welcome.mls_external_sender` (9).
- Redacting `Debug` for every new message with MLS bytes or a lookup
  target; golden examples and minor checks for every new kind.

## [1.11.0] - 2026-11-24

Protocol minor 11, part 1: DM modes. A server built on this release sends
`Hello.versions = [11, 10]` and accepts both.

### Added

- `DmMode` (`UNSPECIFIED`, `OFF`, `LIVE`, `STORED`) and `Space.dm_mode`
  (field 15), in both forms of `Space` and in `space_updated` (PROTOCOL.md
  § 6.17, "DM modes"). `OFF` refuses new DM activity with `FORBIDDEN` and keeps
  history readable, leaving and deleting; `LIVE` is reserved for encrypted live DMs and is never sent
  yet.
- `AuditAction.DM_MODE_CHANGED = 38`: the operator changed the DM mode,
  `value` = the new `DmMode` number (PROTOCOL.md § 6.12, § 6.17).
- Tests: a golden example per new value, the enum's numbers, its `Debug`
  names, and the encoding of a `Space` without field 15.

### Changed

- `MINOR_VERSION` is 11 and `SUPPORTED_MINORS` is `[11, 10]`: minor 9 is no
  longer accepted (PROTOCOL.md § 6.7).

## [1.10.0] - 2026-11-23

The first release from this repository. `yapsta-proto` moved here from the
Yapsta server repository (`crates/proto`), with its history; the code is the
server's at the move, protocol `yapsta/1` minor 10, accepting minors 10 and 9.

### Added

- `COMMAND_KIND_NAMES` and `command_kind_index`: an exhaustive index over the
  command kinds, for counting commands in a fixed table. Rust API only; the
  wire is unchanged.
- `PROTO_SOURCE` and `WIRE_SURFACE`: the `.proto` source and the committed
  wire surface as text, for consumers' tests.
- A decoded-size bound (§ 6.1): `frame::decoded_bound` walks an encoded
  `Envelope`, before decoding and without allocating, for the most heap it
  can decode to, and `FrameCodec` refuses a frame over its stream's decoded
  limit as `TOO_LARGE`: `MAX_CONTROL_DECODED` (16 MiB),
  `MAX_REQUEST_DECODED` (64 MiB) and, while restricted,
  `MAX_RESTRICTED_DECODED` (256 KiB). `FrameCodec::with_decoded_limit` and
  `decoded_limit` set and read a codec's; `FrameCodec::with_limit` takes 16
  times the frame limit. `frame::repeated_entries` counts a repeated field's
  entries before decoding, for per-kind caps; `frame::MAX_DEPTH` is how deep
  the walk follows nested messages. The wire is unchanged.
- The protocol specification, `docs/PROTOCOL.md` (§ 6.1 to § 6.18, numbered
  as before). § 6.13, the operator's side (admin HTTP API, operator CLI), is
  server-specific and stays in the server's documentation; § 6.13 here says so.

### Changed

- Licensed Apache-2.0.
