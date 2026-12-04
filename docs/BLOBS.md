# Encrypted attachment blobs

The byte layout of each file and thumbnail attached to an MLS DM message
([PROTOCOL.md](PROTOCOL.md) § 6.19 "Attachments"), as normative as that
section; it lives here because PROTOCOL.md may no longer grow.

The server never reads these bytes, but every client must read every other client's, so the layout is fixed here; `EncryptedAttachment` carries no format or version field, so a later layout needs a new field or message, never a change to this one. Each file and each thumbnail is sealed on its own, under its own key:

1. **Padding.** The plaintext is the file's bytes (at least one), one `0x80` byte, then zero bytes up to the Padmé length `padme(n + 1)`, `n` the file's length (Nikitin et al., PETS 2019: `padme(L) = L` for `L < 2`; otherwise with `E = floor(log2 L)`, `S = floor(log2 E) + 1` and `mask = 2^(E - S) - 1`, `padme(L) = (L + mask) & !mask`). It hides all but the magnitude of the size, at most about 12 % more.
2. **Cipher.** AES-256-GCM under a fresh random 32-byte key, one key per file and one per thumbnail. The nonce is 96 zero bits (each key seals exactly one plaintext); there is no associated data.
3. **The upload** is the ciphertext followed by its 16-byte GCM tag, so its size (the stored, padded size the server reports) is `padme(n + 1) + 16`.
4. **The digest** is the SHA-256 of the uploaded bytes. `EncryptedAttachment.key` and `.digest` (and `EncryptedThumbnail`'s) are the 32-byte key and digest; `size` is the file's own length `n`.
5. **Reading.** A reader fetches at most `padme(size + 1) + 16` bytes, compares their SHA-256 with `digest` before decrypting anything, and refuses the file when they differ, when the GCM tag fails, or when the padding is wrong: the file ends at the last `0x80` byte, every byte after it must be zero, and at least one byte must come before it. The file's length must then be `size`.
