# KeyPackages on the server

The rules of a device's MLS KeyPackages ([PROTOCOL.md](PROTOCOL.md) § 6.19
"KeyPackages"), as normative as that section; they live here because
PROTOCOL.md may no longer grow.

## Publishing and claiming

`publish_key_packages` adds up to 100 one-time KeyPackages (a device holds at most 100; past that, `CONFLICT`) and replaces the device's last-resort one. Each is checked: ciphersuite `0x0001`; the leaf's credential is the device's own `account_pub ‖ device_pub`; the certificate extension verifies, under the device key, for this `server_id`, and its `expires_at` is at most the device's entry's; the KeyPackage's lifetime ends within 90 days; a refused one makes the command `INVALID` with nothing stored. `claim_key_packages` hands out, for each current device of the account, one one-time KeyPackage, removed as it is handed out, or the last-resort one (`last_resort = true`) when none is left; a client replaces its last-resort package once it has been handed out (it learns that from the group the claim led to: a Welcome or Add naming its last-resort KeyPackage), and keeps its one-time packages topped up on its own schedule. Expired packages are dropped by housekeeping. A restore drops every one-time package.

## Replacing

`replace_key_packages` (command 92) is for a device that lost its MLS store (its data wiped, the store file gone) but kept its device identity. The server still holds up to 100 one-time KeyPackages of the lost store, whose private keys are gone: a full hold refuses the new store's top-up (`CONFLICT`), and every claim hands out a package whose Welcome the device cannot open.

**The server**, in one writer step, all of it or none: drops every KeyPackage it holds for the session's own device, one-time and last-resort, and stores the ones given. After the `Ack` the device holds exactly those, and no claim hands out an older one.
- Each package is checked as a published one is (above). A refused package, more than 100 one-time ones, an empty `last_resort`, or one package given in both roles makes the command `INVALID`, and the device keeps what it had. What the device held before never makes it `CONFLICT`.
- It names no device, so no session can drop another device's packages. It is allowed for whom `publish_key_packages` is and takes from the same bucket.
- It changes no group: not the device's leaves, nor a commit or Welcome made with a package claimed earlier.

**The client**
- sends it once for each new store, before that store's first `publish_key_packages` to the server, and after that only tops up. A store with no record of a replacement (one from before the client knew the command) counts as new. A device that never published loses nothing by it, so a client need not know whether an earlier store existed.
- gives only packages made for this command. When no answer came it does not know whether the packages were stored, and some may have been claimed since: it makes new ones and sends the command again.
- keeps the private keys of every package it sent until that package expires or is used, those a later replacement dropped included, since a claim may have handed one out first.
- still asks to be added back to its groups with `request_mls_rejoin` (§ 6.19 "Rejoining"), as it does when a Welcome made from a stale package, claimed before the replacement, reaches it.

**Older servers.** The command was added within minor 11. A server without it answers `INVALID`, as for any unknown kind (§ 6.1), and changes nothing. The client then publishes as before: its last-resort package on its own first, then its top-up. It keeps the replacement as owed and tries it again in a later session. An older client never sends the command, and nothing changes for it.
