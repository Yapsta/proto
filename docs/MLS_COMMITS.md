# How many proposals an MLS commit carries

The caps on the proposals of one commit ([PROTOCOL.md](PROTOCOL.md) § 6.19
"Commits"), as normative as that section; they live here because PROTOCOL.md
may no longer grow. `yapsta_proto::mls` has them as constants.

- **At most 64 proposals that are not Removes** (Adds, Updates and any other kind).
- **At most 640 proposals in all**, Removes included: a group has at most 640 leaves, so one commit can remove every leaf but the committer's own.
- **At most 64 entries in `MlsCommit.proposals`**, each a message whose signature the server checks. The server's own Removes need not be among them, since it holds them.

Proposals by value and by reference count alike, a referenced one as what it is: a reference to a Remove the server proposed is a Remove. A commit over a cap is `INVALID`. The caps on bytes (§ 6.19 "Caps") are unchanged; 639 Removes by reference take about 22 KB of a commit's 256 KiB.

**Why Removes have room of their own.** After a commit every leaf must be a current device of a member (§ 6.19 "Commits"), so all the leaves that lapsed have to go in the same commit, and a commit that leaves some of them behind is refused. When any 64 proposals were the most a commit could carry, a group in which more than 64 leaves lapsed at once (a mass revocation, or many entries expiring together) could never be committed to again. The rule that no lapsed leaf survives a commit stays as it is: a revoked device never reads an epoch made after its revocation.

**Checking.** The server counts while it reads the commit's list: it stops at the 641st proposal, or at the 65th by value that is not a Remove, before it decodes any further. It counts again once the references are resolved. A Remove is a leaf index, so the larger count adds no KeyPackage or certificate check.

**Building.** A client puts every Remove the commit needs in it first, then as many other proposals as fit. What does not fit goes in a later commit.

**Older peers.** The caps were raised within minor 11.
- A server from before takes at most 64 proposals of any kind and answers a larger commit `INVALID`, with no state change. The client treats the group as waiting, as it did before, and tries again in a later session, not in a loop. It sends a commit of more than 64 proposals only when the Removes alone need it, so everything else works with every server.
- A receiver follows any commit in the log the server accepted, whatever its count: a client never had a cap of its own on commits it receives, and must not add a smaller one.
