//! The caps on what one MLS commit carries (docs/MLS_COMMITS.md), for the
//! server that checks a commit and the client that builds one. Counts only:
//! no MLS structure is read here.

/// The most leaves one group has (§ 6.19 "Caps"): 10 members × 64 devices.
pub const MAX_GROUP_LEAVES: usize = 640;

/// The most proposals one commit carries, by value and by reference
/// together: a Remove for every leaf a group can have.
pub const MAX_COMMIT_PROPOSALS: usize = MAX_GROUP_LEAVES;

/// The most proposals of one commit that are not Removes.
pub const MAX_COMMIT_NON_REMOVES: usize = 64;

/// The most entries of `MlsCommit.proposals`: each is a message whose
/// signature the server checks.
pub const MAX_SENT_PROPOSALS: usize = 64;

/// Whether a commit may carry `removes` Removes and `others` proposals of
/// every other kind, those it refers to by reference counted by what they
/// are. A commit over it is `INVALID` (§ 6.19 "Commits").
pub fn commit_within_caps(removes: usize, others: usize) -> bool {
    others <= MAX_COMMIT_NON_REMOVES
        && removes
            .checked_add(others)
            .is_some_and(|all| all <= MAX_COMMIT_PROPOSALS)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// However many leaves of a group lapse at once, one commit removes
    /// them all: every leaf but the committer's own.
    #[test]
    fn one_commit_can_remove_every_other_leaf() {
        for lapsed in 0..MAX_GROUP_LEAVES {
            assert!(commit_within_caps(lapsed, 0), "{lapsed}");
        }
    }

    /// Every commit the old cap (64 of any kind) took is still taken.
    #[test]
    fn a_commit_of_64_proposals_of_any_kind_is_still_taken() {
        for removes in 0..=64 {
            assert!(commit_within_caps(removes, 64 - removes), "{removes}");
        }
    }

    #[test]
    fn other_proposals_stay_capped_at_64() {
        assert!(commit_within_caps(576, 64));
        assert!(!commit_within_caps(577, 64));
        assert!(!commit_within_caps(0, 65));
        assert!(!commit_within_caps(usize::MAX, 1));
    }

    /// The largest removal fits a commit's 256 KiB: a reference is 34 bytes
    /// (type, length, a 32-byte hash), a Remove by value 7; and a path
    /// encrypts to at most every leaf (an HPKE ciphertext of 82 bytes: a
    /// 32-byte KEM output and a 48-byte sealed secret, with their lengths).
    #[test]
    fn a_removal_of_every_other_leaf_fits_the_commit_cap() {
        let proposals = (MAX_GROUP_LEAVES - 1) * 34;
        let path = MAX_GROUP_LEAVES * 82;
        assert!(proposals + path < 256 * 1024 / 2);
    }
}
