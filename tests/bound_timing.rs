//! How long the decoded-size walk (§ 6.1) takes over a MiB of empty
//! entries. A test binary of its own, so no other test runs beside it.
//! Release builds only: a debug build is many times slower.

use std::hint::black_box;
use std::time::{Duration, Instant};

use yapsta_proto::frame::{FrameError, decoded_bound, decoded_bound_within};
use yapsta_proto::{MAX_CONTROL_DECODED, MAX_CONTROL_FRAME};

/// Field `tag`, length-delimited, holding `payload`.
fn field(tag: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 8);
    prost::encoding::encode_key(tag, prost::encoding::WireType::LengthDelimited, &mut out);
    prost::encoding::encode_varint(payload.len() as u64, &mut out);
    out.extend_from_slice(payload);
    out
}

/// `Envelope.command` (14) → `Command.register_commands` (63) →
/// `RegisterCommands.commands` (1): as many empty `SlashCommand`s, two
/// bytes each, as fit a control frame.
fn empty_commands() -> Vec<u8> {
    filled(|n| field(14, &field(63, &field(1, &[]).repeat(n))))
}

/// `Envelope.resync` (13), a `Snapshot` whose empty entries alternate
/// between `presences` (3) and `roles` (6), as many as fit a control
/// frame: no run of one field for the walk to settle into (#586).
fn alternating_entries() -> Vec<u8> {
    let pair = [field(3, &[]), field(6, &[])].concat();
    filled(|n| field(13, &pair.repeat(n)))
}

/// `wrap(n)` for the largest `n` that fits a control frame.
fn filled(wrap: impl Fn(usize) -> Vec<u8>) -> Vec<u8> {
    let (mut lo, mut hi) = (0, MAX_CONTROL_FRAME);
    while lo < hi {
        let mid = (lo + hi).div_ceil(2);
        if wrap(mid).len() <= MAX_CONTROL_FRAME {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    wrap(lo)
}

/// The fastest of 20 runs of `f`.
fn best_of_20(mut f: impl FnMut()) -> Duration {
    (0..20)
        .map(|_| {
            let start = Instant::now();
            f();
            start.elapsed()
        })
        .min()
        .unwrap()
}

/// A MiB of empty commands is refused under the control stream's decoded
/// limit after a short walk, and walked whole in linear time.
#[test]
#[cfg_attr(debug_assertions, ignore = "timing: release builds only")]
fn a_mib_of_empty_entries_is_refused_quickly() {
    let body = empty_commands();
    assert!(body.len() > MAX_CONTROL_FRAME - 8);
    assert!(matches!(
        decoded_bound_within(&body, MAX_CONTROL_DECODED),
        Err(FrameError::TooLarge { .. })
    ));
    let refuse = best_of_20(|| {
        let _ = black_box(decoded_bound_within(black_box(&body), MAX_CONTROL_DECODED));
    });
    let walk = best_of_20(|| {
        black_box(decoded_bound(black_box(&body)).unwrap());
    });
    assert!(walk < Duration::from_millis(10), "walked in {walk:?}");
    // Refused well before the end of the walk (about 4.6 to 5.5 times
    // faster where it was measured; 3 times leaves room for a noisy host),
    // and within 1 ms (#586).
    assert!(refuse < Duration::from_millis(1), "refused in {refuse:?}");
    assert!(
        refuse * 3 <= walk,
        "refused in {refuse:?}, walked in {walk:?}"
    );
}

/// A MiB of empty entries alternating between two fields is refused within
/// 1 ms too (#586): the walk finds each field without a search, so taking
/// turns costs it nothing. It is refused later in the frame than the
/// repeated case (smaller entries reach the limit later), so only the time
/// is asserted, and the whole walk's linear bound.
#[test]
#[cfg_attr(debug_assertions, ignore = "timing: release builds only")]
fn a_mib_of_alternating_empty_entries_is_refused_quickly() {
    let body = alternating_entries();
    assert!(body.len() > MAX_CONTROL_FRAME - 8);
    assert!(matches!(
        decoded_bound_within(&body, MAX_CONTROL_DECODED),
        Err(FrameError::TooLarge { .. })
    ));
    let refuse = best_of_20(|| {
        let _ = black_box(decoded_bound_within(black_box(&body), MAX_CONTROL_DECODED));
    });
    let walk = best_of_20(|| {
        black_box(decoded_bound(black_box(&body)).unwrap());
    });
    assert!(walk < Duration::from_millis(10), "walked in {walk:?}");
    assert!(refuse < Duration::from_millis(1), "refused in {refuse:?}");
}
