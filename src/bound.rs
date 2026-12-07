//! The decoded-size bound (§ 6.1): a walk over an encoded `Envelope` that
//! says, before decoding it, the most heap the decoded value can hold. A
//! frame's encoded length does not bound that: an empty entry of a repeated
//! message field is two bytes on the wire and a whole struct once decoded.
//!
//! The walk follows a table of the schema that build.rs writes from the
//! `.proto` (`bound_schema.rs`): each message's Rust size and each field's
//! kind. It allocates nothing: the entries of each repeated field are counted
//! in a fixed array on the stack.

use prost::encoding::{DecodeContext, WireType, decode_key, decode_varint, skip_field};

/// How deep the walk follows nested messages. The schema has no recursive
/// message, so a frame this version decodes is never deeper than the schema
/// (a test holds the schema under this); deeper is refused as `INVALID`.
pub const MAX_DEPTH: usize = 32;

pub(crate) struct Message {
    #[cfg_attr(
        not(test),
        allow(dead_code, reason = "names the table's rows in tests")
    )]
    pub(crate) name: &'static str,
    /// `size_of` the generated Rust struct: what one entry of a repeated
    /// field of this message takes in its `Vec`.
    pub(crate) size: usize,
    /// Sorted by tag.
    pub(crate) fields: &'static [Field],
}

pub(crate) struct Field {
    pub(crate) tag: u32,
    pub(crate) kind: Kind,
    /// The field's counter, for a repeated field.
    pub(crate) slot: Option<usize>,
}

#[derive(Clone, Copy)]
pub(crate) enum Kind {
    /// A message: the index of its row.
    Message(usize),
    /// A string or bytes value.
    Bytes,
    /// A varint scalar or enum, and its size in Rust.
    Varint(usize),
    /// A fixed-width scalar of this many bytes, on the wire and in Rust.
    Fixed(usize),
}

include!(concat!(env!("OUT_DIR"), "/bound_schema.rs"));

/// The walk failed: bytes that do not decode as the schema says, or nesting
/// past [`MAX_DEPTH`]. The decoder refuses the frame as `INVALID`.
#[derive(Debug)]
pub(crate) struct Malformed;

type Walk<T> = Result<T, Malformed>;

/// Why the bound walk stopped before the end.
#[derive(Debug)]
pub(crate) enum Stop {
    /// See [`Malformed`].
    Malformed,
    /// The bound is already over the walk's limit: this is how far it got,
    /// a lower bound on the whole frame's bound. Bytes past the stop point
    /// are not read, so they may not decode.
    Over(u64),
}

impl From<Malformed> for Stop {
    fn from(_: Malformed) -> Self {
        Self::Malformed
    }
}

impl Message {
    fn field(&self, tag: u32) -> Option<&Field> {
        // Most messages number their fields from 1 without gaps: the field
        // is then at `tag - 1`, found without a search.
        if let Some(f) = (tag as usize)
            .checked_sub(1)
            .and_then(|i| self.fields.get(i))
            && f.tag == tag
        {
            return Some(f);
        }
        self.fields
            .binary_search_by_key(&tag, |f| f.tag)
            .ok()
            .map(|i| &self.fields[i])
    }
}

/// The most a `Vec` of `n` entries pushed one at a time holds: capacity
/// grows by doubling from a minimum of at most 8, so it is never more than
/// `max(8, 2n)`, and that sum over pushes split between merged occurrences
/// still bounds the one `Vec` they fill.
fn vec_bytes(n: u64, entry: usize) -> u64 {
    if n == 0 {
        0
    } else {
        (2 * n).max(8).saturating_mul(entry as u64)
    }
}

/// A string or bytes value of `len` bytes: reserved exactly, at least 8.
fn bytes_heap(len: u64) -> u64 {
    if len == 0 { 0 } else { len.max(8) }
}

/// A field's key off `buf`: a one-byte key (tags 1 to 15) read here,
/// any other through prost's `decode_key`, which also refuses a bad one.
#[inline]
fn take_key(buf: &mut &[u8]) -> Walk<(u32, WireType)> {
    if let Some(&b) = buf.first()
        && (8..0x80).contains(&b)
        && let Ok(wire_type) = WireType::try_from(u64::from(b & 7))
    {
        *buf = &buf[1..];
        return Ok((u32::from(b >> 3), wire_type));
    }
    decode_key(buf).map_err(|_| Malformed)
}

/// Takes a length-delimited value off `buf`.
#[inline]
fn take_delimited<'a>(buf: &mut &'a [u8]) -> Walk<&'a [u8]> {
    // A one-byte length (under 128) read here.
    if let Some(&b) = buf.first()
        && b < 0x80
    {
        let len = usize::from(b);
        if len >= buf.len() {
            return Err(Malformed);
        }
        let (value, rest) = buf[1..].split_at(len);
        *buf = rest;
        return Ok(value);
    }
    let len = decode_varint(buf).map_err(|_| Malformed)?;
    let len = usize::try_from(len).map_err(|_| Malformed)?;
    if len > buf.len() {
        return Err(Malformed);
    }
    let (value, rest) = buf.split_at(len);
    *buf = rest;
    Ok(value)
}

/// The entries in a packed run of scalars.
fn packed_entries(kind: Kind, run: &[u8]) -> Walk<u64> {
    match kind {
        // A varint ends at each byte without the continuation bit.
        Kind::Varint(_) => Ok(run.iter().filter(|b| **b & 0x80 == 0).count() as u64),
        Kind::Fixed(size) if run.len().is_multiple_of(size) => Ok((run.len() / size) as u64),
        _ => Err(Malformed),
    }
}

/// Whether `wire_type` is the one prost accepts for a single value of
/// `kind`.
fn plain_wire_type(kind: Kind, wire_type: WireType) -> bool {
    matches!(
        (kind, wire_type),
        (Kind::Message(_) | Kind::Bytes, WireType::LengthDelimited)
            | (Kind::Varint(_), WireType::Varint)
            | (Kind::Fixed(8), WireType::SixtyFourBit)
            | (Kind::Fixed(4), WireType::ThirtyTwoBit)
    )
}

/// What one entry of a repeated field of `kind` takes in its `Vec`.
fn entry_size(kind: Kind) -> usize {
    match kind {
        Kind::Message(index) => MESSAGES[index].size,
        Kind::Bytes => size_of::<Vec<u8>>(),
        Kind::Varint(size) | Kind::Fixed(size) => size,
    }
}

/// The heap a decoded `message` of these bytes can hold, past its own
/// struct, or [`Stop::Over`] once that is sure to be over `limit`.
///
/// While walking, the bound so far (`total` plus twice the entry size of
/// every repeated entry counted, which [`vec_bytes`] never goes under) is a
/// lower bound on the result; the walk stops as soon as it passes `limit`.
/// A nested message is walked under what is left of `limit`. Under
/// `u64::MAX` the walk never stops early, and with any limit the bound it
/// returns is the same.
fn heap(mut buf: &[u8], message: &Message, depth: usize, limit: u64) -> Result<u64, Stop> {
    if depth > MAX_DEPTH {
        return Err(Stop::Malformed);
    }
    // An empty message holds nothing: skip the counters and the field loop.
    if buf.is_empty() {
        return Ok(0);
    }
    let mut entries = [0u64; MAX_REPEATED];
    let mut total = 0u64;
    // Twice the entry size of every repeated entry counted so far.
    let mut floor = 0u64;
    while !buf.is_empty() {
        let (tag, wire_type) = take_key(&mut buf)?;
        let Some(field) = message.field(tag) else {
            // Unknown to this version: prost skips it and keeps nothing.
            skip_field(wire_type, tag, &mut buf, DecodeContext::default())
                .map_err(|_| Malformed)?;
            continue;
        };
        let packed = field.slot.is_some()
            && matches!(field.kind, Kind::Varint(_) | Kind::Fixed(_))
            && wire_type == WireType::LengthDelimited;
        if packed {
            let run = take_delimited(&mut buf)?;
            if let Some(slot) = field.slot {
                let n = packed_entries(field.kind, run)?;
                entries[slot] += n;
                floor = floor.saturating_add(n.saturating_mul(2 * entry_size(field.kind) as u64));
            }
        } else {
            if !plain_wire_type(field.kind, wire_type) {
                return Err(Stop::Malformed);
            }
            match field.kind {
                // An empty entry holds nothing past its struct: no walk
                // into it (below the depth cap, where the walk would
                // refuse even an empty one).
                Kind::Message(_) if depth < MAX_DEPTH && buf.first() == Some(&0) => {
                    buf = &buf[1..];
                }
                Kind::Message(index) => {
                    let value = take_delimited(&mut buf)?;
                    let partial = total.saturating_add(floor);
                    let inner = match heap(value, &MESSAGES[index], depth + 1, limit - partial) {
                        Err(Stop::Over(inner)) => {
                            return Err(Stop::Over(partial.saturating_add(inner)));
                        }
                        inner => inner?,
                    };
                    total = total.saturating_add(inner);
                }
                Kind::Bytes => {
                    let value = take_delimited(&mut buf)?;
                    total = total.saturating_add(bytes_heap(value.len() as u64));
                }
                Kind::Varint(_) | Kind::Fixed(_) => {
                    skip_field(wire_type, tag, &mut buf, DecodeContext::default())
                        .map_err(|_| Malformed)?;
                }
            }
            if let Some(slot) = field.slot {
                entries[slot] += 1;
                floor = floor.saturating_add(2 * entry_size(field.kind) as u64);
            }
        }
        let partial = total.saturating_add(floor);
        if partial > limit {
            return Err(Stop::Over(partial));
        }
    }
    for field in message.fields {
        let Some(slot) = field.slot else { continue };
        total = total.saturating_add(vec_bytes(entries[slot], entry_size(field.kind)));
    }
    Ok(total)
}

/// See [`crate::frame::decoded_bound`].
pub(crate) fn decoded_bound(body: &[u8]) -> Walk<u64> {
    decoded_bound_within(body, u64::MAX).map_err(|_| Malformed)
}

/// See [`crate::frame::decoded_bound_within`]. `Ok` may still be over
/// `limit`: the walk only stops early while it is not done.
pub(crate) fn decoded_bound_within(body: &[u8], limit: u64) -> Result<u64, Stop> {
    heap(body, &MESSAGES[ENVELOPE], 0, limit)
}

/// See [`crate::frame::repeated_entries`].
pub(crate) fn repeated_entries(body: &[u8], path: &[u32]) -> Walk<u64> {
    if path.is_empty() || path.len() > MAX_DEPTH {
        return Err(Malformed);
    }
    entries_in(body, &MESSAGES[ENVELOPE], path)
}

/// The value of `path` in one message instance: occurrences of the last
/// field summed, through singular messages (which merge, so their entries
/// add up) and the most of any one entry through a repeated message.
fn entries_in(mut buf: &[u8], message: &Message, path: &[u32]) -> Walk<u64> {
    let (&tag, rest) = path.split_first().ok_or(Malformed)?;
    let field = message.field(tag).ok_or(Malformed)?;
    let child = match (field.kind, rest.is_empty()) {
        (_, true) => None,
        (Kind::Message(index), false) => Some(&MESSAGES[index]),
        _ => return Err(Malformed),
    };
    // Below a repeated message, entries do not add up across occurrences.
    let most = child.is_some_and(|c| repeated_below(c, rest));
    let mut count = 0u64;
    while !buf.is_empty() {
        let (got, wire_type) = decode_key(&mut buf).map_err(|_| Malformed)?;
        if got != tag {
            skip_field(wire_type, got, &mut buf, DecodeContext::default())
                .map_err(|_| Malformed)?;
            continue;
        }
        let value = match child {
            Some(child) => {
                if wire_type != WireType::LengthDelimited {
                    return Err(Malformed);
                }
                entries_in(take_delimited(&mut buf)?, child, rest)?
            }
            None if field.slot.is_some()
                && matches!(field.kind, Kind::Varint(_) | Kind::Fixed(_))
                && wire_type == WireType::LengthDelimited =>
            {
                packed_entries(field.kind, take_delimited(&mut buf)?)?
            }
            None => {
                skip_field(wire_type, got, &mut buf, DecodeContext::default())
                    .map_err(|_| Malformed)?;
                1
            }
        };
        count = if most || (child.is_some() && field.slot.is_some()) {
            count.max(value)
        } else {
            count + value
        };
    }
    Ok(count)
}

/// Whether `path` from `message` steps through a repeated message before its
/// last field.
fn repeated_below(message: &Message, path: &[u32]) -> bool {
    let Some((&tag, rest)) = path.split_first() else {
        return false;
    };
    if rest.is_empty() {
        return false;
    }
    match message.field(tag) {
        Some(Field {
            kind: Kind::Message(index),
            slot,
            ..
        }) => slot.is_some() || repeated_below(&MESSAGES[*index], rest),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The deepest chain of nested messages in the schema, from `index`.
    fn depth(index: usize, seen: &mut Vec<usize>) -> usize {
        assert!(
            !seen.contains(&index),
            "{} is recursive",
            MESSAGES[index].name
        );
        seen.push(index);
        let deepest = MESSAGES[index]
            .fields
            .iter()
            .filter_map(|f| match f.kind {
                Kind::Message(i) => Some(1 + depth(i, seen)),
                _ => None,
            })
            .max()
            .unwrap_or(0);
        seen.pop();
        deepest
    }

    #[test]
    fn the_schema_is_shallower_than_the_depth_cap() {
        let deepest = depth(ENVELOPE, &mut Vec::new());
        assert!(deepest < MAX_DEPTH, "{deepest}");
        assert_eq!(MESSAGES[ENVELOPE].name, "Envelope");
    }

    /// The one-byte fast paths (#586) read what prost reads, and refuse
    /// what it refuses, for every first byte.
    #[test]
    fn the_fast_paths_read_as_prost_does() {
        for b in 0..=255u8 {
            for rest in [&[][..], &[0x01][..], &[0x05, 1, 2, 3, 4, 5][..]] {
                let bytes = [&[b][..], rest].concat();
                let (mut ours, mut theirs) = (&bytes[..], &bytes[..]);
                let key = take_key(&mut ours).ok();
                let want = decode_key(&mut theirs).ok();
                assert_eq!(key, want, "key {bytes:?}");
                if key.is_some() {
                    assert_eq!(ours, theirs, "key rest {bytes:?}");
                }
                let (mut ours, mut theirs) = (&bytes[..], &bytes[..]);
                let value = take_delimited(&mut ours).ok();
                let want = decode_varint(&mut theirs)
                    .ok()
                    .and_then(|len| usize::try_from(len).ok())
                    .filter(|&len| len <= theirs.len())
                    .map(|len| {
                        let (value, rest) = theirs.split_at(len);
                        theirs = rest;
                        value
                    });
                assert_eq!(value, want, "delimited {bytes:?}");
                if value.is_some() {
                    assert_eq!(ours, theirs, "delimited rest {bytes:?}");
                }
            }
        }
    }

    /// Every field of every message is found by its tag, the dense lookup's
    /// and the search's alike, and a tag no message has is not.
    #[test]
    fn every_field_is_found_by_its_tag() {
        for message in MESSAGES {
            for field in message.fields {
                let found = message.field(field.tag).map(|f| f.tag);
                assert_eq!(found, Some(field.tag), "{}", message.name);
            }
            let unknown = message.fields.last().map_or(1, |f| f.tag + 1);
            assert!(message.field(unknown).is_none(), "{}", message.name);
            assert!(message.field(0).is_none(), "{}", message.name);
        }
    }

    #[test]
    fn the_table_is_sorted_and_slots_are_distinct() {
        for message in MESSAGES {
            assert!(
                message.fields.windows(2).all(|w| w[0].tag < w[1].tag),
                "{}",
                message.name
            );
            let slots: Vec<_> = message.fields.iter().filter_map(|f| f.slot).collect();
            assert_eq!(
                slots,
                (0..slots.len()).collect::<Vec<_>>(),
                "{}",
                message.name
            );
        }
    }

    #[test]
    fn every_empty_message_holds_nothing() {
        for message in MESSAGES {
            assert_eq!(heap(&[], message, 1, 0).unwrap(), 0, "{}", message.name);
        }
        // Past the depth cap, even an empty message is refused.
        assert!(matches!(
            heap(&[], &MESSAGES[ENVELOPE], MAX_DEPTH + 1, u64::MAX),
            Err(Stop::Malformed)
        ));
    }

    fn grow<T: Default>() {
        let entry = size_of::<T>();
        let mut v: Vec<T> = Vec::new();
        for n in 1..5000u64 {
            v.push(T::default());
            let held = (v.capacity() * entry) as u64;
            assert!(held <= vec_bytes(n, entry), "n {n}, entry {entry}");
        }
    }

    #[test]
    fn vec_bytes_bounds_doubling_growth() {
        grow::<u8>();
        grow::<u32>();
        grow::<Vec<u8>>();
        grow::<crate::v1::SlashCommand>();
        grow::<crate::v1::Envelope>();
    }
}
