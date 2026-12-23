//! The KeyPackage directory's commands (docs/KEY_PACKAGES.md): their golden
//! examples, and what tells a replacement from a publish.

use super::*;

fn command(request_id: u32, kind: command::Kind) -> Envelope {
    Envelope {
        request_id,
        last: false,
        body: Some(Body::Command(Command { kind: Some(kind) })),
    }
}

pub(super) fn publish_example() -> (&'static str, Envelope) {
    (
        "m11_publish_key_packages",
        command(
            201,
            command::Kind::PublishKeyPackages(PublishKeyPackages {
                key_packages: vec![mls_bytes(64), mls_bytes(64)],
                last_resort: Some(mls_bytes(64)),
            }),
        ),
    )
}

pub(super) fn replace_example() -> (&'static str, Envelope) {
    (
        "m11_replace_key_packages",
        command(
            223,
            command::Kind::ReplaceKeyPackages(ReplaceKeyPackages {
                key_packages: vec![mls_bytes(64), mls_bytes(64)],
                last_resort: mls_bytes(64),
            }),
        ),
    )
}

/// The commands of a server from before `replace_key_packages`.
#[derive(Clone, PartialEq, prost::Message)]
struct OlderCommand {
    #[prost(message, optional, tag = "87")]
    publish_key_packages: Option<PublishKeyPackages>,
}

/// A replacement is a command of its own, not a flag on a publish: an older
/// server reads no kind at all and answers `INVALID` (§ 6.1), where it would
/// have dropped a flag it does not know and answered a top-up's `Ack` with
/// the stale packages still there.
#[test]
fn an_older_server_never_takes_a_replacement_for_a_publish() {
    let read = |(_, env): (&str, Envelope)| {
        let Some(Body::Command(command)) = env.body else {
            panic!("a command");
        };
        OlderCommand::decode(command.encode_to_vec().as_slice()).unwrap()
    };
    assert!(read(publish_example()).publish_key_packages.is_some());
    assert_eq!(read(replace_example()).publish_key_packages, None);
}

/// It is refused by minor as every MLS command is (§ 6.7), the 92nd, named
/// for metrics, and shows no KeyPackage bytes in `Debug` (§ 6.19 "Content in logs").
#[test]
fn a_replacement_is_minor_11_and_redacted() {
    use yapsta_proto::{COMMAND_KIND_NAMES, command_kind_index, command_kind_name};
    let kind = command::Kind::ReplaceKeyPackages(ReplaceKeyPackages::default());
    assert_eq!(command_kind_name(&kind), "replace_key_packages");
    assert_eq!(command_kind_index(&kind), COMMAND_KIND_NAMES.len() - 1);
    let (_, env) = replace_example();
    let shown = format!("{env:?}");
    assert!(shown.contains("ReplaceKeyPackages"), "{shown}");
    assert!(!shown.contains(&format!("{MLS_SECRET_BYTE}")), "{shown}");
    assert_eq!(yapsta_proto::minor_of(&env.body.unwrap()), 11);
}

/// A full replacement at the caps (100 one-time packages and the
/// last-resort one, 4 KiB each) goes in one control frame, on the wire and
/// decoded, so a device never needs a second command to be rid of its
/// stale packages.
#[test]
fn a_full_replacement_fits_one_control_frame() {
    let full = command(
        1,
        command::Kind::ReplaceKeyPackages(ReplaceKeyPackages {
            key_packages: vec![mls_bytes(4096); 100],
            last_resort: mls_bytes(4096),
        }),
    );
    let bytes = full.encode_to_vec();
    assert!(bytes.len() <= yapsta_proto::MAX_CONTROL_FRAME);
    assert!(
        yapsta_proto::frame::decoded_bound(&bytes).unwrap() <= yapsta_proto::MAX_CONTROL_DECODED
    );
}
