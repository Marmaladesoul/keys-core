//! Fuzz target for the verified session's frame parser. An honest pairing
//! (a device pairing or a Person pairing, as the first byte picks) runs to
//! completion, the typing side sends one honest frame, then each
//! side is handed the fuzzed bytes, opened as a kind the fuzzer picks:
//! first from a stranger, which must leave the session untouched, then from
//! its peer. No fuzzed frame may open. A kind of the other pairing kind is
//! refused before anything is looked at; otherwise a frame-typed message
//! from the peer spoils the session for good, and anything else from the
//! peer leaves it usable.

#![no_main]

#[path = "common.rs"]
mod common;

use libfuzzer_sys::fuzz_target;

use keys_pairing::{EndpointId, FrameKind, Outcome, SessionError, VerifiedSession};

use common::{
    DISPLAY_ENDPOINT, FRAME_KINDS, STRANGER_ENDPOINT, TYPE_ENDPOINT, first_frame_kinds, open_pair,
};

/// The wire type byte of a session frame.
const FRAME_TYPE: u8 = 6;

fn verified(outcome: Outcome) -> Box<VerifiedSession> {
    match outcome {
        Outcome::Verified(session) => session,
        other => panic!("an honest run verifies, got {other:?}"),
    }
}

/// Hands `bytes` to `session`, expecting a frame of `expected`. `own` is a
/// kind this side may send, to see whether the session is still usable.
fn hand_fuzzed_bytes(
    session: &mut VerifiedSession,
    peer: EndpointId,
    expected: FrameKind,
    own: FrameKind,
    bytes: &[u8],
) {
    let of_this_pairing = expected.pairing_kind() == session.kind();
    let from_stranger = session.open(STRANGER_ENDPOINT, expected, bytes).map(|_| ());
    let from_peer = session.open(peer, expected, bytes).map(|_| ());
    let still_usable = session.seal(own, b"after").is_ok();
    if !of_this_pairing {
        assert_eq!(from_stranger, Err(SessionError::WrongPairingKind));
        assert_eq!(from_peer, Err(SessionError::WrongPairingKind));
        assert!(still_usable, "a refused kind touched the session");
        return;
    }
    assert_eq!(from_stranger, Err(SessionError::WrongSender));
    if bytes.first() == Some(&FRAME_TYPE) {
        assert_eq!(
            from_peer,
            Err(SessionError::FrameRejected),
            "a fuzzed frame opened"
        );
        assert!(!still_usable, "a rejected frame left the session usable");
    } else {
        assert_eq!(from_peer, Err(SessionError::NotAFrame));
        assert!(
            still_usable,
            "a message that isn't a frame spoilt the session"
        );
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    let Some((&kind_choice, bytes)) = rest.split_first() else {
        return;
    };
    let expected = FRAME_KINDS[usize::from(kind_choice) % FRAME_KINDS.len()];
    let (to_display, to_type) = first_frame_kinds(selector);
    let mut pair = open_pair(selector);
    let reply = pair.reply();
    let mut from_display = pair.display.handle(TYPE_ENDPOINT, &reply).expect("handle");
    let mut from_typing = pair.typing.handle(
        DISPLAY_ENDPOINT,
        &from_display
            .reply
            .take()
            .expect("a Reply is answered with a Confirm"),
    );
    // A Person pairing goes one more round: the two key sets.
    if let Some(typing_keys) = from_typing.reply.take() {
        from_display = pair
            .display
            .handle(TYPE_ENDPOINT, &typing_keys)
            .expect("handle");
        from_typing = pair.typing.handle(
            DISPLAY_ENDPOINT,
            &from_display.reply.take().expect("a key set"),
        );
    }
    let mut display = verified(from_display.outcome);
    let mut typing = verified(from_typing.outcome);

    let honest = typing
        .seal(to_display, b"hello")
        .expect("the typing side speaks first");
    display
        .open(TYPE_ENDPOINT, to_display, &honest)
        .expect("an honest frame opens");

    hand_fuzzed_bytes(&mut display, TYPE_ENDPOINT, expected, to_type, bytes);
    hand_fuzzed_bytes(&mut typing, DISPLAY_ENDPOINT, expected, to_display, bytes);
});
