//! What the kernel says about the packets that a socket has lost (`packet_diag`).

use crate::lib::shared::link::{Reply, read_reply};

const SOCK_DIAG_BY_FAMILY: u16 = 20;
const DONE: u16 = 3;
const ERROR: u16 = 2;
const MEMORY: u16 = 6;

fn message(kind: u16, body: &[u8]) -> Vec<u8> {
    let size =
        u32::try_from(body.len().saturating_add(16)).unwrap_or_else(|e| panic!("too large: {e}"));
    let mut message = [&size.to_ne_bytes()[..], &kind.to_ne_bytes(), &[0; 10], body].concat();
    message.resize(message.len().next_multiple_of(4), 0);
    message
}

fn attribute(kind: u16, value: &[u8]) -> Vec<u8> {
    let size =
        u16::try_from(value.len().saturating_add(4)).unwrap_or_else(|e| panic!("too large: {e}"));
    let mut attribute = [&size.to_ne_bytes()[..], &kind.to_ne_bytes(), value].concat();
    attribute.resize(attribute.len().next_multiple_of(4), 0);
    attribute
}

/// A socket of the list. The drops are the ninth number of its memory.
fn socket(number: u32, drops: u32) -> Vec<u8> {
    let memory: Vec<u8> = [1, 2, 3, 4, 5, 6, 7, 8, drops]
        .into_iter()
        .flat_map(u32::to_ne_bytes)
        .collect();
    let head = [&[17, 3, 0, 0][..], &number.to_ne_bytes(), &[0; 8]].concat();
    // An attribute of one byte before it: the next one starts at a multiple of 4.
    message(
        SOCK_DIAG_BY_FAMILY,
        &[head, attribute(0, &[1]), attribute(MEMORY, &memory)].concat(),
    )
}

#[test]
fn test_the_drops_are_those_of_the_socket() {
    let list = [socket(10, 1), socket(11, 2), socket(12, 3)].concat();
    for (number, drops) in [(10, Some(1)), (11, Some(2)), (12, Some(3)), (13, None)] {
        match read_reply(&list, number) {
            Ok(reply) => assert_eq!(reply, Reply { drops, is_last: false }, "{number}"),
            Err(e) => panic!("{number}: {e}"),
        }
    }
}

#[test]
fn test_the_list_ends() {
    let list = [socket(10, 1), message(DONE, &[0; 4])].concat();
    match read_reply(&list, 10) {
        Ok(reply) => assert_eq!(reply, Reply { drops: Some(1), is_last: true }),
        Err(e) => panic!("{e}"),
    }
}

/// `ENOENT` is what a kernel without `packet_diag` answers.
#[test]
fn test_the_error_of_the_kernel_is_returned() {
    const ENOENT: i32 = 2;
    match read_reply(&message(ERROR, &(-ENOENT).to_ne_bytes()), 10) {
        Err(e) => assert_eq!(e.raw_os_error(), Some(ENOENT)),
        Ok(reply) => panic!("no error: {reply:?}"),
    }
}

/// Never a zero, and never a loop.
#[test]
fn test_a_reply_that_is_cut_off_is_an_error() {
    let whole = socket(10, 1);
    for len in 1..whole.len() {
        assert!(read_reply(&whole[..len], 10).is_err(), "{len} bytes");
    }
    assert!(read_reply(&[0; 32], 10).is_err(), "a message of size 0");
}
