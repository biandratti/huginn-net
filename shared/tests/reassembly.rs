//! `StreamHead` tests.

use crate::lib::shared::reassembly::{Head, StreamHead};

const LIMIT: usize = 64;

/// A reader that parses once `len` bytes are there, and rejects a head not starting with `b'G'`.
fn reader(len: usize) -> impl Fn(&[u8]) -> Head<Vec<u8>> {
    move |data: &[u8]| {
        if data.first().is_some_and(|&b| b != b'G') {
            Head::Rejected
        } else if data.len() >= len {
            Head::Parsed(data.to_vec())
        } else {
            Head::Incomplete
        }
    }
}

#[test]
fn test_in_order_segments_are_parsed_once_complete() {
    let mut stream = StreamHead::new();
    stream.begin(99);
    assert_eq!(stream.feed(100, b"GET ", LIMIT, reader(8)), None);
    assert_eq!(stream.feed(104, b"/abc", LIMIT, reader(8)), Some(b"GET /abc".to_vec()));
    assert!(stream.is_done());
    // Done: nothing more is read.
    assert_eq!(stream.feed(108, b"more", LIMIT, reader(8)), None);
}

#[test]
fn test_out_of_order_segments_wait_for_the_gap() {
    let mut stream = StreamHead::new();
    stream.begin(99);
    assert_eq!(stream.feed(108, b"!!", LIMIT, reader(10)), None);
    assert_eq!(stream.feed(104, b"/abc", LIMIT, reader(10)), None);
    assert!(!stream.is_done());
    assert_eq!(stream.feed(100, b"GET ", LIMIT, reader(10)), Some(b"GET /abc!!".to_vec()));
}

#[test]
fn test_retransmissions_and_overlaps_are_not_copied_twice() {
    let mut stream = StreamHead::new();
    stream.begin(99);
    assert_eq!(stream.feed(100, b"GET ", LIMIT, reader(10)), None);
    assert_eq!(stream.feed(100, b"GET ", LIMIT, reader(10)), None);
    // Overlaps the held bytes and adds two.
    assert_eq!(stream.feed(102, b"T /a", LIMIT, reader(10)), None);
    assert_eq!(stream.feed(106, b"bc!!", LIMIT, reader(10)), Some(b"GET /abc!!".to_vec()));
}

#[test]
fn test_a_rejected_head_closes_the_direction() {
    let mut stream = StreamHead::new();
    stream.begin(99);
    assert_eq!(stream.feed(100, b"\x16\x03\x01", LIMIT, reader(4)), None);
    assert!(stream.is_done());
}

#[test]
fn test_more_than_the_limit_without_a_parse_closes_the_direction() {
    let mut stream = StreamHead::new();
    stream.begin(99);
    let chunk = [b'G'; 15];
    let mut sequence = 100u32;
    for _ in 0..4 {
        assert_eq!(stream.feed(sequence, &chunk, LIMIT, reader(usize::MAX)), None);
        sequence = sequence.wrapping_add(15);
    }
    assert!(!stream.is_done());
    // Starts before the limit, ends past it.
    assert_eq!(stream.feed(sequence, &chunk, LIMIT, reader(usize::MAX)), None);
    assert!(stream.is_done());
}

#[test]
fn test_held_segments_count_toward_the_limit() {
    let mut stream = StreamHead::new();
    stream.begin(99);
    // Held past a gap at the start, never read: 4 x 17 bytes at offsets 1, 20, 39, 58.
    for i in 0..4u32 {
        let sequence = 101u32.wrapping_add(i.wrapping_mul(19));
        assert!(!stream.is_done());
        assert_eq!(stream.feed(sequence, &[b'G'; 17], LIMIT, reader(1)), None);
    }
    assert!(stream.is_done());
}

#[test]
fn test_segments_before_the_start_or_past_the_limit_are_ignored() {
    let mut stream = StreamHead::new();
    stream.begin(99);
    assert_eq!(stream.feed(90, b"GET /abc", LIMIT, reader(4)), None);
    assert_eq!(stream.feed(100u32.wrapping_add(64), b"GET /abc", LIMIT, reader(4)), None);
    assert!(!stream.is_done());
    assert_eq!(stream.feed(100, b"GET ", LIMIT, reader(4)), Some(b"GET ".to_vec()));
}

#[test]
fn test_without_a_syn_the_first_segment_is_the_start() {
    let mut stream = StreamHead::new();
    assert_eq!(stream.feed(5000, b"GET ", LIMIT, reader(8)), None);
    // Before the first segment: ignored.
    assert_eq!(stream.feed(4996, b"XXXX", LIMIT, reader(8)), None);
    assert_eq!(stream.feed(5004, b"/abc", LIMIT, reader(8)), Some(b"GET /abc".to_vec()));
}

#[test]
fn test_segments_across_the_sequence_wrap_are_ordered() {
    let mut stream = StreamHead::new();
    stream.begin(u32::MAX.wrapping_sub(2));
    let first = u32::MAX.wrapping_sub(1);
    let second = first.wrapping_add(4);
    assert!(second < first);
    assert_eq!(stream.feed(second, b"/abc", LIMIT, reader(8)), None);
    assert_eq!(stream.feed(first, b"GET ", LIMIT, reader(8)), Some(b"GET /abc".to_vec()));
}

#[test]
fn test_from_syn_starts_after_the_syn() {
    let mut stream = StreamHead::from_syn(99);
    assert_eq!(stream.feed(104, b"/abc", LIMIT, reader(8)), None);
    assert_eq!(stream.feed(100, b"GET ", LIMIT, reader(8)), Some(b"GET /abc".to_vec()));
}

#[test]
fn test_a_new_syn_before_any_data_moves_the_start() {
    let mut stream = StreamHead::new();
    stream.begin(99);
    stream.begin(499);
    assert_eq!(stream.feed(500, b"GET /abc", LIMIT, reader(8)), Some(b"GET /abc".to_vec()));
}

/// A retransmission that is longer than the segment held at its position adds its extra bytes.
#[test]
fn test_a_longer_segment_at_a_held_position_is_kept() {
    let mut stream = StreamHead::new();
    stream.begin(99);
    assert_eq!(stream.feed(104, b"/a", LIMIT, reader(10)), None);
    assert_eq!(stream.feed(104, b"/abc!!", LIMIT, reader(10)), None);
    assert_eq!(stream.feed(100, b"GET ", LIMIT, reader(10)), Some(b"GET /abc!!".to_vec()));
}

#[test]
fn test_overlapping_held_segments_count_once_toward_the_limit() {
    let mut stream = StreamHead::new();
    stream.begin(99);
    assert_eq!(stream.feed(104, &[b'x'; 40], LIMIT, reader(45)), None);
    assert_eq!(stream.feed(105, &[b'x'; 40], LIMIT, reader(45)), None);
    assert!(!stream.is_done());
    let mut expected = b"GET ".to_vec();
    expected.extend([b'x'; 41]);
    assert_eq!(stream.feed(100, b"GET ", LIMIT, reader(45)), Some(expected));
}

/// A segment that bridges two held segments joins them; bytes seen first win.
#[test]
fn test_held_segments_merge_and_keep_the_first_bytes() {
    let mut stream = StreamHead::new();
    stream.begin(99);
    assert_eq!(stream.feed(104, b"/a", LIMIT, reader(10)), None);
    assert_eq!(stream.feed(108, b"!!", LIMIT, reader(10)), None);
    assert_eq!(stream.feed(105, b"XbcX", LIMIT, reader(10)), None);
    assert_eq!(stream.feed(100, b"GET ", LIMIT, reader(10)), Some(b"GET /abc!!".to_vec()));
}
