use huginn_net_tcp::ttl::{calculate_ttl, guess_distance};

#[test]
fn test_guess_distance() {
    assert_eq!(guess_distance(32), 0);
    assert_eq!(guess_distance(64), 0);
    assert_eq!(guess_distance(128), 0);
    assert_eq!(guess_distance(255), 0);

    assert_eq!(guess_distance(30), 2);
    assert_eq!(guess_distance(60), 4);
    assert_eq!(guess_distance(120), 8);
    assert_eq!(guess_distance(200), 55);

    assert_eq!(guess_distance(1), 31);
    assert_eq!(guess_distance(33), 31);
    assert_eq!(guess_distance(65), 63);
    assert_eq!(guess_distance(129), 126);
}

/// What p0f prints for each TTL (`dump_sig` in `fp_tcp.c`): the distance up to 35 hops, `?` above.
#[test]
fn test_calculate_ttl_as_p0f() {
    for (ttl, printed) in [
        (0, "0+32"),
        (1, "1+31"),
        (20, "20+12"),
        (32, "32+0"),
        (33, "33+31"),
        (57, "57+7"),
        (64, "64+0"),
        (65, "65+?"),
        (92, "92+?"),
        (93, "93+35"),
        (97, "97+31"),
        (128, "128+0"),
        (129, "129+?"),
        (219, "219+?"),
        (220, "220+35"),
        (255, "255+0"),
    ] {
        assert_eq!(calculate_ttl(ttl).to_string(), printed);
    }
}
