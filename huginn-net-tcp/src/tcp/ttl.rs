use super::Ttl;

/// Largest hop count still considered plausible. Same value as p0f's `MAX_DIST`
/// and `huginn_net_db::tcp::MAX_TTL_DISTANCE`.
pub const MAX_DIST: u8 = 35;

/// TTL byte as seen on the wire, whichever form [`calculate_ttl`] classified it into.
pub fn observed_ttl(ttl: &Ttl) -> u8 {
    match ttl {
        Ttl::Value(v) | Ttl::Distance(v, _) | Ttl::Guess(v) | Ttl::Bad(v) => *v,
    }
}

/// Hops from the next common initial TTL (32, 64, 128 or 255), as p0f's `guess_dist`. For when there
/// is no usable signature TTL.
pub fn guess_distance(ttl: u8) -> u8 {
    if ttl > 128 {
        255u8.saturating_sub(ttl)
    } else if ttl > 64 {
        128u8.saturating_sub(ttl)
    } else if ttl > 32 {
        64u8.saturating_sub(ttl)
    } else {
        32u8.saturating_sub(ttl)
    }
}

/// The TTL and its [`guess_distance`], as p0f prints them (`dump_sig`): `57+7`, or `65+?` if it is more
/// than [`MAX_DIST`] hops.
#[inline]
pub fn calculate_ttl(ttl_observed: u8) -> Ttl {
    let distance = guess_distance(ttl_observed);
    if distance <= MAX_DIST {
        Ttl::Distance(ttl_observed, distance)
    } else {
        Ttl::Guess(ttl_observed)
    }
}
