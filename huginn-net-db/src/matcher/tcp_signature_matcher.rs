use crate::database::{Label, TcpDatabase, Type};
use crate::db_matching_trait::{DatabaseMatch, FingerprintDb, MatchRank};
use crate::tcp::{MAX_TTL_DISTANCE, Ttl, report_hop_distance};
use huginn_net_tcp::matcher_api::{MtuMatch, TcpMatch, TcpMatcher};
use huginn_net_tcp::observable::P0fTcp;
use huginn_net_tcp::output::{FuzzyReason, MatchRank as TcpMatchRank, OperativeSystem, OsKind};
use std::sync::Arc;

/// A [`TcpMatcher`] that borrows its database.
pub struct TcpSignatureMatcher<'a> {
    database: &'a TcpDatabase,
}

impl<'a> TcpSignatureMatcher<'a> {
    /// A matcher with the signatures of `database`.
    pub fn new(database: &'a TcpDatabase) -> Self {
        Self { database }
    }
}

// ---------------------------------------------------------------------------
// Conversion bridges
// ---------------------------------------------------------------------------

impl From<&Label> for OperativeSystem {
    fn from(label: &Label) -> Self {
        OperativeSystem {
            name: label.name.clone(),
            family: label.class.clone(),
            variant: label.flavor.clone(),
            kind: match label.ty {
                Type::Specified => OsKind::Specified,
                Type::Generic => OsKind::Generic,
            },
        }
    }
}

// ---------------------------------------------------------------------------
// Shared matching helpers
// ---------------------------------------------------------------------------

impl From<MatchRank<FuzzyReason>> for TcpMatchRank {
    fn from(rank: MatchRank<FuzzyReason>) -> Self {
        match rank {
            MatchRank::Specific => TcpMatchRank::Specific,
            MatchRank::Generic => TcpMatchRank::Generic,
            MatchRank::Fuzzy(reason) => TcpMatchRank::Fuzzy(reason),
        }
    }
}

fn tcp_match_from_db(
    found: DatabaseMatch<'_, crate::tcp::Signature, FuzzyReason>,
    obs: &P0fTcp,
) -> TcpMatch {
    let dist = report_hop_distance(&obs.ittl, &found.signature.ittl);
    TcpMatch {
        os: OperativeSystem::from(found.label),
        rank: found.rank.into(),
        dist,
        random_ttl: matches!(found.signature.ittl, Ttl::Bad(_)),
        excess_dist: dist > MAX_TTL_DISTANCE,
    }
}

fn match_tcp_request_impl(db: &TcpDatabase, obs: &P0fTcp) -> Option<TcpMatch> {
    let found = db.tcp_request.find_best_match(obs)?;
    Some(tcp_match_from_db(found, obs))
}

fn match_tcp_response_impl(db: &TcpDatabase, obs: &P0fTcp) -> Option<TcpMatch> {
    let found = db.tcp_response.find_best_match(obs)?;
    Some(tcp_match_from_db(found, obs))
}

fn match_mtu_impl(db: &TcpDatabase, mtu: u16) -> Option<MtuMatch> {
    for (link, db_mtus) in &db.mtu {
        for db_mtu in db_mtus {
            if mtu == *db_mtu {
                return Some(MtuMatch { link: link.clone() });
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// TcpMatcher implementation for the borrowed matcher.
// ---------------------------------------------------------------------------

impl<'a> TcpMatcher for TcpSignatureMatcher<'a> {
    fn match_tcp_request(&self, obs: &P0fTcp) -> Option<TcpMatch> {
        match_tcp_request_impl(self.database, obs)
    }

    fn match_tcp_response(&self, obs: &P0fTcp) -> Option<TcpMatch> {
        match_tcp_response_impl(self.database, obs)
    }

    fn match_mtu(&self, mtu: u16) -> Option<MtuMatch> {
        match_mtu_impl(self.database, mtu)
    }
}

// ---------------------------------------------------------------------------
// Shared, owned matcher (implements TcpMatcher)
// ---------------------------------------------------------------------------

/// A [`TcpMatcher`] that owns its database, so the analyzer can share it between threads.
pub struct SharedTcpSignatureMatcher {
    database: Arc<TcpDatabase>,
}

impl SharedTcpSignatureMatcher {
    /// A matcher with the signatures of `database`.
    pub fn new(database: Arc<TcpDatabase>) -> Self {
        Self { database }
    }

    /// Clone the TCP sub-database out of a composed [`crate::Database`].
    /// Requires both `tcp` and `http` features.
    #[cfg(all(feature = "tcp", feature = "http"))]
    pub fn from_database(database: &crate::Database) -> Self {
        Self { database: Arc::new(database.tcp.clone()) }
    }

    /// Its database.
    pub fn database(&self) -> &TcpDatabase {
        &self.database
    }
}

impl TcpMatcher for SharedTcpSignatureMatcher {
    fn match_tcp_request(&self, obs: &P0fTcp) -> Option<TcpMatch> {
        match_tcp_request_impl(&self.database, obs)
    }

    fn match_tcp_response(&self, obs: &P0fTcp) -> Option<TcpMatch> {
        match_tcp_response_impl(&self.database, obs)
    }

    fn match_mtu(&self, mtu: u16) -> Option<MtuMatch> {
        match_mtu_impl(&self.database, mtu)
    }
}
