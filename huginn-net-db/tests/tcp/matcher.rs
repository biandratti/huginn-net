use huginn_net_db::db_matching_trait::{FingerprintDb, MatchRank};
use huginn_net_db::tcp::{
    IpVersion, PayloadSize, Quirk, QuirkSet, Signature, TcpOption, Ttl, WindowSize,
};
use huginn_net_db::{TcpDatabase, Type};
use huginn_net_tcp::observable::TcpObservation;
use huginn_net_tcp::output::FuzzyReason;

/// Resolves the window a signature declares into a concrete value a packet
/// could have carried, so the signature can be replayed as an observation.
fn raw_window(sig: &Signature) -> u16 {
    let mss = sig.mss.unwrap_or(1460);
    match sig.wsize {
        WindowSize::Value(value) => value,
        WindowSize::Mod(modulus) => modulus,
        WindowSize::Mss(multiple) => mss.saturating_mul(u16::from(multiple)),
        WindowSize::Mtu(multiple) => mss.saturating_add(40).saturating_mul(u16::from(multiple)),
        WindowSize::Any => 65535,
    }
}

fn observation_from_signature(sig: &Signature) -> TcpObservation {
    TcpObservation {
        version: sig.version,
        ittl: sig.ittl.clone(),
        olen: sig.olen,
        mss: sig.mss,
        wsize: raw_window(sig),
        tot_hdr: 60,
        wscale: sig.wscale,
        timestamp: sig
            .olayout
            .contains(&TcpOption::TS)
            .then_some(u32::from(!sig.quirks.contains(Quirk::OwnTimestampZero))),
        olayout: sig.olayout.clone(),
        quirks: sig.quirks,
        pclass: sig.pclass,
        peer_mss: None,
        tos: 0,
    }
}

/// `(name, class, flavor)` of the winning label plus the tier it won in.
type MatchedLabel = (String, Option<String>, Option<String>, MatchRank<FuzzyReason>);

/// Parses `raw` as a TCP signature and matches it against the request collection.
fn match_request(db: &TcpDatabase, raw: &str) -> Option<MatchedLabel> {
    let sig: Signature = match raw.parse() {
        Ok(sig) => sig,
        Err(e) => panic!("Failed to parse signature {raw}: {e}"),
    };
    let obs = observation_from_signature(&sig);
    let found = db.tcp_request.find_best_match(&obs)?;
    Some((
        found.label.name.clone(),
        found.label.class.clone(),
        found.label.flavor.clone(),
        found.rank,
    ))
}

#[test]
fn matching_linux_by_tcp_request() {
    let db = match TcpDatabase::load_default() {
        Ok(db) => db,
        Err(e) => {
            panic!("Failed to create default database: {e}");
        }
    };

    //sig: 4:58+6:0:1452:mss*44,7:mss,sok,ts,nop,ws:df,id+:0
    let linux_signature = TcpObservation {
        version: IpVersion::V4,
        ittl: Ttl::Distance(58, 6),
        olen: 0,
        mss: Some(1452),
        wsize: 1452 * 44,
        tot_hdr: 60,
        wscale: Some(7),
        timestamp: Some(1),
        olayout: vec![TcpOption::Mss, TcpOption::Sok, TcpOption::TS, TcpOption::Nop, TcpOption::Ws],
        quirks: QuirkSet::from([Quirk::Df, Quirk::NonZeroID]),
        pclass: PayloadSize::Zero,
        peer_mss: None,
        tos: 0,
    };

    if let Some(found) = db.tcp_request.find_best_match(&linux_signature) {
        assert_eq!(found.label.name, "Linux");
        assert_eq!(found.label.class, Some("unix".to_string()));
        assert_eq!(found.label.flavor, None);
        assert_eq!(found.label.ty, Type::Specified);
        assert_eq!(found.rank, MatchRank::Specific);
    } else {
        panic!("No match found");
    }
}

#[test]
fn matching_android_by_tcp_request() {
    let db = match TcpDatabase::load_default() {
        Ok(db) => db,
        Err(e) => {
            panic!("Failed to create default database: {e}");
        }
    };

    //sig: "4:64+0:0:1460:65535,8:mss,sok,ts,nop,ws:df,id+:0"
    let android_signature = TcpObservation {
        version: IpVersion::V4,
        ittl: Ttl::Value(64),
        olen: 0,
        mss: Some(1460),
        wsize: 65535,
        tot_hdr: 60,
        wscale: Some(8),
        timestamp: Some(1),
        olayout: vec![TcpOption::Mss, TcpOption::Sok, TcpOption::TS, TcpOption::Nop, TcpOption::Ws],
        quirks: QuirkSet::from([Quirk::Df, Quirk::NonZeroID]),
        pclass: PayloadSize::Zero,
        peer_mss: None,
        tos: 0,
    };

    //sig: "4:57+7:0:1460:65535,8:mss,sok,ts,nop,ws:df,id+:0"
    let android_signature_with_distance = TcpObservation {
        version: IpVersion::V4,
        ittl: Ttl::Distance(57, 7),
        olen: 0,
        mss: Some(1460),
        wsize: 65535,
        tot_hdr: 60,
        wscale: Some(8),
        timestamp: Some(1),
        olayout: vec![TcpOption::Mss, TcpOption::Sok, TcpOption::TS, TcpOption::Nop, TcpOption::Ws],
        quirks: QuirkSet::from([Quirk::Df, Quirk::NonZeroID]),
        pclass: PayloadSize::Zero,
        peer_mss: None,
        tos: 0,
    };

    if let Some(found) = db.tcp_request.find_best_match(&android_signature) {
        assert_eq!(found.label.name, "Linux");
        assert_eq!(found.label.class, Some("unix".to_string()));
        assert_eq!(found.label.flavor, Some("Android".to_string()));
        assert_eq!(found.label.ty, Type::Specified);
        assert_eq!(found.rank, MatchRank::Specific);
    } else {
        panic!("No match found");
    }

    if let Some(found) = db
        .tcp_request
        .find_best_match(&android_signature_with_distance)
    {
        assert_eq!(found.label.name, "Linux");
        assert_eq!(found.label.class, Some("unix".to_string()));
        assert_eq!(found.label.flavor, Some("Android".to_string()));
        assert_eq!(found.label.ty, Type::Specified);
        // The packet crossed routers, which is ordinary: a plausible hop count
        // is not a tolerance, so this stays out of the fuzzy tier.
        assert_eq!(found.rank, MatchRank::Specific);
    } else {
        panic!("No match found");
    }
}

#[test]
fn unknown_request_signature_does_not_match() {
    let db = match TcpDatabase::load_default() {
        Ok(db) => db,
        Err(e) => panic!("Failed to load default database: {e}"),
    };
    let raw = "4:64+0:0:1460:65535,6:mss,nop,ws,nop,nop,ts,sok,eol+1,eol+0:df,ecn:0";
    let result = match_request(&db, raw);
    assert!(
        result.is_none(),
        "expected no match for synthetic signature: {raw}, got {result:?}"
    );
}

/// The signatures have a 0 for an option that is not sent, as p0f reads it.
#[test]
fn packet_without_window_scale_matches_its_own_signature() {
    let db = match TcpDatabase::load_default() {
        Ok(db) => db,
        Err(e) => panic!("Failed to load default database: {e}"),
    };
    let flavor = |raw: &str, change: fn(&mut TcpObservation)| {
        let sig: Signature = match raw.parse() {
            Ok(sig) => sig,
            Err(e) => panic!("Failed to parse signature {raw}: {e}"),
        };
        let mut observed = observation_from_signature(&sig);
        change(&mut observed);
        db.tcp_request.find_best_match(&observed).map(|found| {
            let flavor = found.label.flavor.clone().unwrap_or_default();
            (found.label.name.clone(), flavor, found.rank)
        })
    };

    let xp = "4:128:0:1460:16384,0:mss,nop,nop,sok:df,id+:0";
    let expected = Some(("Windows".to_owned(), "XP".to_owned(), MatchRank::Specific));
    assert_eq!(flavor(xp, |packet| packet.wscale = None), expected);
    assert_eq!(flavor(xp, |packet| packet.wscale = Some(0)), expected);

    let nmap = "4:64:0:0:4,10:sok,ts,ws,eol+0:ack+:0";
    let expected = Some(("NMap".to_owned(), "OS detection".to_owned(), MatchRank::Specific));
    assert_eq!(flavor(nmap, |packet| packet.mss = None), expected);
}
