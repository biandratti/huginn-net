//! A line of the database that cannot be read is an error, as in p0f: skipping it loses signatures.
//! What p0f does in each case was checked with p0f 3.09b.

use huginn_net_db::Database;
use huginn_net_db::tcp::TcpOption;

const TCP: &str = "classes = win,unix\n[tcp:request]\nlabel = s:unix:Linux:\n";
const HTTP: &str = "classes = win,unix\n[http:request]\nlabel = s:unix:Linux:\n";
const MTU: &str = "classes = win,unix\n[mtu]\nlabel = Ethernet\n";
const APP: &str = "classes = win,unix\n[tcp:request]\nlabel = s:!:NMap:\n";
const SIG: &str = "sig = *:64:0:*:8192,0:mss::0\n";

fn load(text: &str) -> Database {
    match text.parse() {
        Ok(db) => db,
        Err(e) => panic!("must load: {e}\n{text}"),
    }
}

/// `text` must fail in `line`, for `reason`.
fn assert_error(text: &str, line: usize, reason: &str) {
    let Err(error) = text.parse::<Database>() else {
        panic!("must be an error:\n{text}");
    };
    let error = error.to_string();
    let start = format!("Parse error: line {line}: ");
    assert!(error.starts_with(&start) && error.contains(reason), "{error}\n{text}");
}

#[test]
fn test_every_class_is_read() {
    for classes in ["win,unix", "win, unix", "win,\tunix"] {
        let db = load(&format!("classes = {classes}\n"));
        assert_eq!(db.tcp.classes, ["win", "unix"], "{classes}");
    }
    let db = load("classes = win\nclasses = unix\n");
    assert_eq!(db.tcp.classes, ["win", "unix"]);

    for classes in ["win,un*x", "win,unix,", "win unix"] {
        assert_error(&format!("classes = {classes}\n"), 1, "`classes`");
    }
}

#[test]
fn test_unknown_section_is_an_error() {
    let sections = [
        "[tcp:requst]",
        "[tpc:request]",
        "[tcp]",
        "[mtu:request]",
        "[TCP:request]",
        "[tcp:request",
    ];
    for section in sections {
        assert_error(&format!("; comment\n\n{section}\n"), 3, "unknown section");
    }
}

#[test]
fn test_unknown_field_is_an_error() {
    assert_error(&format!("{TCP}sgi = *:64:0:*:8192,0:mss::0\n"), 4, "unknown field `sgi`");
    assert_error("clases = win,unix\n", 1, "unknown field `clases`");
    assert_error(&format!("{TCP}sig *:64\n"), 4, "named value");
}

#[test]
fn test_misplaced_line_is_an_error() {
    assert_error("label = s:unix:Linux:\n", 1, "misplaced `label`");
    assert_error("[tcp:request]\nclasses = unix\n", 2, "misplaced `classes`");
    assert_error(&format!("[tcp:request]\n{SIG}"), 2, "misplaced `sig`");
    // It is not of the last label of the section above.
    assert_error(&format!("{TCP}{SIG}[tcp:request]\n{SIG}"), 6, "misplaced `sig`");
    assert_error("ua_os = Linux\n", 1, "misplaced `ua_os`");
    assert_error("[http:response]\nua_os = Linux\n", 2, "misplaced `ua_os`");
    assert_error(&format!("{TCP}sys = @unix\n"), 4, "misplaced `sys`");
    assert_error(&format!("{APP}{SIG}"), 4, "misplaced `sig`");
}

#[test]
fn test_label_needs_a_known_class_and_a_name() {
    let label = |label: &str| format!("classes = win,unix\n[tcp:request]\nlabel = {label}\n");
    assert_eq!(load(&label("s:UNIX:Linux:")).tcp.tcp_request.label_count(), 1);
    assert_error(&label("s:unx:Linux:"), 3, "unknown class `unx`");
    assert_error(&label("s::Linux:"), 3, "unknown class");
    assert_error(&label("s:unix::3.x"), 3, "Label");
    assert_error("[mtu]\nlabel =\n", 2, "empty `label`");

    assert_eq!(
        load(&format!("{APP}sys = @unix,Windows\n{SIG}"))
            .tcp
            .tcp_request
            .label_count(),
        1
    );
    assert_error(&format!("{APP}sys = Linux, @unx\n"), 4, "unknown class `unx`");
}

#[test]
fn test_tcp_signature_that_no_packet_matches_is_an_error() {
    for (sig, reason) in [
        ("*:64:0:*:8192,0:?300::0", "TcpSignature"),
        ("*:64:0:*:8192,0:eol+1,mss::0", "`eol`"),
        ("*:0:0:*:8192,0:mss::0", "TTL"),
        ("*:250+10:0:*:8192,0:mss::0", "TTL"),
        ("*:54+?:0:*:8192,0:mss::0", "TTL"),
        ("*:64:0:*:%1,0:mss::0", "window"),
        ("*:64:0:*:mss*0,0:mss::0", "window"),
        ("*:64:0:*:mtu*0,0:mss::0", "window"),
        ("*:64:0:*:mss*1001,0:mss::0", "window"),
        ("*:64:0:*:mtu*1001,0:mss::0", "window"),
        ("4:64:0:*:8192,0:mss:flow:0", "IP version"),
        ("6:64:0:*:8192,0:mss:df:0", "IP version"),
        ("6:64:0:*:8192,0:mss:id+:0", "IP version"),
        ("6:64:0:*:8192,0:mss:id-:0", "IP version"),
        ("6:64:0:*:8192,0:mss:0+:0", "IP version"),
    ] {
        assert_error(&format!("{TCP}sig = {sig}\n"), 4, reason);
    }
}

/// p0f accepts multiples from 1 to 1000 (`tcp_register_sig`).
#[test]
fn test_window_multiples() {
    for sig in ["mss*1", "mss*256", "mss*1000", "mtu*1", "mtu*256", "mtu*1000"] {
        load(&format!("{TCP}sig = *:64:0:*:{sig},0:mss::0\n"));
    }
}

#[test]
fn test_tcp_options_of_a_signature() {
    let options = |options: &str| {
        let db = load(&format!("{TCP}sig = *:64:0:*:8192,0:{options}::0\n"));
        let layouts: Vec<Vec<TcpOption>> = db
            .tcp
            .tcp_request
            .entries()
            .iter()
            .flat_map(|(_, sigs)| sigs.iter().map(|sig| sig.olayout.clone()))
            .collect();
        layouts
    };
    assert_eq!(options("mss,?255"), [vec![TcpOption::Mss, TcpOption::Unknown(255)]]);
    assert_eq!(options("mss,eol+1"), [vec![TcpOption::Mss, TcpOption::Eol(1)]]);
    assert_eq!(options(""), [vec![]]);
}

#[test]
fn test_mtu_values() {
    assert_eq!(
        load(&format!("{MTU}sig = 1500\n")).tcp.mtu,
        [("Ethernet".to_owned(), vec![1500])]
    );
    for value in ["0", "65536", "abc"] {
        assert_error(&format!("{MTU}sig = {value}\n"), 4, "MTU");
    }
}

#[test]
fn test_http_signature_that_no_request_matches_is_an_error() {
    for (sig, reason) in [
        ("1:Host,,Accept::", "HttpSignature"),
        ("1:?,Host::", "HttpSignature"),
        ("1:Host:Via,,Accept:", "HttpSignature"),
        ("1:Host:?Accept:", "HttpSignature"),
        ("1:Host:Accept=[x]:", "HttpSignature"),
        ("1:Host=[]::", "empty header value"),
        ("1:Host::Firefox/:x", "too many fields"),
    ] {
        assert_error(&format!("{HTTP}sig = {sig}\n"), 4, reason);
    }
    for sig in ["1:Host,?Accept=[a:b]:Via,X_Y:Firefox/", "1:::", "1:Host::"] {
        let db = load(&format!("{HTTP}sig = {sig}\n"));
        assert_eq!(db.http.http_request.signature_count(), 1, "{sig}");
    }
    assert_error("[http:request]\nua_os = iOS=[]\n", 2, "`ua_os`");
}
