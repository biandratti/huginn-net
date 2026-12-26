use huginn_net_http::http_languages::get_highest_quality_language;

#[test]
fn test_get_highest_quality_language_from_regular_case_with_several_languages() {
    let accept_language = "en;q=0.8,es;q=0.9,fr;q=0.7".to_string();
    let result = get_highest_quality_language(accept_language);
    assert_eq!(result, Some("Spanish".to_string()));
}

#[test]
fn test_get_highest_quality_language_is_first_one() {
    let accept_language = "en;q=1.0,es;q=0.8".to_string();
    let result = get_highest_quality_language(accept_language);
    assert_eq!(result, Some("English".to_string()));
}

#[test]
fn test_get_highest_quality_language_is_last_one() {
    let accept_language = "de;q=0.9,fr;q=1.0".to_string();
    let result = get_highest_quality_language(accept_language);
    assert_eq!(result, Some("French".to_string()));
}

#[test]
fn test_get_highest_quality_language_with_no_quality_specified() {
    let accept_language = "de,fr".to_string();
    let result = get_highest_quality_language(accept_language);
    assert_eq!(result, Some("German".to_string()));
}

#[test]
fn test_get_highest_quality_language_when_variant_used() {
    let accept_language = "en-US;q=0.9,es;q=0.8".to_string();
    let result = get_highest_quality_language(accept_language);
    assert_eq!(result, Some("English".to_string()));
}

#[test]
fn test_get_highest_quality_language_with_only_one_language() {
    let accept_language = "es".to_string();
    let result = get_highest_quality_language(accept_language);
    assert_eq!(result, Some("Spanish".to_string()));
}

#[test]
fn test_get_highest_quality_without_language() {
    let accept_language = "".to_string();
    let result = get_highest_quality_language(accept_language);
    assert_eq!(result, None);
}

#[test]
fn test_get_highest_quality_language_with_malformed_parts() {
    // Test with malformed Accept-Language header containing empty parts and semicolons
    let accept_language = "en;q=0.8,,;q=0.5,es;q=0.9,;,fr;q=0.7".to_string();
    let result = get_highest_quality_language(accept_language);
    // Should still work and return Spanish (highest quality = 0.9)
    assert_eq!(result, Some("Spanish".to_string()));
}

/// The language of a header, for the tests below.
fn language(accept_language: &str) -> Option<String> {
    get_highest_quality_language(accept_language.to_string())
}

/// RFC 9110 (12.4.2): `weight = OWS ";" OWS "q=" qvalue`, and the `q` is case-insensitive.
#[test]
fn test_spaces_and_case_of_the_weight() {
    for header in [
        "fr; q=0.1, en; q=0.9",
        "fr ;q=0.1,en ;q=0.9",
        "fr\t;\tq=0.1 , en;q=0.9 ",
        "fr;Q=0.1,en;Q=0.9",
        "fr;q=0.899,en;q=0.9",
        "fr;q=0,en;q=0.001",
    ] {
        assert_eq!(language(header).as_deref(), Some("English"), "{header}");
    }
}

/// RFC 9110 (12.4.2): 0 means "not acceptable".
#[test]
fn test_language_not_accepted_is_not_the_preferred_one() {
    assert_eq!(language("fr;q=0"), None);
    assert_eq!(language("fr;q=0.000, *"), None);
}

/// A weight that cannot be read is not the highest one.
#[test]
fn test_broken_weight_leaves_its_language_out() {
    for weight in ["q=x", "q=", "q", "q=2", "q=-1", "q=nan", "q=inf", "level=1"] {
        let header = format!("fr;{weight},en;q=0.1");
        assert_eq!(language(&header).as_deref(), Some("English"), "{header}");
    }
}

/// RFC 9110 (8.5.1): a language tag is case-insensitive.
#[test]
fn test_case_of_the_language() {
    assert_eq!(language("ES-es,en;q=0.9").as_deref(), Some("Spanish"));
}

/// As in p0f: English is not the preferred language of a client that asks for Filipino first.
#[test]
fn test_unknown_preferred_language_does_not_give_the_next_one() {
    assert_eq!(language("fil-PH,fil;q=0.9,en;q=0.8"), None);
    assert_eq!(language("*,en;q=0.5"), None);
    assert_eq!(language("en,fil;q=0.9,*;q=0.5").as_deref(), Some("English"));
}

/// RFC 9110 (5.6.1.2): empty elements of a list are ignored.
#[test]
fn test_empty_elements_are_ignored() {
    assert_eq!(language(", ,es;q=0.5,").as_deref(), Some("Spanish"));
}
