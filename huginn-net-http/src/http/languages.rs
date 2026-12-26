use std::collections::HashMap;
use std::sync::LazyLock;

/// ISO 639-1 code to language name.
static LANGUAGES: LazyLock<HashMap<&str, &str>> = LazyLock::new(|| {
    HashMap::from([
        ("ro", "Romanian"),
        ("sw", "Swahili"),
        ("ne", "Nepali"),
        ("nl", "Dutch"),
        ("sn", "Shona"),
        ("ln", "Lingala"),
        ("en", "English"),
        ("ie", "Interlingue"),
        ("bg", "Bulgarian"),
        ("ha", "Hausa"),
        ("cs", "Czech"),
        ("ko", "Korean"),
        ("gv", "Manx"),
        ("vi", "Vietnamese"),
        ("mt", "Maltese"),
        ("bo", "Tibetan"),
        ("de", "German"),
        ("pa", "Panjabi"),
        ("lg", "Ganda"),
        ("tk", "Turkmen"),
        ("gl", "Galician"),
        ("yo", "Yoruba"),
        ("sc", "Sardinian"),
        ("or", "Oriya"),
        ("fr", "French"),
        ("ae", "Avestan"),
        ("am", "Amharic"),
        ("mh", "Marshallese"),
        ("hr", "Croatian"),
        ("sg", "Sango"),
        ("ps", "Pushto"),
        ("to", "Tonga"),
        ("kj", "Kuanyama"),
        ("kv", "Komi"),
        ("li", "Limburgan"),
        ("ng", "Ndonga"),
        ("lu", "Luba-Katanga"),
        ("nn", "Norwegian Nynorsk"),
        ("es", "Spanish"),
        ("gn", "Guarani"),
        ("pl", "Polish"),
        ("om", "Oromo"),
        ("lb", "Luxembourgish"),
        ("se", "Northern Sami"),
        ("ab", "Abkhazian"),
        ("ar", "Arabic"),
        ("az", "Azerbaijani"),
        ("si", "Sinhala"),
        ("ba", "Bashkir"),
        ("sr", "Serbian"),
        ("vo", "Volapuk"),
        ("kl", "Kalaallisut"),
        ("th", "Thai"),
        ("cu", "Church Slavic"),
        ("ja", "Japanese"),
        ("fy", "Western Frisian"),
        ("ch", "Chamorro"),
        ("hy", "Armenian"),
        ("ht", "Haitian"),
        ("fo", "Faroese"),
        ("fj", "Fijian"),
        ("gd", "Scottish Gaelic"),
        ("ig", "Igbo"),
        ("is", "Icelandic"),
        ("bi", "Bislama"),
        ("za", "Zhuang"),
        ("eu", "Basque"),
        ("id", "Indonesian"),
        ("ks", "Kashmiri"),
        ("cr", "Cree"),
        ("ga", "Irish"),
        ("gu", "Gujarati"),
        ("st", "Southern Sotho"),
        ("ur", "Urdu"),
        ("ce", "Chechen"),
        ("kg", "Kongo"),
        ("he", "Hebrew"),
        ("dv", "Dhivehi"),
        ("ru", "Russian"),
        ("ts", "Tsonga"),
        ("bn", "Bengali"),
        ("sv", "Swedish"),
        ("ug", "Uighur"),
        ("bs", "Bosnian"),
        ("wa", "Walloon"),
        ("ho", "Hiri Motu"),
        ("ii", "Sichuan Yi"),
        ("sk", "Slovak"),
        ("nb", "Norwegian Bokmal"),
        ("co", "Corsican"),
        ("lt", "Lithuanian"),
        ("ms", "Malay"),
        ("da", "Danish"),
        ("ny", "Nyanja"),
        ("ik", "Inupiaq"),
        ("iu", "Inuktitut"),
        ("sd", "Sindhi"),
        ("rw", "Kinyarwanda"),
        ("ki", "Kikuyu"),
        ("uk", "Ukrainian"),
        ("la", "Latin"),
        ("nr", "South Ndebele"),
        ("oc", "Occitan"),
        ("ml", "Malayalam"),
        ("ku", "Kurdish"),
        ("rn", "Rundi"),
        ("kn", "Kannada"),
        ("ta", "Tamil"),
        ("pi", "Pali"),
        ("sm", "Samoan"),
        ("tw", "Twi"),
        ("nd", "North Ndebele"),
        ("oj", "Ojibwa"),
        ("tl", "Tagalog"),
        ("aa", "Afar"),
        ("ay", "Aymara"),
        ("te", "Telugu"),
        ("eo", "Esperanto"),
        ("ia", "Interlingua"),
        ("xh", "Xhosa"),
        ("jv", "Javanese"),
        ("ty", "Tahitian"),
        ("os", "Ossetian"),
        ("et", "Estonian"),
        ("cy", "Welsh"),
        ("so", "Somali"),
        ("sq", "Albanian"),
        ("pt", "Portuguese"),
        ("tn", "Tswana"),
        ("zu", "Zulu"),
        ("bh", "Bihari"),
        ("mn", "Mongolian"),
        ("uz", "Uzbek"),
        ("lo", "Lao"),
        ("ee", "Ewe"),
        ("mg", "Malagasy"),
        ("lv", "Latvian"),
        ("fi", "Finnish"),
        ("af", "Afrikaans"),
        ("an", "Aragonese"),
        ("av", "Avaric"),
        ("hi", "Hindi"),
        ("ff", "Fulah"),
        ("nv", "Navajo"),
        ("fa", "Persian"),
        ("yi", "Yiddish"),
        ("kw", "Cornish"),
        ("tg", "Tajik"),
        ("be", "Belarusian"),
        ("na", "Nauru"),
        ("qu", "Quechua"),
        ("sh", "Serbo-Croatian"),
        ("dz", "Dzongkha"),
        ("kk", "Kazakh"),
        ("cv", "Chuvash"),
        ("kr", "Kanuri"),
        ("br", "Breton"),
        ("bm", "Bambara"),
        ("ss", "Swati"),
        ("tr", "Turkish"),
        ("mi", "Maori"),
        ("no", "Norwegian"),
        ("ak", "Akan"),
        ("as", "Assamese"),
        ("it", "Italian"),
        ("ca", "Catalan"),
        ("km", "Central Khmer"),
        ("mk", "Macedonian"),
        ("tt", "Tatar"),
        ("rm", "Romansh"),
        ("io", "Ido"),
        ("sl", "Slovenian"),
        ("hz", "Herero"),
        ("ka", "Georgian"),
        ("ky", "Kirghiz"),
        ("ve", "Venda"),
        ("el", "Modern Greek"),
        ("sa", "Sanskrit"),
        ("wo", "Wolof"),
        ("mr", "Marathi"),
        ("zh", "Chinese"),
        ("su", "Sundanese"),
        ("my", "Burmese"),
        ("hu", "Hungarian"),
        ("ti", "Tigrinya"),
    ])
});

/// The language with the highest weight of an `Accept-Language` header, the first one if several have
/// it. `None` if that language is not a known one: the next one is not the preferred language.
///
/// A language that the client does not accept (`q=0`), or whose weight is not a number from 0 to 1, is
/// left out (RFC 9110, 12.4.2 and 12.5.4).
pub fn get_highest_quality_language(accept_language: String) -> Option<String> {
    let mut preferred: Option<(f32, &str)> = None;
    for part in accept_language.split(',') {
        let (range, weight) = match part.split_once(';') {
            Some((range, weight)) => (range.trim(), parse_weight(weight)),
            // "If no "q" parameter is present, the default weight is 1."
            None => (part.trim(), Some(1.0)),
        };
        let Some(weight) = weight.filter(|weight| *weight > 0.0) else {
            continue;
        };
        // Empty elements of a list are ignored (RFC 9110, 5.6.1.2).
        if !range.is_empty() && preferred.is_none_or(|(highest, _)| weight > highest) {
            preferred = Some((weight, range));
        }
    }
    let (_, range) = preferred?;
    let language = range
        .split_once('-')
        .map_or(range, |(language, _)| language);
    LANGUAGES
        .get(language.to_ascii_lowercase().as_str())
        .map(|name| name.to_string())
}

/// Reads the `q=0.5` after the `;`. There can be spaces around the `;`, and the `q` can be upper case.
fn parse_weight(weight: &str) -> Option<f32> {
    let (name, value) = weight.trim().split_once('=')?;
    if !name.eq_ignore_ascii_case("q") {
        return None;
    }
    value
        .parse()
        .ok()
        .filter(|weight| (0.0..=1.0).contains(weight))
}
