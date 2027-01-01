use super::common::IpPort;
#[cfg(feature = "p0f-request")]
use super::common::{Browser, MatchQuality};
use crate::http::Transport;
#[cfg(feature = "p0f-request")]
use crate::http::{HttpParams, UaOsAgreement};
use crate::observable::ObservableHttpRequest;
use std::fmt;
use std::fmt::Formatter;

/// The browser that matched, and how well.
#[cfg(feature = "p0f-request")]
#[derive(Debug)]
#[cfg_attr(feature = "json", derive(serde::Serialize))]
pub struct BrowserQualityMatched {
    /// The browser. `None` if no signature matched.
    pub browser: Option<Browser>,
    /// How well it matched.
    pub quality: MatchQuality,
}

/// A request. What comes from comparing its p0f fingerprint needs the feature `p0f-request`.
#[derive(Debug)]
#[cfg_attr(feature = "json", derive(serde::Serialize))]
pub struct HttpRequestOutput {
    /// The source IP address and port of the client making the request.
    pub source: IpPort,
    /// The destination IP address and port of the server receiving the request.
    pub destination: IpPort,
    /// How the request was read: as sent, or decrypted.
    pub transport: Transport,
    /// The preferred language indicated in the `Accept-Language` header, if present.
    pub lang: Option<String>,
    /// Notes about the matched signature: whether the host is lying about its
    /// software, whether it identified itself at all, and whether the match
    /// was a generic catch-all.
    #[cfg(feature = "p0f-request")]
    #[cfg_attr(docsrs, doc(cfg(feature = "p0f-request")))]
    #[cfg_attr(feature = "json", serde(serialize_with = "super::serialize_display"))]
    pub params: HttpParams,
    /// The browser with the highest quality that matches the HTTP request.
    #[cfg(feature = "p0f-request")]
    #[cfg_attr(docsrs, doc(cfg(feature = "p0f-request")))]
    pub browser_matched: BrowserQualityMatched,
    /// User-Agent OS vs the OS observed on the network (p0f `NAT_APP_UA`).
    #[cfg(feature = "p0f-request")]
    #[cfg_attr(docsrs, doc(cfg(feature = "p0f-request")))]
    pub ua_os: UaOsAgreement,
    /// What was read, with its fingerprints.
    #[cfg_attr(feature = "json", serde(flatten, serialize_with = "serialize_sig"))]
    pub sig: ObservableHttpRequest,
}

/// The text of each fingerprint: `sig` is the p0f one.
#[cfg(feature = "json")]
fn serialize_sig<S: serde::Serializer>(
    sig: &ObservableHttpRequest,
    s: S,
) -> Result<S::Ok, S::Error> {
    use serde::ser::SerializeMap;
    let mut map = s.serialize_map(None)?;
    #[cfg(feature = "p0f-request")]
    map.serialize_entry("sig", &sig.to_string())?;
    #[cfg(feature = "akamai")]
    map.serialize_entry("akamai", &sig.akamai.as_ref().map(ToString::to_string))?;
    map.end()
}

impl fmt::Display for HttpRequestOutput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "[HTTP Request] {}:{} → {}:{}",
            self.source.ip, self.source.port, self.destination.ip, self.destination.port,
        )?;
        if self.transport != Transport::Cleartext {
            writeln!(f, "Read:    {}", self.transport)?;
        }
        #[cfg(feature = "p0f-request")]
        {
            let browser = self.browser_matched.browser.as_ref();
            let browser = browser.map_or("???".to_string(), |browser| {
                if browser.name.is_empty() {
                    format!(
                        "{}:{}",
                        browser.family.as_deref().unwrap_or("???"),
                        browser.variant.as_deref().unwrap_or("???")
                    )
                } else {
                    browser.name.clone()
                }
            });
            writeln!(f, "Browser: {browser}")?;
        }
        writeln!(f, "Lang:    {}", self.lang.as_deref().unwrap_or("???"))?;
        #[cfg(feature = "p0f-request")]
        {
            writeln!(f, "Params:  {}", self.params)?;
            writeln!(f, "UA/OS:   {}", self.ua_os)?;
            writeln!(f, "Sig:     {}", self.sig)?;
        }
        #[cfg(feature = "akamai")]
        if let Some(akamai) = &self.sig.akamai {
            writeln!(f, "Akamai:  {akamai}")?;
        }
        Ok(())
    }
}
