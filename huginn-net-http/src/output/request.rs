use super::common::{Browser, IpPort, MatchQuality};
use crate::http::{HttpParams, UaOsAgreement};
use crate::observable::ObservableHttpRequest;
use std::fmt;
use std::fmt::Formatter;

/// The browser that matched, and how well.
#[derive(Debug)]
#[cfg_attr(feature = "json", derive(serde::Serialize))]
pub struct BrowserQualityMatched {
    /// The browser. `None` if no signature matched.
    pub browser: Option<Browser>,
    /// How well it matched.
    pub quality: MatchQuality,
}

/// Holds information derived from analyzing HTTP request headers.
#[derive(Debug)]
#[cfg_attr(feature = "json", derive(serde::Serialize))]
pub struct HttpRequestOutput {
    /// The source IP address and port of the client making the request.
    pub source: IpPort,
    /// The destination IP address and port of the server receiving the request.
    pub destination: IpPort,
    /// The preferred language indicated in the `Accept-Language` header, if present.
    pub lang: Option<String>,
    /// Notes about the matched signature: whether the host is lying about its
    /// software, whether it identified itself at all, and whether the match
    /// was a generic catch-all.
    #[cfg_attr(feature = "json", serde(serialize_with = "super::serialize_display"))]
    pub params: HttpParams,
    /// The browser with the highest quality that matches the HTTP request.
    pub browser_matched: BrowserQualityMatched,
    /// User-Agent OS vs the OS observed on the network (p0f `NAT_APP_UA`).
    pub ua_os: UaOsAgreement,
    /// The raw signature representing the HTTP headers and their order.
    #[cfg_attr(feature = "json", serde(flatten, serialize_with = "serialize_sig"))]
    pub sig: ObservableHttpRequest,
}

/// `sig` as text, and `akamai` next to it.
#[cfg(feature = "json")]
fn serialize_sig<S: serde::Serializer>(
    sig: &ObservableHttpRequest,
    s: S,
) -> Result<S::Ok, S::Error> {
    use serde::ser::SerializeMap;
    let mut map = s.serialize_map(None)?;
    map.serialize_entry("sig", &sig.to_string())?;
    #[cfg(feature = "akamai")]
    map.serialize_entry("akamai", &sig.akamai.as_ref().map(ToString::to_string))?;
    map.end()
}

impl fmt::Display for HttpRequestOutput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[HTTP Request] {}:{} → {}:{}\n\
              Browser: {}\n\
              Lang:    {}\n\
              Params:  {}\n\
              UA/OS:   {}\n\
              Sig:     {}\n",
            self.source.ip,
            self.source.port,
            self.destination.ip,
            self.destination.port,
            self.browser_matched
                .browser
                .as_ref()
                .map_or("???".to_string(), |browser| {
                    if !browser.name.is_empty() {
                        browser.name.clone()
                    } else {
                        format!(
                            "{}:{}",
                            browser.family.as_deref().unwrap_or("???"),
                            browser.variant.as_deref().unwrap_or("???")
                        )
                    }
                }),
            self.lang.as_deref().unwrap_or("???"),
            self.params,
            self.ua_os,
            self.sig,
        )?;
        #[cfg(feature = "akamai")]
        if let Some(akamai) = &self.sig.akamai {
            writeln!(f, "Akamai:  {akamai}")?;
        }
        Ok(())
    }
}
