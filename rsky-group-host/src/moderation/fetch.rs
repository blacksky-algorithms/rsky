//! Fetching what a moderator reviews from the network, where every URL
//! past the PLC directory comes from someone else's DID document: HTTPS
//! only, to public addresses only, pinned to the address checked, with no
//! redirects, a deadline, and a size cap.

use crate::members::{ApiError, ApiResult};
use reqwest::redirect::Policy;
use reqwest::Url;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

pub const TIMEOUT: Duration = Duration::from_secs(10);
/// The most a DID document or record may be.
pub const MAX_DOCUMENT_BYTES: usize = 1 << 20;
/// The most a blob may be.
pub const MAX_BLOB_BYTES: usize = 64 << 20;

/// Where fetches may go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reach {
    /// HTTPS to public addresses.
    Public,
    /// Also plain HTTP to loopback, for tests against local servers.
    Loopback,
}

/// What fetches may reach in this build.
pub fn reach() -> Reach {
    if cfg!(test) {
        Reach::Loopback
    } else {
        Reach::Public
    }
}

fn refused(why: impl std::fmt::Display) -> ApiError {
    ApiError::bad("NotFound", format!("not fetched: {why}"))
}

/// Whether `ip` is an address anyone on the internet could reach.
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => public_v4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => public_v4(v4),
            None => public_v6(v6),
        },
    }
}

fn public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_multicast()
        || a == 0
        || (a == 100 && (64..128).contains(&b))
        || (a == 192 && b == 0)
        || (a == 198 && (18..20).contains(&b))
        || a >= 240)
}

fn public_v6(ip: Ipv6Addr) -> bool {
    let first = ip.segments()[0];
    !(ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (first & 0xfe00) == 0xfc00
        || (first & 0xffc0) == 0xfe80
        || first == 0x2001 && ip.segments()[1] == 0x0db8
        || first == 0x0064
        || first == 0x2002)
}

/// `url`, if fetches may go there: HTTPS (or, reaching loopback, HTTP)
/// with a host and no credentials.
pub fn check_url(url: &str, reach: Reach) -> ApiResult<Url> {
    let url = Url::parse(url).map_err(refused)?;
    let scheme_ok = url.scheme() == "https" || (reach == Reach::Loopback && url.scheme() == "http");
    if !scheme_ok
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err(refused(format!("{url} is not an https URL")));
    }
    Ok(url)
}

/// Whether fetches may connect to `addr`.
pub fn reachable(addr: IpAddr, reach: Reach) -> bool {
    is_public(addr) || (reach == Reach::Loopback && addr.is_loopback())
}

/// The address `url`'s host resolves to, if every address it resolves to
/// may be reached.
async fn resolve(url: &Url, reach: Reach) -> ApiResult<SocketAddr> {
    let host = url.host_str().unwrap_or_default();
    let port = url.port_or_known_default().unwrap_or(443);
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(refused)?
        .collect();
    match addrs.iter().all(|a| reachable(a.ip(), reach)) {
        true => addrs.first().copied().ok_or_else(|| refused("no address")),
        false => Err(refused(format!("{host} is not a public address"))),
    }
}

/// The body of a `GET` of `url` and its content type, refused unless
/// [`check_url`] and [`reachable`] allow it, the answer succeeds, and the
/// body is at most `max_bytes`.
pub async fn get(
    url: &str,
    max_bytes: usize,
    reach: Reach,
) -> ApiResult<(Option<String>, Vec<u8>)> {
    let url = check_url(url, reach)?;
    let addr = resolve(&url, reach).await?;
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(Policy::none())
        .timeout(TIMEOUT)
        .resolve(url.host_str().unwrap_or_default(), addr)
        .build()
        .map_err(refused)?;
    let mut res = client.get(url.clone()).send().await.map_err(refused)?;
    if !res.status().is_success() {
        return Err(refused(format!("{url} answered {}", res.status())));
    }
    if res.content_length().is_some_and(|n| n > max_bytes as u64) {
        return Err(refused("too large"));
    }
    let content_type = res
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(String::from);
    let mut body = Vec::new();
    while let Some(chunk) = res.chunk().await.map_err(refused)? {
        if body.len() + chunk.len() > max_bytes {
            return Err(refused("too large"));
        }
        body.extend_from_slice(&chunk);
    }
    Ok((content_type, body))
}

/// A JSON document at `url`.
pub async fn get_json(url: &str, reach: Reach) -> ApiResult<serde_json::Value> {
    let (_, body) = get(url, MAX_DOCUMENT_BYTES, reach).await?;
    serde_json::from_slice(&body).map_err(refused)
}

/// The media types a blob is served as; anything else is served as bytes.
const SAFE_MEDIA: [&str; 14] = [
    "image/png",
    "image/jpeg",
    "image/gif",
    "image/webp",
    "image/avif",
    "image/heic",
    "video/mp4",
    "video/webm",
    "video/quicktime",
    "audio/mpeg",
    "audio/mp4",
    "audio/ogg",
    "audio/wav",
    "audio/webm",
];

/// The type a blob is served as: `claimed`'s media type if it is one of
/// [`SAFE_MEDIA`], else `application/octet-stream`.
pub fn safe_media_type(claimed: Option<&str>) -> &'static str {
    let essence = claimed
        .and_then(|c| c.split(';').next())
        .map(|c| c.trim().to_ascii_lowercase());
    SAFE_MEDIA
        .iter()
        .find(|m| essence.as_deref() == Some(**m))
        .copied()
        .unwrap_or("application/octet-stream")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_public_addresses_are_reachable() {
        for private in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "::",
            "fe80::1",
            "fd00::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "2001:db8::1",
            "64:ff9b::a00:1",
            "2002:a00:1::1",
        ] {
            let ip: IpAddr = private.parse().unwrap();
            assert!(!is_public(ip), "{private}");
            assert!(!reachable(ip, Reach::Public), "{private}");
        }
        for public in ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"] {
            assert!(is_public(public.parse().unwrap()), "{public}");
        }
        assert!(reachable("127.0.0.1".parse().unwrap(), Reach::Loopback));
        assert!(!reachable("10.0.0.1".parse().unwrap(), Reach::Loopback));
    }

    #[test]
    fn only_https_urls_pass() {
        assert!(check_url("https://pds.example/xrpc", Reach::Public).is_ok());
        for bad in [
            "http://pds.example/",
            "file:///etc/passwd",
            "gopher://x/",
            "https://user:pw@pds.example/",
            "not a url",
        ] {
            assert_eq!(
                check_url(bad, Reach::Public).unwrap_err().error,
                "NotFound",
                "{bad}"
            );
        }
        assert!(check_url("http://127.0.0.1:1/", Reach::Loopback).is_ok());
    }

    #[tokio::test]
    async fn strict_fetches_refuse_private_targets() {
        for url in [
            "https://127.0.0.1/",
            "https://169.254.169.254/latest/meta-data",
            "https://[::1]/",
            "https://localhost/",
            "http://8.8.8.8/",
        ] {
            assert!(get(url, 10, Reach::Public).await.is_err(), "{url}");
        }
    }

    #[test]
    fn media_types_are_restricted() {
        assert_eq!(safe_media_type(Some("image/png")), "image/png");
        assert_eq!(safe_media_type(Some("IMAGE/JPEG; charset=x")), "image/jpeg");
        for bad in [
            Some("text/html"),
            Some("image/svg+xml"),
            Some("application/javascript"),
            None,
        ] {
            assert_eq!(safe_media_type(bad), "application/octet-stream");
        }
        assert_eq!(reach(), Reach::Loopback);
    }
}
