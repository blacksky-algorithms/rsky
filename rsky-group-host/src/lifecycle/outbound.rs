//! Requests to URLs a caller can influence: handle domains, `did:web`
//! documents, and the servers DID documents name. HTTPS only, no
//! redirects, a short timeout, no private addresses, and bounded bodies.

use super::{ApiError, ApiResult};
use axum::http::StatusCode;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::Url;
use serde_json::Value;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

static ALLOW_LOCAL_HTTP: AtomicBool = AtomicBool::new(false);

pub fn set_allow_local_http(allow: bool) {
    ALLOW_LOCAL_HTTP.store(allow, Ordering::Relaxed);
}

fn local_http_allowed() -> bool {
    cfg!(test) || ALLOW_LOCAL_HTTP.load(Ordering::Relaxed)
}

pub const TIMEOUT: Duration = Duration::from_secs(10);
pub const JSON_AT_MOST: usize = 5 * 1024 * 1024;
pub const BLOB_AT_MOST: usize = 50 * 1024 * 1024;
pub const CAR_AT_MOST: usize = 256 * 1024 * 1024;

fn refused(message: impl Into<String>) -> ApiError {
    ApiError::bad("InvalidRequest", message)
}

pub fn upstream(e: impl std::fmt::Display) -> ApiError {
    ApiError::new(StatusCode::BAD_GATEWAY, "UpstreamFailure", e.to_string())
}

/// Whether `ip` is reachable on the public internet.
pub fn is_public(ip: IpAddr) -> bool {
    if local_http_allowed() && ip.is_loopback() {
        return true;
    }
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_multicast()
                || a == 0
                || (a == 100 && (64..128).contains(&b))
                || (a == 192 && b == 0)
                || a >= 240)
        }
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => is_public(IpAddr::V4(v4)),
            None => {
                let first = v6.segments()[0];
                !(v6.is_loopback()
                    || v6.is_unspecified()
                    || v6.is_multicast()
                    || (first & 0xfe00) == 0xfc00
                    || (first & 0xffc0) == 0xfe80
                    || first == 0x0064 && v6.segments()[1] == 0xff9b
                    || first == 0x2002)
            }
        },
    }
}

/// `url`, if it may be fetched: HTTPS (plain HTTP only in tests), and not
/// an address on a private network.
pub fn checked(url: &str) -> ApiResult<Url> {
    let url = Url::parse(url).map_err(|e| refused(format!("{url} is not a URL: {e}")))?;
    let secure = url.scheme() == "https" || (local_http_allowed() && url.scheme() == "http");
    if !secure {
        return Err(refused(format!("{url} is not https")));
    }
    let host = url
        .host_str()
        .ok_or_else(|| refused(format!("{url} names no host")))?;
    if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
        if !is_public(ip) {
            return Err(refused(format!("{url} is a private address")));
        }
    }
    Ok(url)
}

/// Resolves names, refusing any that lead to a private address.
struct PublicOnly;

#[cfg(test)]
pub(crate) static TEST_HOSTS: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<String, SocketAddr>>,
> = std::sync::LazyLock::new(Default::default);

impl Resolve for PublicOnly {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            #[cfg(test)]
            if let Some(addr) = TEST_HOSTS.lock().unwrap().get(&host) {
                return Ok(Box::new(std::iter::once(*addr)) as Addrs);
            }
            let found: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await?
                .filter(|a| is_public(a.ip()))
                .collect();
            if found.is_empty() {
                let e: Box<dyn std::error::Error + Send + Sync> =
                    format!("{host} resolves to no public address").into();
                return Err(e);
            }
            Ok(Box::new(found.into_iter()) as Addrs)
        })
    }
}

pub fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(TIMEOUT)
        .dns_resolver(Arc::new(PublicOnly))
        .build()
        .expect("a client with a resolver and no TLS options builds")
}

/// The response's body, refused past `at_most` bytes.
pub async fn body(mut res: reqwest::Response, at_most: usize) -> ApiResult<Vec<u8>> {
    if res.content_length().is_some_and(|n| n as usize > at_most) {
        return Err(upstream(format!("answer is over {at_most} bytes")));
    }
    let mut out = Vec::new();
    while let Some(chunk) = res.chunk().await.map_err(upstream)? {
        if out.len() + chunk.len() > at_most {
            return Err(upstream(format!("answer is over {at_most} bytes")));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

pub async fn json(res: reqwest::Response) -> ApiResult<Value> {
    let bytes = body(res, JSON_AT_MOST).await?;
    serde_json::from_slice(&bytes).map_err(upstream)
}

/// GETs `url` with `query`, refusing a failed answer.
pub async fn get(url: &str, query: &[(&str, &str)]) -> ApiResult<reqwest::Response> {
    let url = checked(url)?;
    let res = client()
        .get(url)
        .query(query)
        .send()
        .await
        .map_err(upstream)?;
    if !res.status().is_success() {
        return Err(upstream(format!("{} answered {}", res.url(), res.status())));
    }
    Ok(res)
}

#[cfg(test)]
pub(crate) fn serve_as(host: &str, addr: SocketAddr) {
    TEST_HOSTS.lock().unwrap().insert(host.to_string(), addr);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_addresses_are_refused() {
        for ip in [
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "0.0.0.0",
            "100.64.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "fc00::1",
            "fe80::1",
            "::ffff:10.0.0.1",
            "192.0.0.1",
            "64:ff9b::a00:1",
            "2002:a00:1::1",
        ] {
            assert!(!is_public(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["1.1.1.1", "2606:4700::1111", "127.0.0.1"] {
            assert!(is_public(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn urls_are_checked() {
        assert!(checked("https://example.com/x").is_ok());
        assert!(checked("http://127.0.0.1:9/x").is_ok());
        for bad in [
            "ftp://example.com",
            "not a url",
            "https://169.254.169.254/latest",
            "https://10.0.0.1/",
            "https://[fe80::1]/",
            "file:///etc/passwd",
        ] {
            assert!(checked(bad).is_err(), "{bad}");
        }
    }

    #[tokio::test]
    async fn redirects_are_not_followed_and_bodies_are_bounded() {
        use axum::routing::get as route;
        let app = axum::Router::new()
            .route(
                "/away",
                route(|| async { axum::response::Redirect::temporary("http://10.0.0.1/") }),
            )
            .route("/big", route(|| async { vec![b'x'; JSON_AT_MOST + 1] }))
            .route("/ok", route(|| async { "{\"a\":1}" }));
        let url = super::super::testkit::serve(app).await;
        assert_eq!(
            get(&format!("{url}/away"), &[]).await.unwrap_err().code,
            "UpstreamFailure"
        );
        let res = get(&format!("{url}/big"), &[]).await.unwrap();
        assert_eq!(json(res).await.unwrap_err().code, "UpstreamFailure");
        let res = get(&format!("{url}/ok"), &[]).await.unwrap();
        assert_eq!(json(res).await.unwrap()["a"], 1);
        assert!(get("https://10.0.0.1/", &[]).await.is_err());
        let unresolvable = get("https://nowhere.invalid/", &[]).await.unwrap_err();
        assert_eq!(unresolvable.code, "UpstreamFailure");
    }
}
