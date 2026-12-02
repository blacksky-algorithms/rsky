//! Requests to servers named by callers: HTTPS only, public addresses only,
//! no redirects, bounded time and body size.

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::{StatusCode, Url};
use serde_json::Value;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

pub const TIMEOUT: Duration = Duration::from_secs(10);
pub const MAX_BODY_BYTES: usize = 1 << 20;

/// An answer to an outbound POST.
#[derive(Debug, Clone, PartialEq)]
pub struct Answer {
    pub status: StatusCode,
    pub dpop_nonce: Option<String>,
    pub body: Value,
}

#[derive(Clone)]
pub struct Outbound {
    client: reqwest::Client,
    allow_private: bool,
}

fn builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(TIMEOUT)
        .connect_timeout(TIMEOUT)
}

impl Outbound {
    /// Refuses non-HTTPS URLs and any address that is not publicly routable.
    pub fn guarded() -> Self {
        static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
        let client = CLIENT.get_or_init(|| {
            builder()
                .dns_resolver(Arc::new(PublicResolver))
                .build()
                .expect("a valid HTTP client configuration")
        });
        Self {
            client: client.clone(),
            allow_private: false,
        }
    }

    /// Also reaches plain-HTTP servers on private and loopback addresses,
    /// for local test servers.
    #[cfg(test)]
    pub fn loopback() -> Self {
        Self {
            client: builder()
                .build()
                .expect("a valid HTTP client configuration"),
            allow_private: true,
        }
    }

    pub fn check_url(&self, url: &str) -> Result<Url, String> {
        let parsed = Url::parse(url).map_err(|e| format!("{url} is not a URL: {e}"))?;
        if self.allow_private {
            return match parsed.scheme() {
                "https" | "http" => Ok(parsed),
                other => Err(format!("{url}: scheme {other} is not allowed")),
            };
        }
        if parsed.scheme() != "https" {
            return Err(format!("{url}: only https is allowed"));
        }
        let host = parsed.host_str().unwrap_or_default();
        let literal = host.trim_start_matches('[').trim_end_matches(']');
        match literal.parse::<IpAddr>() {
            _ if host.is_empty() => Err(format!("{url}: no host")),
            Ok(ip) if !is_public(ip) => Err(format!("{url}: host is not a public address")),
            _ => Ok(parsed),
        }
    }

    pub async fn get_json(&self, url: &str) -> Result<Value, String> {
        let url = self.check_url(url)?;
        let response = self
            .client
            .get(url.clone())
            .send()
            .await
            .map_err(|e| format!("fetching {url}: {e}"))?;
        if !response.status().is_success() {
            return Err(format!("{url} answered {}", response.status()));
        }
        let body = read_capped(response).await?;
        serde_json::from_slice(&body).map_err(|e| format!("reading {url}: {e}"))
    }

    pub async fn post_form(
        &self,
        url: &str,
        dpop: &str,
        form: &[(&str, &str)],
    ) -> Result<Answer, String> {
        let url = self.check_url(url)?;
        let response = self
            .client
            .post(url.clone())
            .header("DPoP", dpop)
            .form(form)
            .send()
            .await
            .map_err(|e| format!("posting to {url}: {e}"))?;
        let status = response.status();
        let dpop_nonce = response
            .headers()
            .get("dpop-nonce")
            .and_then(|v| v.to_str().ok())
            .map(String::from);
        let body = read_capped(response).await?;
        Ok(Answer {
            status,
            dpop_nonce,
            body: serde_json::from_slice(&body).unwrap_or(Value::Null),
        })
    }
}

async fn read_capped(mut response: reqwest::Response) -> Result<Vec<u8>, String> {
    let too_large = || format!("response exceeds {MAX_BODY_BYTES} bytes");
    if response
        .content_length()
        .is_some_and(|len| len > MAX_BODY_BYTES as u64)
    {
        return Err(too_large());
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| e.to_string())? {
        if body.len() + chunk.len() > MAX_BODY_BYTES {
            return Err(too_large());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Whether `ip` is a publicly routable unicast address.
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => is_public_v4(v4),
            None => is_public_v6(v6),
        },
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_multicast()
        || a == 0
        || (a == 100 && (64..128).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 198 && (18..20).contains(&b))
        || a >= 240)
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    let first = ip.segments()[0];
    !(ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || (first & 0xfe00) == 0xfc00
        || (first & 0xffc0) == 0xfe80
        || first == 0x2001 && ip.segments()[1] == 0x0db8
        || first == 0x0064 && ip.segments()[1] == 0xff9b
        || first == 0x2002)
}

/// Resolves names, keeping only public addresses.
struct PublicResolver;

impl Resolve for PublicResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            let found: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await?
                .filter(|addr| is_public(addr.ip()))
                .collect();
            if found.is_empty() {
                return Err(format!("{host} has no public address").into());
            }
            let addrs: Addrs = Box::new(found.into_iter());
            Ok(addrs)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::header;
    use axum::response::IntoResponse;
    use axum::routing::{get, post};

    #[test]
    fn only_public_addresses_pass() {
        for private in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "255.255.255.255",
            "224.0.0.1",
            "198.18.0.1",
            "240.0.0.1",
            "::1",
            "::",
            "fc00::1",
            "fd12::1",
            "fe80::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "2001:db8::1",
            "64:ff9b::a00:1",
            "2002:a00:1::1",
        ] {
            assert!(!is_public(private.parse().unwrap()), "{private}");
        }
        for public in ["1.1.1.1", "8.8.8.8", "2606:4700::1111", "::ffff:1.1.1.1"] {
            assert!(is_public(public.parse().unwrap()), "{public}");
        }
    }

    #[test]
    fn guarded_urls_must_be_https_and_public() {
        let guarded = Outbound::guarded();
        guarded.check_url("https://pds.example.com/x").unwrap();
        guarded.check_url("https://1.1.1.1/x").unwrap();
        for bad in [
            "http://pds.example.com/x",
            "https://127.0.0.1/x",
            "https://10.0.0.1/x",
            "https://169.254.169.254/latest",
            "https://[::1]/x",
            "https://[fd00::1]/x",
            "file:///etc/passwd",
            "not a url",
        ] {
            assert!(guarded.check_url(bad).is_err(), "{bad}");
        }
        let loopback = Outbound::loopback();
        loopback.check_url("http://127.0.0.1:9/x").unwrap();
        assert!(loopback.check_url("ftp://127.0.0.1/x").is_err());
    }

    #[tokio::test]
    async fn guarded_resolution_refuses_private_names() {
        let refused = PublicResolver
            .resolve("localhost".parse::<Name>().unwrap())
            .await;
        assert!(refused.is_err());
    }

    async fn serve(app: axum::Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        base
    }

    #[tokio::test]
    async fn redirects_are_not_followed_and_bodies_are_capped() {
        let base = serve(
            axum::Router::new()
                .route(
                    "/moved",
                    get(|| async {
                        (
                            StatusCode::FOUND,
                            [(header::LOCATION, "http://169.254.169.254/")],
                        )
                            .into_response()
                    }),
                )
                .route("/huge", get(|| async { "x".repeat(MAX_BODY_BYTES + 1) }))
                .route(
                    "/ok",
                    get(|| async { axum::Json(serde_json::json!({"a": 1})) }),
                )
                .route(
                    "/form",
                    post(|| async {
                        (
                            StatusCode::BAD_REQUEST,
                            [("dpop-nonce", "n1")],
                            axum::Json(serde_json::json!({"error": "use_dpop_nonce"})),
                        )
                    }),
                ),
        )
        .await;
        let out = Outbound::loopback();
        assert_eq!(
            out.get_json(&format!("{base}/moved")).await.unwrap_err(),
            format!("{base}/moved answered 302 Found")
        );
        assert!(out
            .get_json(&format!("{base}/huge"))
            .await
            .unwrap_err()
            .contains("exceeds"));
        assert_eq!(
            out.get_json(&format!("{base}/ok")).await.unwrap(),
            serde_json::json!({"a": 1})
        );
        let answer = out
            .post_form(&format!("{base}/form"), "proof", &[("a", "b")])
            .await
            .unwrap();
        assert_eq!(answer.status, StatusCode::BAD_REQUEST);
        assert_eq!(answer.dpop_nonce.as_deref(), Some("n1"));
        assert_eq!(answer.body["error"], "use_dpop_nonce");
        assert!(Outbound::guarded()
            .get_json(&format!("{base}/ok"))
            .await
            .is_err());
        assert!(out.get_json("http://127.0.0.1:1/x").await.is_err());
    }
}
