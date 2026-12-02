//! Where the images an account's records name are served from.

use crate::read_after_write::util::nodejs_format;
use rsky_repo::types::Ids;

/// Builds an image's URL: on the AppView's CDN when it has a pattern, otherwise the blob as
/// this server serves it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImageUrlBuilder {
    pub pds_hostname: String,
    pub cdn_url_pattern: Option<String>,
}

impl ImageUrlBuilder {
    pub fn build(&self, pattern: &str, did: &str, cid: &str) -> String {
        match &self.cdn_url_pattern {
            Some(cdn_url_pattern) => nodejs_format(cdn_url_pattern, &[&pattern, &did, &cid]),
            None => format!(
                "https://{}/xrpc/{}?did={did}&cid={cid}",
                self.pds_hostname,
                Ids::ComAtprotoSyncGetBlob.as_str()
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_image_is_served_from_the_cdn_when_one_is_configured() {
        let mut images = ImageUrlBuilder {
            pds_hostname: "pds.test".to_owned(),
            cdn_url_pattern: None,
        };
        assert_eq!(
            images.build("avatar", "did:plc:alice", "bafkreicid"),
            "https://pds.test/xrpc/com.atproto.sync.getBlob?did=did:plc:alice&cid=bafkreicid"
        );
        images.cdn_url_pattern = Some("https://cdn.test/img/%s/plain/%s/%s@jpeg".to_owned());
        assert_eq!(
            images.build("avatar", "did:plc:alice", "bafkreicid"),
            "https://cdn.test/img/avatar/plain/did:plc:alice/bafkreicid@jpeg"
        );
    }
}
