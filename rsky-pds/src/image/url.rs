//! Where the images an account's records name are served from.

use crate::read_after_write::util::nodejs_format;
use rsky_lexicon::com::atproto::repo::Blob;
use rsky_repo::types::Ids;

/// The CID a blob names: its `ref`, or `cid` on one written before blob refs existed.
pub fn blob_cid(blob: &Blob) -> Option<String> {
    let cid = blob.r#ref.map(|cid| cid.to_string());
    cid.or_else(|| blob.cid.clone())
}

/// Builds an image's URL: on the AppView's CDN when it has a pattern, otherwise the blob as
/// this server serves it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImageUrlBuilder {
    pds_hostname: String,
    cdn_url_pattern: Option<String>,
}

impl ImageUrlBuilder {
    /// The pattern takes `%s` for the image kind, the DID and the CID, as the reference PDS
    /// reads it. One written with the `{}` this server read before is still understood.
    pub fn new(pds_hostname: String, cdn_url_pattern: Option<String>) -> Self {
        let cdn_url_pattern = cdn_url_pattern.map(|pattern| {
            if pattern.contains("%s") || !pattern.contains("{}") {
                return pattern;
            }
            tracing::warn!("the CDN URL pattern uses {{}} placeholders; write them as %s");
            pattern.replace("{}", "%s")
        });
        ImageUrlBuilder {
            pds_hostname,
            cdn_url_pattern,
        }
    }

    /// The URL of an image blob, when the blob names its content.
    pub fn build_for(&self, pattern: &str, did: &str, blob: &Blob) -> Option<String> {
        blob_cid(blob).map(|cid| self.build(pattern, did, &cid))
    }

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
        let images = |pattern: Option<&str>| {
            ImageUrlBuilder::new("pds.test".to_owned(), pattern.map(str::to_owned))
        };
        assert_eq!(
            images(None).build("avatar", "did:plc:alice", "bafkreicid"),
            "https://pds.test/xrpc/com.atproto.sync.getBlob?did=did:plc:alice&cid=bafkreicid"
        );
        // The reference's placeholders, the ones this server read before, and a fixed address.
        for pattern in [
            "https://cdn.test/img/%s/plain/%s/%s@jpeg",
            "https://cdn.test/img/{}/plain/{}/{}@jpeg",
        ] {
            assert_eq!(
                images(Some(pattern)).build("avatar", "did:plc:alice", "bafkreicid"),
                "https://cdn.test/img/avatar/plain/did:plc:alice/bafkreicid@jpeg"
            );
        }
        assert_eq!(nodejs_format("%s/%s", &[&"only"]), "only/%s");
        let fixed = images(Some("https://cdn.test/one.jpeg"));

        // A blob is named by its ref, or by the cid one from before blob refs carries.
        let cid = "bafkreibjfgx2gprinfvicegelk5kosd6y2frmqpqzwqkg7usac74l3t2v4";
        let mut blob = Blob {
            r#type: None,
            r#ref: None,
            cid: Some("bafkreilegacy".to_owned()),
            mime_type: "image/jpeg".to_owned(),
            size: None,
            original: None,
        };
        assert_eq!(blob_cid(&blob).as_deref(), Some("bafkreilegacy"));
        assert_eq!(
            fixed.build_for("avatar", "did:plc:alice", &blob).as_deref(),
            Some("https://cdn.test/one.jpeg")
        );
        blob.r#ref = Some(cid.parse().unwrap());
        assert_eq!(blob_cid(&blob).as_deref(), Some(cid));
        (blob.r#ref, blob.cid) = (None, None);
        assert_eq!(fixed.build_for("avatar", "did:plc:alice", &blob), None);
        assert_eq!(
            fixed.build("avatar", "did:plc:alice", "bafkreicid"),
            "https://cdn.test/one.jpeg"
        );
    }
}
