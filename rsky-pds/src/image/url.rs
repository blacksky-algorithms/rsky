//! Where the images an account's records name are served from.

use rsky_lexicon::com::atproto::repo::Blob;
use rsky_repo::types::Ids;

/// Fills a pattern's `%s` placeholders in order, as Node's `util.format` does for the
/// reference PDS. A placeholder with nothing to fill it is left as written.
fn format_pattern(pattern: &str, args: [&str; 3]) -> String {
    let mut args = args.into_iter();
    let mut parts = pattern.split("%s");
    let mut url = String::from(parts.next().unwrap_or_default());
    for part in parts {
        url.push_str(args.next().unwrap_or("%s"));
        url.push_str(part);
    }
    url
}

/// Builds an image's URL: on the AppView's CDN when it has a pattern, otherwise the blob as
/// this server serves it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImageUrlBuilder {
    pds_hostname: String,
    cdn_url_pattern: Option<String>,
}

impl ImageUrlBuilder {
    pub fn new(pds_hostname: String, cdn_url_pattern: Option<String>) -> Self {
        ImageUrlBuilder {
            pds_hostname,
            cdn_url_pattern,
        }
    }

    /// The URL of an image blob, when the blob names its content.
    pub fn build_for(&self, pattern: &str, did: &str, blob: &Blob) -> Option<String> {
        let cid = blob.cid_string()?;
        Some(self.build(pattern, did, &cid))
    }

    pub fn build(&self, pattern: &str, did: &str, cid: &str) -> String {
        match &self.cdn_url_pattern {
            Some(cdn_url_pattern) => format_pattern(cdn_url_pattern, [pattern, did, cid]),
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
        let cdn = images(Some("https://cdn.test/img/%s/plain/%s/%s@jpeg"));
        assert_eq!(
            cdn.build("avatar", "did:plc:alice", "bafkreicid"),
            "https://cdn.test/img/avatar/plain/did:plc:alice/bafkreicid@jpeg"
        );
        // A pattern takes only as many values as it has placeholders, and the other way round.
        let fixed = images(Some("https://cdn.test/one.jpeg"));
        assert_eq!(
            fixed.build("avatar", "did:plc:alice", "bafkreicid"),
            "https://cdn.test/one.jpeg"
        );
        assert_eq!(format_pattern("%s/%s/%s/%s", ["a", "b", "c"]), "a/b/c/%s");
    }

    #[test]
    fn a_blob_that_names_no_content_has_no_url() {
        let images = ImageUrlBuilder::new("pds.test".to_owned(), None);
        let mut blob = Blob {
            r#type: None,
            r#ref: None,
            cid: Some("bafkreilegacy".to_owned()),
            mime_type: "image/jpeg".to_owned(),
            size: None,
            original: None,
        };
        let url = images.build_for("avatar", "did:plc:alice", &blob);
        assert!(url.unwrap().ends_with("&cid=bafkreilegacy"));
        blob.cid = None;
        assert_eq!(images.build_for("avatar", "did:plc:alice", &blob), None);
    }
}
