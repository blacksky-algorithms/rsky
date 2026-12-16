use anyhow::{bail, Result};
use lexicon_cid::Cid;

/// The longest a CID string is in atproto. Some bases take time in the square
/// of their length to decode, so a longer string is refused unread.
const MAX_CID_LENGTH: usize = 256;

pub(crate) fn parse_cid(cid: &str) -> Result<Cid> {
    if cid.len() > MAX_CID_LENGTH {
        bail!("CID is too long: {} characters", cid.len());
    }
    Ok(Cid::try_from(cid)?)
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct CidLinkRef {
    #[serde(rename = "$link")]
    pub link: String,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct TypedJsonBlobRef {
    #[serde(rename = "$type")]
    pub r#type: String, // `blob`
    pub r#ref: CidLinkRef,
    #[serde(rename = "mimeType")]
    pub mime_type: String,
    pub size: i64,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct UntypedJsonBlobRef {
    pub cid: String,
    #[serde(rename = "mimeType")]
    pub mime_type: String,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(untagged)]
pub enum JsonBlobRef {
    Typed(TypedJsonBlobRef),
    Untyped(UntypedJsonBlobRef),
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(transparent)]
pub struct BlobRef {
    pub original: JsonBlobRef,
}

impl BlobRef {
    pub fn new(r#ref: Cid, mime_type: String, size: i64, original: Option<JsonBlobRef>) -> BlobRef {
        if let Some(o) = original {
            BlobRef { original: o }
        } else {
            let o = JsonBlobRef::Typed(TypedJsonBlobRef {
                r#type: "blob".to_owned(),
                r#ref: CidLinkRef {
                    link: r#ref.to_string(),
                },
                mime_type,
                size,
            });
            BlobRef { original: o }
        }
    }

    pub fn get_cid(&self) -> Result<Cid> {
        match &self.original {
            JsonBlobRef::Typed(typed) => parse_cid(&typed.r#ref.link),
            JsonBlobRef::Untyped(untyped) => parse_cid(&untyped.cid),
        }
    }

    pub fn get_mime_type(&self) -> &String {
        match &self.original {
            JsonBlobRef::Typed(typed) => &typed.mime_type,
            JsonBlobRef::Untyped(untyped) => &untyped.mime_type,
        }
    }

    pub fn get_size(&self) -> Option<i64> {
        match &self.original {
            JsonBlobRef::Typed(typed) => Some(typed.size),
            JsonBlobRef::Untyped(_) => None,
        }
    }

    pub fn from_json_ref(json: JsonBlobRef) -> Result<BlobRef> {
        match json {
            JsonBlobRef::Typed(j) => Ok(BlobRef::new(
                parse_cid(&j.r#ref.link)?,
                j.mime_type,
                j.size,
                None,
            )),
            JsonBlobRef::Untyped(ref j) => Ok(BlobRef::new(
                parse_cid(&j.cid)?,
                j.mime_type.clone(),
                -1,
                Some(json),
            )),
        }
    }

    pub fn ipld(&self) -> TypedJsonBlobRef {
        if let JsonBlobRef::Typed(j) = &self.original {
            TypedJsonBlobRef {
                r#type: "blob".to_owned(),
                r#ref: j.r#ref.clone(),
                mime_type: j.mime_type.clone(),
                size: j.size,
            }
        } else {
            panic!("Not a TypedJsonBlobRef")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CID: &str = "bafkreibjfgx2gprinfvicegelk5kosd6y2frmqpqzwqkg7usac74l3t2v4";

    fn typed(link: &str) -> JsonBlobRef {
        serde_json::from_value(serde_json::json!({
            "$type": "blob", "ref": {"$link": link}, "mimeType": "image/png", "size": 4
        }))
        .unwrap()
    }

    fn untyped(cid: &str) -> JsonBlobRef {
        serde_json::from_value(serde_json::json!({"cid": cid, "mimeType": "image/png"})).unwrap()
    }

    #[test]
    fn a_blob_names_its_cid_in_either_form() {
        for json in [typed(CID), untyped(CID)] {
            let blob = BlobRef::from_json_ref(json.clone()).unwrap();
            assert_eq!(blob.original, json);
            assert_eq!(blob.get_cid().unwrap().to_string(), CID);
        }
    }

    /// `b` and then zeros is valid base32 of any length, so only its length
    /// can refuse it unread.
    #[test]
    fn a_string_longer_than_a_cid_is_refused_unread() {
        let long = format!("b{}", "a".repeat(MAX_CID_LENGTH));
        for json in [typed(&long), untyped(&long)] {
            let refused = BlobRef::from_json_ref(json.clone()).unwrap_err();
            assert!(refused.to_string().contains("too long"), "{refused}");
            let refused = BlobRef { original: json }.get_cid().unwrap_err();
            assert!(refused.to_string().contains("too long"), "{refused}");
        }
    }
}
