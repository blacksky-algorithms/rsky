//! Response MACs for reads made with a space credential: an RFC 9421
//! `hmac-sha256` signature over the profile's covered header, keyed with a
//! secret exported, as in RFC 9180's export-only HPKE, from the author's
//! `#atproto_kem` key and the syncer's ephemeral key share.

use crate::lifecycle::{ApiError, ApiResult};
use axum::http::{HeaderMap, HeaderValue};
use axum::response::Response;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::{PublicKey, SecretKey};
use sfv::{BareItem, FieldType as _, InnerList, Item, ListEntry, Parser};
use sha2::Sha256;

pub const RECORD_PROFILE: &str = "atproto-space-record";
pub const COMMIT_PROFILE: &str = "atproto-space-commit";
pub const ACCEPT_SIGNATURE: &str = "accept-signature";
const MAC_ALG: &str = "hmac-sha256";
/// The HPKE `info` binding a response MAC secret to this protocol.
pub const INFO: &[u8] = b"atproto-mac";

/// The MAC a read asked for: its label, its parameters as asked, and the
/// secret agreed with its key share.
pub struct MacRequest {
    profile: &'static str,
    label: String,
    params: String,
    secret: [u8; 32],
}

fn bad(message: impl Into<String>) -> ApiError {
    ApiError::bad("InvalidSpaceMac", message)
}

/// The request for `profile` in an `Accept-Signature` header, its secret
/// agreed with `kem_secret`, the author's KEM private key.
pub fn requested(
    headers: &HeaderMap,
    profile: &'static str,
    kem_secret: &[u8],
) -> ApiResult<MacRequest> {
    let header = headers
        .get(ACCEPT_SIGNATURE)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| bad(format!("a MAC must be asked for with tag \"{profile}\"")))?;
    let dictionary: sfv::Dictionary = Parser::new(header)
        .parse()
        .map_err(|e| bad(format!("malformed Accept-Signature: {e}")))?;
    let mut asked = dictionary.into_iter().filter_map(|(label, entry)| match entry {
        ListEntry::InnerList(input)
            if matches!(input.params.get("tag"), Some(BareItem::String(t)) if t.as_str() == profile) =>
        {
            Some((label, input))
        }
        _ => None,
    });
    let (label, input) = asked
        .next()
        .ok_or_else(|| bad(format!("a MAC must be asked for with tag \"{profile}\"")))?;
    if asked.next().is_some() {
        return Err(bad(format!(
            "more than one MAC asked for with tag \"{profile}\""
        )));
    }
    let keyid = check_input(&input, profile)?;
    let share = key_share(&keyid)?;
    let kem = SecretKey::from_slice(kem_secret).map_err(|_| {
        ApiError::new(
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            "InternalServerError",
            "unusable KEM key",
        )
    })?;
    Ok(MacRequest {
        profile,
        label: label.as_str().to_string(),
        params: serialize(&input),
        secret: receive_export(&kem, &share, INFO),
    })
}

/// The `keyid` of a request covering exactly the profile's header, with
/// only `keyid`, `tag`, and `alg` (if `hmac-sha256`) as parameters.
fn check_input(input: &InnerList, profile: &str) -> ApiResult<String> {
    let covered = matches!(&input.items[..], [item]
        if matches!(&item.bare_item, BareItem::String(name) if name.as_str() == profile)
            && item.params.len() == 1
            && matches!(item.params.get("sf"), Some(BareItem::Boolean(true))));
    if !covered {
        return Err(bad(format!("a MAC covers exactly (\"{profile}\";sf)")));
    }
    for (key, value) in &input.params {
        match (key.as_str(), value) {
            ("keyid" | "tag", BareItem::String(_)) => {}
            ("alg", BareItem::String(alg)) if alg.as_str() == MAC_ALG => {}
            ("alg", _) => return Err(bad(format!("alg must be \"{MAC_ALG}\""))),
            (other, _) => return Err(bad(format!("{other} is not a MAC parameter"))),
        }
    }
    match input.params.get("keyid") {
        Some(BareItem::String(keyid)) => Ok(keyid.as_str().to_string()),
        _ => Err(bad("a MAC request names its key share as keyid")),
    }
}

/// The syncer's ephemeral P-256 key from its `did:key`.
fn key_share(keyid: &str) -> ApiResult<PublicKey> {
    let parsed = rsky_crypto::did::parse_did_key(&keyid.to_string())
        .map_err(|_| bad("keyid is not a did:key"))?;
    if parsed.jwt_alg != rsky_crypto::constants::P256_JWT_ALG {
        return Err(bad("keyid is not a P-256 key"));
    }
    PublicKey::from_sec1_bytes(&parsed.key_bytes).map_err(|_| bad("keyid is not a P-256 key"))
}

fn serialize(input: &InnerList) -> String {
    vec![ListEntry::InnerList(input.clone())]
        .serialize()
        .unwrap_or_default()
}

const KEM_ID: &[u8] = &[b'K', b'E', b'M', 0x00, 0x10];
const SUITE_ID: &[u8] = &[b'H', b'P', b'K', b'E', 0x00, 0x10, 0x00, 0x01, 0xFF, 0xFF];

fn labeled_extract(id: &[u8], salt: &[u8], label: &[u8], ikm: &[u8]) -> Vec<u8> {
    let input = [b"HPKE-v1".as_slice(), id, label, ikm].concat();
    Hkdf::<Sha256>::extract(Some(salt), &input).0.to_vec()
}

fn labeled_expand(id: &[u8], prk: &[u8], label: &[u8], info: &[u8]) -> [u8; 32] {
    let info = [&32u16.to_be_bytes(), b"HPKE-v1".as_slice(), id, label, info].concat();
    let mut out = [0u8; 32];
    Hkdf::<Sha256>::from_prk(prk)
        .expect("a SHA-256 PRK")
        .expand(&info, &mut out)
        .expect("32 bytes is a valid length");
    out
}

/// RFC 9180 `ReceiveExportBase(enc, skR, info, "", 32)` for
/// DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, and the export-only AEAD.
pub fn receive_export(recipient: &SecretKey, enc: &PublicKey, info: &[u8]) -> [u8; 32] {
    let dh = p256::ecdh::diffie_hellman(recipient.to_nonzero_scalar(), enc.as_affine());
    export(dh.raw_secret_bytes(), enc, &recipient.public_key(), info)
}

/// The syncer's side of [`receive_export`]: `SendExportBase` with the
/// ephemeral key `sender`, whose public key is `enc`.
pub fn send_export(sender: &SecretKey, recipient: &PublicKey, info: &[u8]) -> [u8; 32] {
    let dh = p256::ecdh::diffie_hellman(sender.to_nonzero_scalar(), recipient.as_affine());
    export(dh.raw_secret_bytes(), &sender.public_key(), recipient, info)
}

fn export(dh: &[u8], enc: &PublicKey, recipient: &PublicKey, info: &[u8]) -> [u8; 32] {
    let kem_context = [
        enc.to_encoded_point(false).as_bytes(),
        recipient.to_encoded_point(false).as_bytes(),
    ]
    .concat();
    let eae_prk = labeled_extract(KEM_ID, b"", b"eae_prk", dh);
    let kem_secret = labeled_expand(KEM_ID, &eae_prk, b"shared_secret", &kem_context);
    let psk_id_hash = labeled_extract(SUITE_ID, b"", b"psk_id_hash", b"");
    let info_hash = labeled_extract(SUITE_ID, b"", b"info_hash", info);
    let context = [&[0u8][..], &psk_id_hash, &info_hash].concat();
    let secret = labeled_extract(SUITE_ID, &kem_secret, b"secret", b"");
    let exporter_secret = labeled_expand(SUITE_ID, &secret, b"exp", &context);
    labeled_expand(SUITE_ID, &exporter_secret, b"sec", b"")
}

/// The RFC 9421 signature base for a profile's header `value` and the
/// serialized `@signature-params`.
pub fn signature_base(profile: &str, value: &str, params: &str) -> Vec<u8> {
    format!("\"{profile}\";sf: {value}\n\"@signature-params\": {params}").into_bytes()
}

impl MacRequest {
    /// Adds the covered header carrying `value` and its MAC to `res`.
    pub fn sign(&self, res: &mut Response, value: &str) {
        let base = signature_base(self.profile, value, &self.params);
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.secret).expect("HMAC takes any key");
        mac.update(&base);
        let mac = STANDARD.encode(mac.finalize().into_bytes());
        let headers = res.headers_mut();
        for (name, value) in [
            (self.profile.to_string(), value.to_string()),
            (
                "signature-input".into(),
                format!("{}={}", self.label, self.params),
            ),
            ("signature".into(), format!("{}=:{mac}:", self.label)),
            ("vary".into(), "Accept-Signature".into()),
            (
                "access-control-expose-headers".into(),
                format!("{}, signature-input, signature", self.profile),
            ),
        ] {
            if let (Ok(name), Ok(value)) = (
                axum::http::HeaderName::try_from(name),
                HeaderValue::from_str(&value),
            ) {
                headers.insert(name, value);
            }
        }
    }
}

fn string(value: &str) -> ListEntry {
    let value = sfv::String::from_string(value.to_string()).unwrap_or_default();
    ListEntry::Item(Item::new(BareItem::String(value)))
}

fn dictionary(members: Vec<(&str, ListEntry)>) -> String {
    let dictionary: sfv::Dictionary = members
        .into_iter()
        .map(|(key, value)| (sfv::key_ref(key).to_owned(), value))
        .collect();
    dictionary.serialize().unwrap_or_default()
}

/// The covered `Atproto-Space-Record` value for a record's URI and CID.
pub fn record_header(uri: &str, cid: &str) -> String {
    dictionary(vec![("uri", string(uri)), ("cid", string(cid))])
}

/// The covered `Atproto-Space-Commit` value for a commit's fields.
pub fn commit_header(repo: &str, space: &str, rev: &str, data: &[u8; 32]) -> String {
    dictionary(vec![
        (
            "ver",
            ListEntry::Item(Item::new(BareItem::Integer(sfv::integer(1)))),
        ),
        ("repo", string(repo)),
        ("space", string(space)),
        ("rev", string(rev)),
        (
            "data",
            ListEntry::Item(Item::new(BareItem::ByteSequence(data.to_vec()))),
        ),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lifecycle::KemKey;

    fn unhex(s: &str) -> Vec<u8> {
        hex::decode(s).unwrap()
    }

    #[test]
    fn export_matches_the_rfc_9180_vector() {
        let info = unhex("4f6465206f6e2061204772656369616e2055726e");
        let sk_r = SecretKey::from_slice(&unhex(
            "62c3868357a464f8461d03aa0182c7cebcde841036aea7230ddc7339f1088346",
        ))
        .unwrap();
        let enc = PublicKey::from_sec1_bytes(&unhex("04d804370b7e24b94749eb1dc8df6d4d4a5d75f9effad01739ebcad5c54a40d57aaa8b4190fc124dbde2e4f1e1d1b012a3bc4038157dc29b55533a932306d8d38d")).unwrap();
        assert_eq!(
            receive_export(&sk_r, &enc, &info).to_vec(),
            unhex("8cf837d5bf1994f0fac3ee1faa671d07e9a38b7f6153bdbb8a66b90159ef7d13")
        );
    }

    #[test]
    fn both_sides_agree() {
        let author = SecretKey::from_slice(&[3; 32]).unwrap();
        let syncer = SecretKey::from_slice(&[4; 32]).unwrap();
        assert_eq!(
            send_export(&syncer, &author.public_key(), INFO),
            receive_export(&author, &syncer.public_key(), INFO)
        );
    }

    fn asking(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT_SIGNATURE, value.parse().unwrap());
        headers
    }

    fn ask(tag: &str, keyid: &str, extra: &str) -> String {
        format!("mac=(\"{tag}\";sf);keyid=\"{keyid}\";tag=\"{tag}\"{extra}")
    }

    #[test]
    fn requests_are_checked() {
        let kem = [5u8; 32];
        let share = KemKey::from_bytes(&[6; 32]).unwrap().did_key();
        let ok = asking(&ask(RECORD_PROFILE, &share, ""));
        assert!(requested(&ok, RECORD_PROFILE, &kem).is_ok());
        let with_alg = asking(&ask(RECORD_PROFILE, &share, ";alg=\"hmac-sha256\""));
        assert!(requested(&with_alg, RECORD_PROFILE, &kem).is_ok());
        let other = format!(
            "{}, other=(\"x\");tag=\"elsewhere\"",
            ask(RECORD_PROFILE, &share, "")
        );
        assert!(requested(&asking(&other), RECORD_PROFILE, &kem).is_ok());
        let secp = crate::lifecycle::HostKey::generate().did_key();
        let twice = format!(
            "{}, again=(\"{RECORD_PROFILE}\";sf);keyid=\"{share}\";tag=\"{RECORD_PROFILE}\"",
            ask(RECORD_PROFILE, &share, "")
        );
        for bad in [
            HeaderMap::new(),
            asking("((("),
            asking(&ask(COMMIT_PROFILE, &share, "")),
            asking(&twice),
            asking(&ask(RECORD_PROFILE, &share, ";alg=\"ecdsa-p256-sha256\"")),
            asking(&ask(RECORD_PROFILE, &share, ";created=1")),
            asking(&ask(RECORD_PROFILE, &secp, "")),
            asking(&ask(RECORD_PROFILE, "not-a-key", "")),
            asking(&format!(
                "mac=(\"{RECORD_PROFILE}\");keyid=\"{share}\";tag=\"{RECORD_PROFILE}\""
            )),
            asking(&format!(
                "mac=(\"{RECORD_PROFILE}\";sf);tag=\"{RECORD_PROFILE}\""
            )),
        ] {
            let err = requested(&bad, RECORD_PROFILE, &kem).err().unwrap();
            assert_eq!(err.code, "InvalidSpaceMac", "{bad:?}");
        }
    }

    #[test]
    fn covered_headers_are_structured_fields() {
        assert_eq!(
            record_header("at://did:plc:g/space/a.b/c/did:plc:g/x.y/1", "bafy"),
            "uri=\"at://did:plc:g/space/a.b/c/did:plc:g/x.y/1\", cid=\"bafy\""
        );
        assert_eq!(
            commit_header("did:plc:g", "at://s", "3k", &[0; 32]),
            "ver=1, repo=\"did:plc:g\", space=\"at://s\", rev=\"3k\", data=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=:"
        );
    }
}
