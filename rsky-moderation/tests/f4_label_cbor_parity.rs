use rsky_common::sign::{
    canonical_dag_cbor_encode, public_key_from_secret, secret_key_from_hex, sign_dag_cbor,
    verify_dag_cbor,
};
use rsky_common::stream::{decode_frame, encode_error_frame, encode_message_frame, DecodedFrame};
use serde::{Deserialize, Serialize};

const PRIV_HEX: &str = "1111111111111111111111111111111111111111111111111111111111111111";

// Golden vectors generated directly from pinned @atproto/ozone 0.10.9
// (ghcr.io/bluesky-social/ozone@sha256:4d88c2f12c0e48125411d1647c30a19a4211f89ee0e44f102cabb990829b3fc4)
const GOLDEN_CASE1_CBOR: &str = "a863636964783b626166797265696864776463656667683464716b6a763637757a636d77376f6a6565367865647a6465746f6a757a6a657674656e78717576796b75636374737818323032362d31322d31375432333a34353a30302e3132335a636578707818323032372d30312d31375432333a34353a30302e3030305a636e6567f56373726378206469643a706c633a64326d6b646473626d6e72677233646f6d7a67357165786663757269784661743a2f2f6469643a706c633a65777669376e787a796f756e367a687872687336346f697a2f6170702e62736b792e666565642e706f73742f336b32796968637270366632636376616c647370616d6376657201";
const GOLDEN_CASE1_SIG: &str = "f7dbd0bff2368c9c106b9ff56fccefb19e81865de8a1c2750ba2367dd278e6044560b6f54fd83ebc5a1be8c86a60b67ebef8f59eee6157fbc7f30c444a998638";

const GOLDEN_CASE2_CBOR: &str = "a5636374737818323032362d31322d31375432333a34353a30302e3030305a6373726378206469643a706c633a64326d6b646473626d6e72677233646f6d7a6735716578666375726978206469643a706c633a65777669376e787a796f756e367a687872687336346f697a6376616c692174616b65646f776e6376657201";
const GOLDEN_CASE2_SIG: &str = "c781e352b0f595f7d33c396f0bdf3c265f1cb025885dd9a8e03f0aa2c20ad92d590b2e43440d95b683a4efd1467893b63ac1e37da0b47705e9c740363e78d3af";

const GOLDEN_CASE3_FRAME: &str = "a2617467236c6162656c73626f7001a263736571182a666c6162656c7381a6636374737818323032362d31322d31375432333a34353a30302e3030305a637369675840c781e352b0f595f7d33c396f0bdf3c265f1cb025885dd9a8e03f0aa2c20ad92d590b2e43440d95b683a4efd1467893b63ac1e37da0b47705e9c740363e78d3af6373726378206469643a706c633a64326d6b646473626d6e72677233646f6d7a6735716578666375726978206469643a706c633a65777669376e787a796f756e367a687872687336346f697a6376616c692174616b65646f776e6376657201";
const GOLDEN_CASE4_FRAME: &str = "a1626f7020a2656572726f726c467574757265437572736f72676d65737361676577437572736f7220697320696e2074686520667574757265";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct WireLabel {
    ver: u8,
    src: String,
    uri: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    cid: Option<String>,
    val: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    neg: Option<bool>,
    cts: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    exp: Option<String>,
    #[serde(default, with = "serde_bytes", skip_serializing_if = "Option::is_none")]
    sig: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SubscribeLabelsMsg {
    seq: i64,
    labels: Vec<WireLabel>,
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn f4_label_cbor_and_low_s_sig_byte_parity_with_atproto_ozone_0_10_9() {
    let sk = secret_key_from_hex(PRIV_HEX).expect("valid sk");
    let pk = public_key_from_secret(&sk);

    // Case 1: full record label
    let label1 = WireLabel {
        ver: 1,
        src: "did:plc:d2mkddsbmnrgr3domzg5qexf".to_owned(),
        uri: "at://did:plc:ewvi7nxzyoun6zhxrhs64oiz/app.bsky.feed.post/3k2yihcrp6f2c".to_owned(),
        cid: Some("bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku".to_owned()),
        val: "spam".to_owned(),
        neg: Some(true),
        cts: "2026-12-17T23:45:00.123Z".to_owned(),
        exp: Some("2027-01-17T23:45:00.000Z".to_owned()),
        sig: None,
    };
    let cbor1 = canonical_dag_cbor_encode(&label1).expect("cbor1");
    assert_eq!(to_hex(&cbor1), GOLDEN_CASE1_CBOR);
    let sig1 = sign_dag_cbor(&label1, &sk).expect("sig1");
    assert_eq!(to_hex(&sig1), GOLDEN_CASE1_SIG);
    assert!(verify_dag_cbor(&label1, &sig1, &pk).expect("verify1"));

    // Case 2: minimal account label (omitted cid, neg, exp)
    let label2 = WireLabel {
        ver: 1,
        src: "did:plc:d2mkddsbmnrgr3domzg5qexf".to_owned(),
        uri: "did:plc:ewvi7nxzyoun6zhxrhs64oiz".to_owned(),
        cid: None,
        val: "!takedown".to_owned(),
        neg: None,
        cts: "2026-12-17T23:45:00.000Z".to_owned(),
        exp: None,
        sig: None,
    };
    let cbor2 = canonical_dag_cbor_encode(&label2).expect("cbor2");
    assert_eq!(to_hex(&cbor2), GOLDEN_CASE2_CBOR);
    let sig2 = sign_dag_cbor(&label2, &sk).expect("sig2");
    assert_eq!(to_hex(&sig2), GOLDEN_CASE2_SIG);
    assert!(verify_dag_cbor(&label2, &sig2, &pk).expect("verify2"));

    // Case 3: subscribeLabels MessageFrame (RFC 7049 length-first mixed-length keys)
    let mut signed_label2 = label2.clone();
    signed_label2.sig = Some(sig2.to_vec());
    let msg = SubscribeLabelsMsg {
        seq: 42,
        labels: vec![signed_label2],
    };
    let frame = encode_message_frame(Some("#labels"), &msg).expect("frame");
    assert_eq!(to_hex(&frame), GOLDEN_CASE3_FRAME);

    let decoded: DecodedFrame<SubscribeLabelsMsg> = decode_frame(&frame).expect("decode frame");
    assert_eq!(
        decoded,
        DecodedFrame::Message {
            t: Some("#labels".to_owned()),
            body: msg,
        }
    );

    // Case 4: ErrorFrame
    let err_frame =
        encode_error_frame("FutureCursor", Some("Cursor is in the future")).expect("err frame");
    assert_eq!(to_hex(&err_frame), GOLDEN_CASE4_FRAME);

    // Case 5: High-S malleable signature must be rejected by verify_dag_cbor
    // secp256k1 order n = FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
    let n: [u8; 32] = [
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFE, 0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36,
        0x41, 0x41,
    ];
    let mut high_s_sig = sig1;
    let mut borrow: u16 = 0;
    for i in (0..32).rev() {
        let ni = u16::from(n[i]);
        let si = u16::from(sig1[32 + i]) + borrow;
        if ni >= si {
            high_s_sig[32 + i] = (ni - si) as u8;
            borrow = 0;
        } else {
            high_s_sig[32 + i] = (256 + ni - si) as u8;
            borrow = 1;
        }
    }
    assert!(
        !verify_dag_cbor(&label1, &high_s_sig, &pk).expect("verify high-s"),
        "verify_dag_cbor must reject high-S malleable signatures"
    );
}
