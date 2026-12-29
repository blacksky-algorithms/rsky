use serde::de::{DeserializeOwned, IgnoredAny};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const FRAME_OP_MESSAGE: i64 = 1;
pub const FRAME_OP_ERROR: i64 = -1;

#[derive(Debug, Error)]
pub enum StreamError {
    #[error("DAG-CBOR encode error: {0}")]
    Encode(String),
    #[error("DAG-CBOR decode error: {0}")]
    Decode(String),
    #[error("invalid frame op: {0}")]
    InvalidOp(i64),
    #[error("missing frame body")]
    MissingBody,
    #[error("trailing bytes in frame")]
    TrailingBytes,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrameHeader {
    pub op: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub t: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorFrameBody {
    pub error: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodedFrame<T> {
    Message { t: Option<String>, body: T },
    Error(ErrorFrameBody),
}

pub fn encode_message_frame<T: Serialize>(
    t: Option<&str>,
    body: &T,
) -> Result<Vec<u8>, StreamError> {
    let header = FrameHeader {
        op: FRAME_OP_MESSAGE,
        t: t.map(ToOwned::to_owned),
    };
    let mut out =
        serde_ipld_dagcbor::to_vec(&header).map_err(|e| StreamError::Encode(e.to_string()))?;
    let body_bytes =
        serde_ipld_dagcbor::to_vec(body).map_err(|e| StreamError::Encode(e.to_string()))?;
    out.extend_from_slice(&body_bytes);
    Ok(out)
}

pub fn encode_error_frame(error: &str, message: Option<&str>) -> Result<Vec<u8>, StreamError> {
    let header = FrameHeader {
        op: FRAME_OP_ERROR,
        t: None,
    };
    let body = ErrorFrameBody {
        error: error.to_owned(),
        message: message.map(ToOwned::to_owned),
    };
    let mut out =
        serde_ipld_dagcbor::to_vec(&header).map_err(|e| StreamError::Encode(e.to_string()))?;
    let body_bytes =
        serde_ipld_dagcbor::to_vec(&body).map_err(|e| StreamError::Encode(e.to_string()))?;
    out.extend_from_slice(&body_bytes);
    Ok(out)
}

pub fn decode_frame<T: DeserializeOwned>(bytes: &[u8]) -> Result<DecodedFrame<T>, StreamError> {
    let mut de = serde_ipld_dagcbor::de::Deserializer::from_slice(bytes);
    let header =
        FrameHeader::deserialize(&mut de).map_err(|e| StreamError::Decode(e.to_string()))?;
    let frame = match header.op {
        FRAME_OP_MESSAGE => {
            let body = T::deserialize(&mut de).map_err(|e| {
                if e.to_string().contains("Eof") {
                    StreamError::MissingBody
                } else {
                    StreamError::Decode(e.to_string())
                }
            })?;
            DecodedFrame::Message { t: header.t, body }
        }
        FRAME_OP_ERROR => {
            let err_body = ErrorFrameBody::deserialize(&mut de).map_err(|e| {
                if e.to_string().contains("Eof") {
                    StreamError::MissingBody
                } else {
                    StreamError::Decode(e.to_string())
                }
            })?;
            DecodedFrame::Error(err_body)
        }
        other => return Err(StreamError::InvalidOp(other)),
    };
    if de.into_iter::<IgnoredAny>().next().is_some() {
        return Err(StreamError::TrailingBytes);
    }
    Ok(frame)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct SamplePayload {
        seq: i64,
        val: String,
    }

    #[test]
    fn roundtrip_message_frame() {
        let payload = SamplePayload {
            seq: 42,
            val: "hello".to_owned(),
        };
        let bytes = encode_message_frame(Some("#labels"), &payload).expect("encode message");
        let decoded: DecodedFrame<SamplePayload> = decode_frame(&bytes).expect("decode message");
        assert_eq!(
            decoded,
            DecodedFrame::Message {
                t: Some("#labels".to_owned()),
                body: payload,
            }
        );
    }

    #[test]
    fn roundtrip_error_frame() {
        let bytes =
            encode_error_frame("FutureCursor", Some("Cursor is in the future")).expect("encode");
        let decoded: DecodedFrame<SamplePayload> = decode_frame(&bytes).expect("decode");
        assert_eq!(
            decoded,
            DecodedFrame::Error(ErrorFrameBody {
                error: "FutureCursor".to_owned(),
                message: Some("Cursor is in the future".to_owned()),
            })
        );
    }

    #[test]
    fn rejects_trailing_bytes() {
        let mut bytes = encode_error_frame("ConsumerTooSlow", None).expect("encode");
        bytes.push(0x00);
        let res: Result<DecodedFrame<SamplePayload>, _> = decode_frame(&bytes);
        assert!(matches!(res, Err(StreamError::TrailingBytes)));
    }
}
