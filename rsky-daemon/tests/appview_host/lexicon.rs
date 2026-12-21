//! Checks what is sent against the lexicons as they are published.

use rsky_daemon::{Did, Nsid, RecordKey, SpaceId, Tid};
use serde_json::{Map, Value};

const PUBLISHED: [&str; 4] = [
    include_str!("../lexicons/com.atproto.sync.subscribeRepos.json"),
    include_str!("../lexicons/network.bsky.jetstream.subscribeEvents.json"),
    include_str!("../lexicons/network.bsky.jetstream.spaces.subscribeEvents.json"),
    include_str!("../lexicons/network.bsky.jetstream.spaces.getStatus.json"),
];

fn definition(id: &str) -> Value {
    let (lexicon, name) = id.split_once('#').unwrap_or((id, "main"));
    let found = PUBLISHED
        .iter()
        .map(|text| serde_json::from_str::<Value>(text).unwrap())
        .find(|published| published["id"] == lexicon)
        .unwrap_or_else(|| panic!("{lexicon} is not at hand"));
    found["defs"][name].clone()
}

/// Panics unless `frame` is one that a subscription may send.
pub fn assert_frame(lexicon: &str, frame: &Value) {
    let parts = frame.as_object().unwrap();
    assert_eq!(parts.len(), 2, "{frame}");
    assert_eq!(parts["$type"], "message");
    let schema = &definition(lexicon)["message"]["schema"];
    check(lexicon, schema, &parts["payload"], "payload");
}

/// Panics unless `answer` is one that a query may give.
pub fn assert_output(lexicon: &str, answer: &Value) {
    let schema = &definition(lexicon)["output"]["schema"];
    check(lexicon, schema, answer, "output");
}

fn check(lexicon: &str, schema: &Value, value: &Value, at: &str) {
    let kind = schema["type"].as_str().unwrap();
    match kind {
        "object" => object(lexicon, schema.as_object().unwrap(), value, at),
        "array" => {
            for (index, item) in value.as_array().expect(at).iter().enumerate() {
                check(lexicon, &schema["items"], item, &format!("{at}[{index}]"));
            }
        }
        "ref" => {
            let (lexicon, schema) = referred(lexicon, schema["ref"].as_str().unwrap());
            check(&lexicon, &schema, value, at);
        }
        "union" => {
            let name = value["$type"].as_str().expect(at);
            let refs = schema["refs"].as_array().unwrap();
            assert!(refs.iter().any(|known| known == name), "{at} is a {name}");
            let (lexicon, schema) = referred(lexicon, name);
            check(&lexicon, &schema, value, at);
        }
        "string" => string(schema.as_object().unwrap(), value.as_str().expect(at), at),
        "integer" => {
            let number = value.as_i64().expect(at);
            assert!(schema["minimum"]
                .as_i64()
                .is_none_or(|least| number >= least));
        }
        "boolean" => assert!(value.is_boolean(), "{at}: {value}"),
        "unknown" => assert!(value.is_object(), "{at}: {value}"),
        other => panic!("{at} is of a type not checked here: {other}"),
    }
}

fn referred(lexicon: &str, name: &str) -> (String, Value) {
    let id = match name.strip_prefix('#') {
        Some(local) => format!("{lexicon}#{local}"),
        None => name.to_string(),
    };
    let lexicon = id.split('#').next().unwrap().to_string();
    (lexicon, definition(&id))
}

/// Stricter than a reader must be: a property no lexicon names is a mistake.
fn object(lexicon: &str, schema: &Map<String, Value>, value: &Value, at: &str) {
    let parts = value.as_object().expect(at);
    for name in schema["required"].as_array().into_iter().flatten() {
        let name = name.as_str().unwrap();
        assert!(parts.contains_key(name), "{at} has no {name}: {value}");
    }
    for (name, part) in parts.iter().filter(|(name, _)| *name != "$type") {
        let known = schema["properties"].get(name);
        let known = known.unwrap_or_else(|| panic!("{at} has an unknown {name}: {value}"));
        check(lexicon, known, part, &format!("{at}.{name}"));
    }
}

fn string(schema: &Map<String, Value>, text: &str, at: &str) {
    if let Some(allowed) = schema.get("enum") {
        assert!(allowed.as_array().unwrap().iter().any(|one| one == text));
    }
    let is_valid = match schema.get("format").map(|format| format.as_str().unwrap()) {
        None => true,
        Some("did") => Did::parse(text).is_ok(),
        Some("nsid") => Nsid::parse(text).is_ok(),
        Some("record-key") => RecordKey::parse(text).is_ok(),
        Some("tid") => Tid::parse(text).is_ok(),
        Some("datetime") => rsky_syntax::datetime::ensure_valid_datetime(text).is_ok(),
        Some("cid") => text.parse::<lexicon_cid::Cid>().is_ok(),
        Some("space-ref") => SpaceId::parse(text).is_ok(),
        Some(other) => panic!("{at} is of a format not checked here: {other}"),
    };
    assert!(is_valid, "{at}: {text}");
}

#[test]
fn what_is_not_as_published_is_found() {
    let account = |account: Value| {
        serde_json::json!({
            "$type": "message",
            "payload": {
                "$type": "network.bsky.jetstream.subscribeEvents#account",
                "seq": 2, "did": "did:plc:a", "time": "2027-01-15T08:00:00.000000Z",
                "account": account,
            },
        })
    };
    let lexicon = "network.bsky.jetstream.spaces.subscribeEvents";
    let whole = serde_json::json!({
        "seq": 2, "did": "did:plc:a", "time": "2027-01-15T08:00:00.000Z", "active": true,
    });
    assert_frame(lexicon, &account(whole.clone()));
    for (name, value) in [
        ("seq", Value::Null),
        ("time", "yesterday".into()),
        ("did", 1.into()),
        ("other", 1.into()),
    ] {
        let mut broken = whole.clone();
        broken[name] = value;
        let refused = std::panic::catch_unwind(|| assert_frame(lexicon, &account(broken)));
        assert!(refused.is_err(), "{name}");
    }
    let mut partial = whole;
    partial.as_object_mut().unwrap().remove("time");
    let refused = std::panic::catch_unwind(|| assert_frame(lexicon, &account(partial)));
    assert!(refused.is_err());
}
