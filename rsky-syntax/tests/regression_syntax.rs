use rsky_syntax::aturi_validation::{ensure_valid_at_uri, ensure_valid_at_uri_regex};
use rsky_syntax::did::{ensure_valid_did, ensure_valid_did_regex, is_valid_atproto_did};

/// ensure_valid_did and its regex twin reject a DID whose method name is
/// empty; the method must be one or more lower-case letters.
#[test]
fn regression_did_empty_method_rejected_by_both_twins() {
    assert!(
        ensure_valid_did("did::val").is_err(),
        "ensure_valid_did must reject empty method 'did::val' (regex twin does)"
    );
    assert!(ensure_valid_did_regex("did::val").is_err());
    assert!(
        ensure_valid_did("did::a:b").is_err(),
        "empty method with extra colons"
    );
    assert!(is_valid_atproto_did("did::val") == false);
}

/// ensure_valid_at_uri rejects an at-uri whose DID authority has an empty
/// method name, matching its regex twin.
#[test]
fn regression_aturi_empty_method_did_authority_rejected() {
    assert!(
        ensure_valid_at_uri("at://did::val/com.example.post/abc").is_err(),
        "empty-method DID authority must be rejected (regex twin rejects it)"
    );
    assert!(ensure_valid_at_uri_regex("at://did::val/com.example.post/abc").is_err());
    assert!(ensure_valid_at_uri("at://did::val").is_err());
}
