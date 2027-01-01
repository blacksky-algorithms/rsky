use rsky_syntax::nsid::Nsid;

/// Nsid::create rejects a name that contains a dot; the name must be a
/// single alphanumeric segment starting with a letter.
#[test]
fn regression_nsid_create_rejects_dotted_name() {
    let created = Nsid::create("a.b", "c.d");
    assert!(
        created.is_err(),
        "Nsid::create must reject a name containing '.', per the documented name grammar"
    );
}
