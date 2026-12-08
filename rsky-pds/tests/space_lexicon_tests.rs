//! The lexicons this repo vendors under `lexicons/com/atproto` describe the API
//! the PDS serves. Nothing in the build reads them, so they drift silently;
//! these tests pin the parts a client would act on, against the 0016 beta
//! revision (`bluesky-social/atproto`, commit
//! `fd0f815af7cbbd4db21301449e1036ae70e2c2ce`).
//!
//! The PDS also keeps serving the alpha routes, whose lexicons stay beside the
//! beta ones; nothing here asserts they are absent.

use std::path::PathBuf;

use rsky_pds::apis::com::atproto::space::get_repo::STAR_CONTENT_TYPE;

fn lexicon_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("lexicons")
        .join("com")
        .join("atproto")
}

/// Reads `com.atproto.{group}.{name}`, failing with the path when it is absent.
fn lexicon(group: &str, name: &str) -> serde_json::Value {
    let path = lexicon_dir().join(group).join(format!("{name}.json"));
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("{} is not vendored: {err}", path.display()));
    let doc: serde_json::Value = serde_json::from_str(&text)
        .unwrap_or_else(|err| panic!("{} is not valid JSON: {err}", path.display()));
    assert_eq!(
        doc["id"].as_str(),
        Some(format!("com.atproto.{group}.{name}").as_str()),
        "{} names a different lexicon",
        path.display()
    );
    doc
}

fn declared_errors(doc: &serde_json::Value) -> Vec<String> {
    doc["defs"]["main"]["errors"]
        .as_array()
        .map(|errors| {
            errors
                .iter()
                .filter_map(|error| error["name"].as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

#[test]
#[ignore = "bug: lexicons/ still vendors the 0016 alpha, so the beta files are missing and the alpha ones contradict the handlers"]
fn the_beta_endpoints_the_pds_serves_are_described() {
    // The six the beta added, which the alpha lexicons have no file for.
    for name in [
        "authorizeSpaceSync",
        "confirmRegistration",
        "listWriters",
        "notifyCredentialsRevoked",
        "notifyRepoUpdate",
        "notifySpaceUpdate",
    ] {
        lexicon("space", name);
    }
    for name in ["putMembers", "removeMembers"] {
        lexicon("memberspace", name);
    }
    lexicon("managedspace", "checkAccess");
}

#[test]
#[ignore = "bug: lexicons/ still vendors the 0016 alpha, so the beta files are missing and the alpha ones contradict the handlers"]
fn an_archive_is_served_as_a_star_file() {
    for name in ["getRepo", "exportSpaceMeta"] {
        let doc = lexicon("space", name);
        assert_eq!(
            doc["defs"]["main"]["output"]["encoding"].as_str(),
            Some(STAR_CONTENT_TYPE),
            "{name} does not declare the content type its handler sends"
        );
    }
}

#[test]
#[ignore = "bug: lexicons/ still vendors the 0016 alpha, so the beta files are missing and the alpha ones contradict the handlers"]
fn the_errors_the_handlers_return_are_declared() {
    for (name, expected) in [
        ("getRepo", "InvalidSpaceMac"),
        ("listRepoOps", "InvalidSpaceMac"),
        ("getLatestCommit", "InvalidSpaceMac"),
        ("importRepo", "InvalidRepoFile"),
        ("importSpaceMeta", "InvalidSpaceMeta"),
    ] {
        let declared = declared_errors(&lexicon("space", name));
        assert!(
            declared.iter().any(|error| error == expected),
            "{name} does not declare {expected}, only {declared:?}"
        );
    }
}

#[test]
#[ignore = "bug: lexicons/ still vendors the 0016 alpha, so the beta files are missing and the alpha ones contradict the handlers"]
fn a_commit_is_authenticated_by_a_mac_rather_than_signed() {
    let defs = lexicon("space", "defs");
    let commit = &defs["defs"]["commit"];
    assert!(
        !commit.is_null(),
        "defs still describes the alpha's signedCommit, not the beta's commit"
    );
    let required: Vec<&str> = commit["required"]
        .as_array()
        .expect("commit lists its required fields")
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect();
    assert_eq!(required, ["ver", "repo", "space", "rev", "data"]);
}

#[test]
fn a_repo_is_named_by_the_repo_parameter() {
    // The alpha called this `did`; rsky-daemon asks for `repo`.
    for name in ["getRepo", "getLatestCommit", "listRepoOps"] {
        let doc = lexicon("space", name);
        let properties = &doc["defs"]["main"]["parameters"]["properties"];
        assert!(
            properties["repo"].is_object(),
            "{name} does not take a `repo` parameter"
        );
        assert!(
            properties["did"].is_null(),
            "{name} still takes the alpha's `did` parameter"
        );
    }
}

#[test]
#[ignore = "bug: lexicons/ still vendors the 0016 alpha, so the beta files are missing and the alpha ones contradict the handlers"]
fn a_space_is_named_in_the_beta_s_form() {
    // The alpha described `space` prose-wise as `at://{authority}/space/...`;
    // the beta gives it the `space-ref` format, which is the `at:space/` form.
    for name in ["getRepo", "getLatestCommit", "listRepoOps", "listRecords"] {
        let doc = lexicon("space", name);
        assert_eq!(
            doc["defs"]["main"]["parameters"]["properties"]["space"]["format"].as_str(),
            Some("space-ref"),
            "{name} does not give `space` the beta's space-ref format"
        );
    }
}
