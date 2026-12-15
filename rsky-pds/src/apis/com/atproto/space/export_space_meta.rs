use crate::actor_store::blobstore::BlobstoreFactory;
use crate::actor_store::space::SpacePolicy;
use crate::actor_store::ActorStore;
use crate::apis::com::atproto::space::get_repo::STAR_CONTENT_TYPE;
use crate::apis::com::atproto::space::repo_not_found;
use crate::apis::com::atproto::space::{
    internal_error, parse_space_uri, require_read_self, space_def_error,
};
use crate::apis::ApiError;
use crate::auth_verifier::AccessSpaceAllowTakendown;
use rocket::http::Header;
use rocket::{Responder, State};
use rsky_space::space_id::UriForm;
use rsky_space::star::{
    encode_star_as, space_meta_section, Drisl, StarFraming, PROFILE_SPACE_META,
};
use serde_json::json;

#[derive(Responder)]
#[response(status = 200)]
pub struct OctetResponder(Vec<u8>, Header<'static>);

/// `com.atproto.space.exportSpaceMeta`: the space's host-side state as an
/// `atproto-space-meta` STAR archive — the policy, the policy's state (the
/// memberspace member list), and the writer set (spec §Space meta archive).
#[tracing::instrument(skip_all)]
#[rocket::get("/xrpc/com.atproto.space.exportSpaceMeta?<space>")]
pub async fn space_export_space_meta(
    space: String,
    auth: AccessSpaceAllowTakendown,
    actor_store: &State<ActorStore>,
    blobstore_factory: &State<BlobstoreFactory>,
) -> Result<OctetResponder, ApiError> {
    let space_id = parse_space_uri(&space)?;
    let credentials = auth.access.credentials.expect("credentials populated");
    let did = credentials.did.clone().expect("did populated");
    if space_id.authority != did {
        return Err(ApiError::BadRequest(
            "NotSpaceOwner".to_string(),
            "only the space authority may export a space".to_string(),
        ));
    }
    require_read_self(&credentials, &did, &space_id)?;
    let reader = actor_store
        .read(did.clone(), blobstore_factory.blobstore(did.clone()))
        .await
        .map_err(repo_not_found)?;
    let def = reader
        .space
        .live_space_def(&space_id.uri())
        .await
        .map_err(space_def_error)?;

    let mut pairs: Vec<(String, Vec<u8>)> = vec![(
        "policy".to_string(),
        Drisl::from_json(&serde_json::to_value(&def.policy).expect("policy serializes"))
            .map_err(internal_error("space-meta encoding"))?
            .encode_to_vec(),
    )];
    if let SpacePolicy::Memberspace(_) = def.policy {
        let mut cursor = None;
        loop {
            let page = reader
                .space
                .list_members(&space_id.uri(), 500, cursor.clone())
                .await
                .map_err(space_def_error)?;
            let full_page = page.len() == 500;
            for row in &page {
                pairs.push((
                    format!("com.atproto.memberspace.member/{}", row.did),
                    Drisl::from_json(&json!({
                        "$type": "com.atproto.memberspace.member",
                        "read": row.read,
                        "write": row.write,
                    }))
                    .map_err(internal_error("space-meta encoding"))?
                    .encode_to_vec(),
                ));
            }
            cursor = page.last().map(|row| row.did.clone());
            if !full_page {
                break;
            }
        }
    }
    let writers = reader
        .space
        .list_writers(&space_id.uri(), usize::MAX >> 1, None)
        .await
        .map_err(space_def_error)?;
    for writer in writers {
        let data = writer
            .hash
            .as_ref()
            .and_then(|h| hex::decode(h).ok())
            .map(Drisl::Bytes)
            .unwrap_or_else(|| {
                writer
                    .hash
                    .as_deref()
                    .map(|h| Drisl::Str(h.to_string()))
                    .unwrap_or(Drisl::Null)
            });
        // The 0016 beta carries what listWriters needs after a migration:
        // `repoRev`, `data` and `spaceRev`. The alpha carried `rev` and `data`.
        let entry = match space_id.form {
            UriForm::Beta => vec![
                ("repoRev".to_string(), Drisl::Str(writer.rev)),
                ("data".to_string(), data),
                ("spaceRev".to_string(), Drisl::Str(writer.space_rev)),
            ],
            UriForm::Alpha => vec![
                ("rev".to_string(), Drisl::Str(writer.rev)),
                ("data".to_string(), data),
            ],
        };
        pairs.push((
            format!("writer/{}", writer.did),
            Drisl::Map(entry).encode_to_vec(),
        ));
    }
    match space_id.form {
        // The 0016 beta's body is three sections, in order: the `policy` key,
        // the policy state, then the writers. Keys are ordered within a
        // section, not across the body, so `policy` leads even though it
        // sorts after a `com.atproto.*` policy-state key.
        UriForm::Beta => pairs.sort_by(|a, b| {
            (space_meta_section(&a.0), &a.0).cmp(&(space_meta_section(&b.0), &b.0))
        }),
        // The alpha's STAR-lite has no sections: one order over the body.
        UriForm::Alpha => pairs.sort_by(|a, b| a.0.cmp(&b.0)),
    }
    let metadata = Drisl::from_json(&json!({
        "$type": PROFILE_SPACE_META,
        "ver": 1,
        "space": space_id.display_uri(),
    }))
    .map_err(internal_error("space-meta encoding"))?;
    Ok(OctetResponder(
        encode_star_as(
            match space_id.form {
                UriForm::Beta => StarFraming::Framed,
                UriForm::Alpha => StarFraming::Unframed,
            },
            &metadata,
            &pairs,
        ),
        Header::new("content-type", STAR_CONTENT_TYPE),
    ))
}
