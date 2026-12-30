use crate::account_manager::AccountManager;
use crate::actor_store::blobstore::BlobstoreFactory;
use crate::actor_store::repo::sql_repo::EXPORT_DEADLINE;
use crate::actor_store::space::commit::{sign_commit, COMMIT_VERSION};
use crate::actor_store::space::export::SpaceExport;
use crate::actor_store::space::SpaceRecordRow;
use crate::actor_store::ActorStore;
use crate::apis::com::atproto::space::kem::ActorKemKeys;
use crate::apis::com::atproto::space::{
    internal_error, open_local_repo, parse_space_uri, space_error,
};
use crate::apis::ApiError;
use crate::exports::{until_failure, ByteStream, Exports};
use crate::space_auth::{
    authorize_space_read, is_space_user_or_admin, SpaceExportAuth, SpaceReadAuth,
};
use crate::space_mac::{
    append_vary_header, beta_mac, compute_response_mac, format_mac_header, set_beta_mac_headers,
    AcceptSignatureHeader, MacType, WantMacHeader, MAC_HEADER_NAME,
};
use crate::space_scope::SpaceRequest;
use futures::stream::{self, Stream, StreamExt};
use lexicon_cid::Cid;
use rocket::http::Header;
use rocket::response::stream::ReaderStream;
use rocket::response::{self, Responder, Response};
use rocket::{Request, State};
use rsky_space::car::{repo_car_head, write_car_block};
use rsky_space::mac::{commit_mac_headers, CommitFields, MacProfile};
use rsky_space::space_id::UriForm;
use rsky_space::star::{repo_star_metadata, star_end, star_head, write_star_pair, StarFraming};
use std::io::Cursor;
use std::str::FromStr;

/// The STAR archive's media type, as the `getRepo` and `exportSpaceMeta`
/// lexicons declare it. The reference client refuses a response whose content
/// type is not the declared one, so this is not cosmetic.
pub const STAR_CONTENT_TYPE: &str = "application/vnd.dasl.star";
/// The legacy CAR archive, still served to a client that asks for it.
pub const CAR_CONTENT_TYPE: &str = "application/vnd.ipld.car";

/// A repo archive response, STAR or CAR, with optional MAC header support.
pub struct CarResponder {
    body: ByteStream,
    content_type: &'static str,
    mac: Option<([u8; 32], MacType, u32)>,
    /// The 0016 beta's Accept-Signature MAC, when one was asked for.
    beta: Option<rsky_space::mac::MacHeaders>,
}

impl CarResponder {
    pub fn new<S>(archive: S, content_type: &'static str) -> Self
    where
        S: Stream<Item = anyhow::Result<Vec<u8>>> + Send + 'static,
    {
        Self {
            body: Box::pin(until_failure(archive)),
            content_type,
            mac: None,
            beta: None,
        }
    }

    /// Answer with the 0016 beta MAC too, when one was asked for.
    pub fn with_beta(mut self, beta: Option<rsky_space::mac::MacHeaders>) -> Self {
        self.beta = beta;
        self
    }

    pub fn with_mac(mut self, mac: [u8; 32], mac_type: MacType, version: u32) -> Self {
        self.mac = Some((mac, mac_type, version));
        self
    }
}

impl<'r> Responder<'r, 'static> for CarResponder {
    fn respond_to(self, _req: &'r Request<'_>) -> response::Result<'static> {
        let mut response = Response::build()
            .header(Header::new("content-type", self.content_type))
            .streamed_body(ReaderStream::from(self.body.map(Cursor::new)))
            .finalize();

        // Always add Vary header for caching: the archive format follows
        // `Accept`, and the MAC `Atproto-Space-Want-Mac` or `Accept-Signature`.
        response.set_header(Header::new("Vary", append_vary_header(Some("Accept"))));

        // Add MAC header if computed
        if let Some((mac, mac_type, version)) = self.mac {
            response.set_header(Header::new(
                MAC_HEADER_NAME,
                format_mac_header(mac_type, version, &mac),
            ));
        }
        if let Some(beta) = &self.beta {
            set_beta_mac_headers(&mut response, beta);
        }

        Ok(response)
    }
}

/// An archive as it is sent: its head, each record as `write` puts it, and its
/// end, which follows only when every record did.
fn archive(
    head: Vec<u8>,
    export: SpaceExport,
    end: &'static [u8],
    write: impl Fn(&SpaceRecordRow, &mut Vec<u8>) -> anyhow::Result<()> + Send + 'static,
) -> impl Stream<Item = anyhow::Result<Vec<u8>>> + Send + 'static {
    let records = export.records().map(move |batch| {
        let mut out = Vec::new();
        for record in batch? {
            write(&record, &mut out)?;
        }
        Ok(out)
    });
    stream::iter([Ok(head)])
        .chain(records)
        .chain(stream::iter([Ok(end.to_vec())]))
}

/// Serialize a whole permissioned repo (spec §Repo serialization).
///
/// A STAR archive with the `atproto-space-repo` profile: the unsigned commit as
/// metadata, then every record in strict path order. The commit is vouched for
/// by the MAC header, not a signature. A client that asks for
/// `application/vnd.ipld.car` in `Accept` gets the earlier two-root CAR
/// (signed commit + index) instead.
#[tracing::instrument(skip_all)]
#[rocket::get("/xrpc/com.atproto.space.getRepo?<space>&<repo>")]
#[allow(clippy::too_many_arguments)]
pub async fn space_get_repo(
    space: String,
    repo: String,
    auth: SpaceExportAuth,
    want_mac: WantMacHeader,
    accept_signature: AcceptSignatureHeader,
    accept: Option<&rocket::http::Accept>,
    actor_store: &State<ActorStore>,
    blobstore_factory: &State<BlobstoreFactory>,
    account_manager: AccountManager,
    exports: &State<Exports>,
) -> Result<CarResponder, ApiError> {
    let SpaceExportAuth(auth) = auth;
    let space_id = parse_space_uri(&space)?;
    authorize_space_read(&auth, &space_id, &repo, &SpaceRequest::ReadSelf)?;
    let reader = open_local_repo(
        actor_store,
        blobstore_factory,
        &account_manager,
        &repo,
        is_space_user_or_admin(&auth, &repo),
    )
    .await?;
    // The caller is authorized by now, so a repo with no commit in this space
    // -- a member who has not written yet -- is the account's own state, and
    // answers `RepoNotFound`, the error the getRepo lexicon declares. Clients
    // read it as an empty repo; `SpaceNotFound` would read as being refused.
    // A deleted space answers `RepoNotFound` as well, from the read gate in
    // `readable_repo_state_in`, which `export_repo` reaches through
    // `live_repo_state_in`: the reference drops the `space_repo` row on
    // delete, so the repo is simply gone. That gate reads the store opened
    // just above -- the *repo owner's* -- and only the authority's store
    // carries a `space_def` row for the space, so the gate can answer at all
    // only when the repo being exported is the authority's own.
    //
    // A caller holding a space credential never reaches it, whosever repo
    // they name: `verify_space_credential_token` asks the **authority's**
    // store and refuses in the request guard, before this handler runs. The
    // name still matches, because `SpaceExportAuth` hands
    // `credential_refusal` the name `RepoNotFound`. Two paths, one answer,
    // for two different reasons.
    let accepts = |format: &str| {
        accept.is_some_and(|accept| {
            accept
                .media_types()
                .any(|media| format!("{}/{}", media.top(), media.sub()) == format)
        })
    };
    // Clients that name the space in the alpha's form, other than with a
    // signed credential, are from before the STAR archive.
    let predates_star = space_id.form == UriForm::Alpha
        && !matches!(&auth, SpaceReadAuth::Credential(credential) if credential.signed);
    let wants_car = accepts(CAR_CONTENT_TYPE) || (predates_star && !accepts(STAR_CONTENT_TYPE));
    let slot = exports.space_slot().await?;
    let export = reader
        .space
        .export_repo(&space_id.uri(), wants_car, EXPORT_DEADLINE, slot)
        .await
        .map_err(space_error)?;
    let hash = export.repo.hash();
    let rev = export.repo.rev.clone();
    let mut responder = if wants_car {
        let keypair = reader
            .keypair()
            .await
            .map_err(internal_error("missing actor keypair"))?;
        let commit = sign_commit(&keypair, &space_id.uri(), &repo, &rev, &hash)
            .map_err(internal_error("commit signing failed"))?;
        let head = repo_car_head(&commit, &export.index)
            .await
            .map_err(internal_error("car serialization failed"))?;
        let car = archive(head, export, &[], |record, out| {
            write_car_block(&Cid::from_str(&record.cid)?, &record.value, out);
            Ok(())
        });
        CarResponder::new(car, CAR_CONTENT_TYPE)
    } else {
        // A caller naming the space in the 0016 beta form gets the beta's
        // framed archive; an alpha caller gets the STAR-lite it reads.
        let framing = match space_id.form {
            UriForm::Beta => StarFraming::Framed,
            UriForm::Alpha => StarFraming::Unframed,
        };
        let metadata = repo_star_metadata(&space_id.display_uri(), &repo, &rev, &hash);
        let star = archive(
            star_head(&metadata),
            export,
            star_end(framing),
            move |record, out| {
                let path = format!("{}/{}", record.collection, record.rkey);
                write_star_pair(framing, &path, &record.value, out);
                Ok(())
            },
        );
        CarResponder::new(star, STAR_CONTENT_TYPE)
    };

    // Compute MAC if requested (MAC authenticates the commit, not the archive)
    if let Some(ref want) = want_mac.0 {
        // Validate MAC type matches method
        if want.mac_type != MacType::Commit {
            return Err(ApiError::BadRequest(
                "MacTypeMismatch".to_string(),
                format!(
                    "getRepo requires type=\"atproto-space-repo\", got {:?}",
                    want.mac_type
                ),
            ));
        }

        // MAC under the author's `#atproto_kem` key; an account that has none
        // yet answers without a MAC.
        let kem_provider = ActorKemKeys(actor_store);
        if let Ok(mac) = compute_response_mac(
            &kem_provider,
            want,
            &repo,
            &space,
            &repo,
            Some(&rev),
            Some(&hash),
            None,
            None,
        )
        .await
        {
            responder = responder.with_mac(mac, want.mac_type, want.version);
        }
    }

    // The 0016 beta MAC covers the commit, named as the caller named the
    // space, as the STAR archive's metadata names it.
    let fields = CommitFields {
        ver: i64::from(COMMIT_VERSION),
        repo: repo.clone(),
        space: space_id.display_uri(),
        rev: rev.clone(),
        data: hash,
    };
    let beta = beta_mac(
        actor_store,
        &repo,
        &accept_signature,
        auth.must_ask_for_mac(),
        MacProfile::Commit,
        |request, secret| commit_mac_headers(&fields, request, secret),
    )
    .await?;
    responder = responder.with_beta(beta);

    Ok(responder)
}
