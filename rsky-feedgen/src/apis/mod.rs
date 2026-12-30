use crate::db::*;
use crate::models::create_request::CreateRecord;
use crate::models::Lexicon::{AppBskyFeedFollow, AppBskyFeedLike, AppBskyFeedPost};
use crate::models::*;
use crate::{FeedGenConfig, ReadReplicaConn, WriteDbConn};
use chrono::offset::Utc as UtcOffset;
use chrono::{DateTime, NaiveDateTime, Utc};
use diesel::dsl::sql;
use diesel::pg::Pg;
use diesel::prelude::*;
use diesel::sql_query;
use diesel::sql_types::{Array, Bool, Nullable, Text};
use diesel_full_text_search::*;
use moka::future::Cache;
use once_cell::sync::Lazy;
use rand::Rng;
use regex::Regex;
use rocket::State;
use rsky_common::env::{env_bool, env_int};
use rsky_common::explicit_slurs::contains_explicit_slurs;
use rsky_lexicon::app::bsky::embed::gallery::GalleryItem;
use rsky_lexicon::app::bsky::embed::{Embeds, MediaUnion};
use rsky_lexicon::app::bsky::feed::PostLabels;
use std::collections::HashSet;
use std::time::{Duration, SystemTime};

#[allow(deprecated)]
pub async fn get_posts_by_membership(
    lang: Option<String>,
    limit: Option<i64>,
    params_cursor: Option<&str>,
    only_posts: bool,
    list: String,
    hashtags: Vec<String>,
    connection: ReadReplicaConn,
    config: &State<FeedGenConfig>,
) -> Result<AlgoResponse, ValidationErrorMessageResponse> {
    use crate::schema::membership::dsl as MembershipSchema;
    use crate::schema::post::dsl as PostSchema;

    let show_sponsored_post = config.show_sponsored_post.clone();
    let sponsored_post_uri = config.sponsored_post_uri.clone();
    let sponsored_post_probability = config.sponsored_post_probability.clone();

    let params_cursor = match params_cursor {
        None => None,
        Some(params_cursor) => Some(params_cursor.to_string()),
    };
    let result = connection
        .run(move |conn| {
            let mut query = PostSchema::post
                .left_join(
                    MembershipSchema::membership.on(PostSchema::author
                        .eq(MembershipSchema::did)
                        .and(MembershipSchema::list.eq(list.clone()))
                        .and(MembershipSchema::included.eq(true))),
                )
                .limit(limit.unwrap_or(30))
                .select(Post::as_select())
                .order((PostSchema::createdAt.desc(), PostSchema::cid.desc()))
                .into_boxed();

            if let Some(lang) = lang {
                query = query.filter(PostSchema::lang.like(format!("%{}%", lang)));
            }

            if let Some(cursor_str) = params_cursor {
                let v = cursor_str
                    .split("::")
                    .take(2)
                    .map(String::from)
                    .collect::<Vec<_>>();
                if let [created_at_c, cid_c] = &v[..] {
                    if let Ok(timestamp) = created_at_c.parse::<i64>() {
                        let nanoseconds = 230 * 1000000;
                        let datetime = DateTime::<Utc>::from_utc(
                            NaiveDateTime::from_timestamp(timestamp / 1000, nanoseconds),
                            Utc,
                        );
                        query = query.filter(
                            PostSchema::createdAt.lt(datetime).or(PostSchema::createdAt
                                .eq(datetime)
                                .and(PostSchema::cid.lt(cid_c.to_owned()))),
                        );
                    }
                } else {
                    let validation_error = ValidationErrorMessageResponse {
                        code: Some(ErrorCode::ValidationError),
                        message: Some("malformed cursor".into()),
                    };
                    return Err(validation_error);
                }
            }
            if only_posts {
                query = query
                    .filter(PostSchema::replyParent.is_null())
                    .filter(PostSchema::replyRoot.is_null());
            }

            // Adjust the filtering logic
            if hashtags.is_empty() {
                // No hashtags provided, include only posts where author is in the list
                query = query.filter(MembershipSchema::did.is_not_null());
            } else {
                let hashtags_formatted: Vec<String> = hashtags
                    .iter()
                    .map(|hashtag| format!("#{}", hashtag))
                    .collect();
                let hashtag_tsquery = to_tsquery(hashtags_formatted.join(" | "));
                query = query.filter(
                    MembershipSchema::did
                        .is_not_null()
                        .or(to_tsvector(PostSchema::text).matches(hashtag_tsquery)),
                );
            }

            let results = query.load(conn).expect("Error loading post records");

            let mut post_results = Vec::new();
            let mut cursor: Option<String> = None;

            if let Some(last_post) = results.last() {
                let timestamp_millis = last_post.indexed_at.timestamp_millis();
                cursor = Some(format!("{}::{}", timestamp_millis, last_post.cid));
            }

            results
                .into_iter()
                .map(|result| {
                    let post_result = PostResult { post: result.uri };
                    post_results.push(post_result);
                })
                .for_each(drop);

            // Insert the sponsored post if the conditions are met
            if show_sponsored_post && post_results.len() >= 3 && !sponsored_post_uri.is_empty() {
                // Generate a random chance to include the sponsored post based on probability
                let mut rng = rand::thread_rng();
                let random_chance: f64 = rng.gen();

                // Only include the sponsored post if random chance is below the specified probability
                if random_chance < sponsored_post_probability {
                    // Generate a random index to insert the sponsored post (ensure it's not the last position)
                    let replace_index = rng.gen_range(0..(post_results.len() - 1));

                    // Replace a random post with the sponsored post
                    post_results[replace_index] = PostResult {
                        post: sponsored_post_uri.clone(),
                    };
                }
            }

            let new_response = AlgoResponse {
                cursor,
                feed: post_results,
            };
            Ok(new_response)
        })
        .await;

    result
}

#[derive(Clone)]
pub enum TrendingMedia {
    OnlyVideo,
    OnlyImage,
}

#[derive(Clone, Debug, PartialEq)]
struct TrendingCursor {
    indexed_at: String,
    cid: String,
}

const MAX_CURSOR_MILLIS: i64 = 253_402_300_799_999;

fn malformed_cursor() -> ValidationErrorMessageResponse {
    ValidationErrorMessageResponse {
        code: Some(ErrorCode::ValidationError),
        message: Some("malformed cursor".into()),
    }
}

fn parse_trending_cursor(
    cursor: Option<&str>,
) -> Result<Option<TrendingCursor>, ValidationErrorMessageResponse> {
    let Some(cursor) = cursor else {
        return Ok(None);
    };
    let (millis, cid) = cursor.split_once("::").ok_or_else(malformed_cursor)?;
    let millis = millis.parse::<i64>().map_err(|_| malformed_cursor())?;
    if !(0..=MAX_CURSOR_MILLIS).contains(&millis)
        || cid.is_empty()
        || !cid.bytes().all(|byte| byte.is_ascii_alphanumeric())
    {
        return Err(malformed_cursor());
    }
    let indexed_at =
        DateTime::<Utc>::from_timestamp(millis / 1000, 230_000_000).ok_or_else(malformed_cursor)?;
    Ok(Some(TrendingCursor {
        indexed_at: indexed_at.format("%Y-%m-%d %H:%M:%S%.3f").to_string(),
        cid: cid.to_string(),
    }))
}

fn trending_query(
    has_cursor: bool,
    media: Option<&TrendingMedia>,
    percentile: f64,
    limit: i64,
) -> String {
    let (base_time_clause, cursor_filter) = if has_cursor {
        (
            "$1",
            "AND ((\"indexedAt\" < $1::timestamp) OR (\"indexedAt\" = $1::timestamp AND cid < $2))",
        )
    } else {
        ("CURRENT_TIMESTAMP", "")
    };
    let media_join = match media {
        Some(TrendingMedia::OnlyImage) => "JOIN image i ON p.uri = i.\"postUri\"",
        Some(TrendingMedia::OnlyVideo) => "JOIN video v ON p.uri = v.\"postUri\"",
        None => "",
    };

    // We add an extra CTE "filtered_posts" that discards rows where like_count is <= 1.
    format!(
        "WITH recent_likes AS (
        SELECT l.\"subjectUri\", COUNT(*) AS like_count
        FROM public.like l
        INNER JOIN public.membership m ON l.author = m.did
        WHERE l.\"indexedAt\" >= ({base_time_clause}::timestamp - INTERVAL '12 hours')
          AND m.list = 'blacksky' 
          AND m.included = true
        GROUP BY l.\"subjectUri\"
        HAVING COUNT(*) > 1
    ), recent_quotes AS (
        SELECT \"quoteUri\" as \"subjectUri\", COUNT(*) * 3 AS quote_score
        FROM post
        WHERE \"quoteUri\" IS NOT NULL
          AND \"indexedAt\" >= ({base_time_clause}::timestamp - INTERVAL '12 hours')
        GROUP BY \"quoteUri\"
    ), combined_engagement AS (
        SELECT \"subjectUri\", like_count AS engagement_score
        FROM recent_likes
        UNION ALL
        SELECT \"subjectUri\", quote_score AS engagement_score  
        FROM recent_quotes
    ), aggregated_engagement AS (
        SELECT \"subjectUri\", SUM(engagement_score) AS total_engagement
        FROM combined_engagement
        GROUP BY \"subjectUri\"
    ), posts_with_engagement AS (
        SELECT p.*, COALESCE(e.total_engagement, 0) AS engagement_score
        FROM post p
        {media_join}
        INNER JOIN aggregated_engagement e ON e.\"subjectUri\" = p.uri
        WHERE p.\"indexedAt\" >= ({base_time_clause}::timestamp - INTERVAL '1 day')
          AND COALESCE(array_length(p.labels, 1), 0) = 0
    ), ranked_posts AS (
        SELECT *,
               PERCENT_RANK() OVER (ORDER BY engagement_score) AS percentile_rank
        FROM posts_with_engagement
    )
    SELECT uri, cid, \"replyParent\", \"replyRoot\", \"indexedAt\", prev, sequence,
           text, lang, author, \"externalUri\", \"externalTitle\", \"externalDescription\", 
           \"externalThumb\", \"quoteCid\", \"quoteUri\", \"createdAt\", labels
    FROM ranked_posts
    WHERE percentile_rank >= {percentile:.4}
      {cursor_filter}
    ORDER BY \"indexedAt\" DESC, cid DESC
    LIMIT {limit};"
    )
}

fn load_trending(
    conn: &mut PgConnection,
    query: String,
    cursor: Option<TrendingCursor>,
) -> AlgoResponse {
    let query = sql_query(query).into_boxed::<Pg>();
    let query = match cursor {
        Some(cursor) => query
            .bind::<Text, _>(cursor.indexed_at)
            .bind::<Text, _>(cursor.cid),
        None => query,
    };
    let results = query
        .load::<Post>(conn)
        .expect("Error loading post records");

    let cursor = results.last().map(|last_post| {
        format!(
            "{}::{}",
            last_post.indexed_at.timestamp_millis(),
            last_post.cid
        )
    });
    let feed = results
        .into_iter()
        .map(|post| PostResult { post: post.uri })
        .collect();

    AlgoResponse { cursor, feed }
}

pub async fn get_blacksky_trending(
    limit: Option<i64>,
    params_cursor: Option<&str>,
    connection: ReadReplicaConn,
    config: &FeedGenConfig,
    media: Option<TrendingMedia>,
) -> Result<AlgoResponse, ValidationErrorMessageResponse> {
    let cursor = parse_trending_cursor(params_cursor)?;

    // Compute a random percentile threshold between trending_percentile_min and 1.0.
    let random_percentile: f64 = rand::thread_rng().gen_range(config.trending_percentile_min..=1.0);
    let query = trending_query(
        cursor.is_some(),
        media.as_ref(),
        random_percentile,
        limit.unwrap_or(30),
    );

    Ok(connection
        .run(move |conn| load_trending(conn, query, cursor))
        .await)
}

// Global cache using Moka. Keys are strings (derived from query parameters) and
// values are AlgoResponse.
static TRENDING_CACHE: Lazy<Cache<String, AlgoResponse>> = Lazy::new(|| {
    Cache::builder()
        .max_capacity(env_int("FEEDGEN_TRENDING_CACHE_CAPACITY").unwrap_or(100) as u64)
        .time_to_live(Duration::from_secs(
            env_int("FEEDGEN_TRENDING_CACHE_TTL").unwrap_or(2) as u64,
        ))
        .build()
});

// Build a cache key from the parameters.
fn build_trending_cache_key(
    limit: Option<i64>,
    params_cursor: Option<&str>,
    media: Option<TrendingMedia>,
) -> String {
    let media_str = match media {
        Some(TrendingMedia::OnlyImage) => "OnlyImage",
        Some(TrendingMedia::OnlyVideo) => "OnlyVideo",
        None => "None",
    };
    format!(
        "limit:{}|cursor:{}|media:{}",
        limit.unwrap_or(30),
        params_cursor.unwrap_or(""),
        media_str
    )
}

// Cached version of get_blacksky_trending.
pub async fn get_blacksky_trending_cached(
    limit: Option<i64>,
    params_cursor: Option<&str>,
    connection: ReadReplicaConn,
    config: &FeedGenConfig,
    media: Option<TrendingMedia>,
) -> Result<AlgoResponse, ValidationErrorMessageResponse> {
    let cache_key = build_trending_cache_key(limit, params_cursor, media.clone());
    // Try to retrieve the result from the cache.
    if let Some(cached_response) = TRENDING_CACHE.get(&cache_key).await {
        return Ok(cached_response);
    }
    // If not found, compute the result.
    let result = get_blacksky_trending(limit, params_cursor, connection, config, media).await?;
    // Insert the computed result into the cache.
    TRENDING_CACHE.insert(cache_key, result.clone()).await;
    Ok(result)
}

#[allow(deprecated)]
pub async fn get_all_posts(
    lang: Option<String>,
    limit: Option<i64>,
    params_cursor: Option<&str>,
    only_posts: bool,
    connection: ReadReplicaConn,
    config: &State<FeedGenConfig>,
) -> Result<AlgoResponse, ValidationErrorMessageResponse> {
    use crate::schema::post::dsl as PostSchema;
    use chrono::Timelike;
    use chrono_tz::America::New_York;

    let show_sponsored_post = config.show_sponsored_post.clone();
    let sponsored_post_uri = config.sponsored_post_uri.clone();
    let sponsored_post_probability = config.sponsored_post_probability.clone();
    let blackout_enabled = env_bool("FEEDGEN_MEDIA_BLACKOUT_ENABLED").unwrap_or(false);
    let blackout_start_hour = env_int("FEEDGEN_MEDIA_BLACKOUT_START").unwrap_or(22) as u32;
    let blackout_end_hour = env_int("FEEDGEN_MEDIA_BLACKOUT_END").unwrap_or(4) as u32;
    let params_cursor = params_cursor.map(|s| s.to_string());

    let result = connection
        .run(move |conn| {
            let mut query = PostSchema::post
                .limit(limit.unwrap_or(30))
                .select(Post::as_select())
                .order((PostSchema::createdAt.desc(), PostSchema::cid.desc()))
                .filter(sql::<Bool>("COALESCE(array_length(labels, 1), 0) = 0"))
                .into_boxed();

            // Apply the media exclusion filters only if blackout is enabled, and we're within the blackout period.
            if blackout_enabled {
                let now_et = Utc::now().with_timezone(&New_York);
                let now_hour = now_et.hour();

                let in_blackout = if blackout_start_hour < blackout_end_hour {
                    now_hour >= blackout_start_hour && now_hour < blackout_end_hour
                } else {
                    // For periods spanning midnight, e.g. 22:00 to 04:00.
                    now_hour >= blackout_start_hour || now_hour < blackout_end_hour
                };

                if in_blackout {
                    query = query
                        .filter(sql::<Bool>(
                            "NOT EXISTS (SELECT 1 FROM image WHERE image.\"postUri\" = post.uri)",
                        ))
                        .filter(sql::<Bool>(
                            "NOT EXISTS (SELECT 1 FROM video WHERE video.\"postUri\" = post.uri)",
                        ));
                }
            }

            if let Some(lang) = lang {
                query = query.filter(PostSchema::lang.like(format!("%{}%", lang)));
            }

            if let Some(cursor_str) = params_cursor {
                let v = cursor_str
                    .split("::")
                    .take(2)
                    .map(String::from)
                    .collect::<Vec<_>>();
                if let [created_at_c, cid_c] = &v[..] {
                    if let Ok(timestamp) = created_at_c.parse::<i64>() {
                        let nanoseconds = 230 * 1000000;
                        let datetime = DateTime::<Utc>::from_utc(
                            NaiveDateTime::from_timestamp(timestamp / 1000, nanoseconds),
                            Utc,
                        );
                        query = query.filter(
                            PostSchema::createdAt.lt(datetime).or(PostSchema::createdAt
                                .eq(datetime)
                                .and(PostSchema::cid.lt(cid_c.to_owned()))),
                        );
                    }
                } else {
                    let validation_error = ValidationErrorMessageResponse {
                        code: Some(ErrorCode::ValidationError),
                        message: Some("malformed cursor".into()),
                    };
                    return Err(validation_error);
                }
            }

            if only_posts {
                query = query
                    .filter(PostSchema::replyParent.is_null())
                    .filter(PostSchema::replyRoot.is_null());
            }
            let results = query.load(conn).expect("Error loading post records");

            let mut post_results = Vec::new();
            let mut cursor: Option<String> = None;

            // Set the cursor
            if let Some(last_post) = results.last() {
                let timestamp_millis = last_post.indexed_at.timestamp_millis();
                cursor = Some(format!("{}::{}", timestamp_millis, last_post.cid));
            }

            for result in results {
                post_results.push(PostResult { post: result.uri });
            }

            // Insert the sponsored post if the conditions are met
            if show_sponsored_post && post_results.len() >= 3 && !sponsored_post_uri.is_empty() {
                // Generate a random chance to include the sponsored post based on probability
                let mut rng = rand::thread_rng();
                let random_chance: f64 = rng.gen();

                // Only include the sponsored post if random chance is below the specified probability
                if random_chance < sponsored_post_probability {
                    // Generate a random index to insert the sponsored post (ensure it's not the last position)
                    let replace_index = rng.gen_range(0..(post_results.len() - 1));

                    // Replace a random post with the sponsored post
                    post_results[replace_index] = PostResult {
                        post: sponsored_post_uri.clone(),
                    };
                }
            }

            let new_response = AlgoResponse {
                cursor,
                feed: post_results,
            };
            Ok(new_response)
        })
        .await;

    result
}

pub fn is_included(
    dids: Vec<&String>,
    conn: &mut PgConnection,
) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    use crate::schema::membership::dsl::*;

    let result = membership
        .filter(did.eq_any(dids))
        .filter(included.eq(true))
        .select(Membership::as_select())
        .load(conn)?;

    Ok(result.into_iter().map(|m| m.list).collect::<Vec<String>>())
}

pub fn is_excluded(
    dids: Vec<&String>,
    conn: &mut PgConnection,
) -> Result<bool, Box<dyn std::error::Error>> {
    use crate::schema::membership::dsl::*;

    let result = membership
        .filter(did.eq_any(dids))
        .filter(excluded.eq(true))
        .limit(1)
        .select(Membership::as_select())
        .load(conn)?;

    if result.len() > 0 {
        Ok(result[0].excluded)
    } else {
        Ok(false)
    }
}

fn extract_hashtags(input: &str) -> HashSet<&str> {
    // Define the regex as a Lazy static variable
    static RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"\#[a-zA-Z][0-9a-zA-Z_]*").unwrap());

    // Use the regex to find hashtags in the input
    RE.find_iter(input).map(|mat| mat.as_str()).collect()
}

pub async fn queue_creation(
    lex: String,
    body: Vec<CreateRequest>,
    connection: WriteDbConn,
) -> Result<(), String> {
    use crate::schema::follow::dsl as FollowSchema;
    use crate::schema::image::dsl as ImageSchema;
    use crate::schema::like::dsl as LikeSchema;
    use crate::schema::membership::dsl as MembershipSchema;
    use crate::schema::post::dsl as PostSchema;
    use crate::schema::video::dsl as VideoSchema;

    let result = connection.run( move |conn| {
        if lex == "posts" {
            let mut new_posts = Vec::new();
            let mut new_members = Vec::new();
            let mut new_images = Vec::new();
            let mut new_videos = Vec::new();
            let mut members_to_rm = Vec::new();

            body
                .into_iter()
                .map(|req| {
                    let system_time = SystemTime::now();
                    let dt: DateTime<UtcOffset> = system_time.into();
                    // let mut root_author = String::new();
                    let member_of = is_included(vec![&req.author].into(), conn).unwrap_or_else(|_| vec![]);
                    let is_blocked = is_excluded(vec![&req.author].into(), conn).unwrap_or(false);
                    let mut post_text = String::new();
                    let mut post_text_original = String::new();
                    let mut post_images = Vec::new();
                    let mut post_videos = Vec::new();
                    let mut new_post = Post {
                        uri: req.uri.clone(),
                        cid: req.cid,
                        reply_parent: None,
                        reply_root: None,
                        indexed_at: dt,
                        prev: req.prev,
                        sequence: req.sequence,
                        text: None,
                        lang: None,
                        author: req.author.clone(),
                        external_uri: None,
                        external_title: None,
                        external_description: None,
                        external_thumb: None,
                        quote_cid: None,
                        quote_uri: None,
                        created_at: dt, // use now() as a default
                        labels: vec![]
                    };

                    if let CreateRecord::Lexicon(AppBskyFeedPost(post_record)) = req.record {
                        post_text_original = post_record.text.clone();
                        post_text = post_record.text.to_lowercase();
                        new_post.created_at = post_record.created_at.clone();
                        // If posts are received out of order, use indexed_at
                        // mainly capturing created_at for back_dated posts
                        if new_post.created_at > new_post.indexed_at {
                            new_post.created_at = new_post.indexed_at.clone();
                        }
                        if let Some(reply) = post_record.reply {
                            //root_author = reply.root.uri[5..37].into();
                            new_post.reply_parent = Some(reply.parent.uri);
                            new_post.reply_root = Some(reply.root.uri);
                        }
                        if let Some(langs) = post_record.langs {
                            new_post.lang = Some(langs.join(","));
                        }
                        if let Some(PostLabels::SelfLabels(self_labels)) = post_record.labels {
                            new_post.labels = self_labels.values.into_iter().map(|self_label| Some(self_label.val)).collect::<Vec<Option<String>>>();
                        }
                        let mut post_gallery_images = Vec::new();
                        if let Some(embed) = post_record.embed {
                            match embed {
                                Embeds::Images(e) => {
                                    for image in e.images {
                                        let labels: Vec<Option<String>> = vec![];
                                        match (&image.image.cid, image.image.r#ref) {
                                            (Some(image_cid), _) => {
                                                let new_image = (
                                                    ImageSchema::cid.eq(image_cid.clone()),
                                                    ImageSchema::alt.eq(image.alt),
                                                    ImageSchema::postCid.eq(new_post.cid.clone()),
                                                    ImageSchema::postUri.eq(new_post.uri.clone()),
                                                    ImageSchema::indexedAt.eq(new_post.indexed_at.clone()),
                                                    ImageSchema::createdAt.eq(new_post.created_at.clone()),
                                                    ImageSchema::labels.eq(labels),
                                                );
                                                post_images.push(new_image);
                                            },
                                            (_, Some(image_ref)) => {
                                                let new_image = (
                                                    ImageSchema::cid.eq(image_ref.to_string()),
                                                    ImageSchema::alt.eq(image.alt),
                                                    ImageSchema::postCid.eq(new_post.cid.clone()),
                                                    ImageSchema::postUri.eq(new_post.uri.clone()),
                                                    ImageSchema::indexedAt.eq(new_post.indexed_at.clone()),
                                                    ImageSchema::createdAt.eq(new_post.created_at.clone()),
                                                    ImageSchema::labels.eq(labels),
                                                );
                                                post_images.push(new_image);
                                            },
                                            _ => eprintln!("Unknown image type: {image:?}")
                                        }
                                    }
                                },
                                Embeds::Video(ref e) => {
                                    let labels: Vec<Option<String>> = vec![];
                                    match (&e.video.cid, e.video.r#ref) {
                                        (Some(video_cid), _) => {
                                            let new_video = (
                                                VideoSchema::cid.eq(video_cid.clone()),
                                                VideoSchema::alt.eq(e.alt.clone()),
                                                VideoSchema::postCid.eq(new_post.cid.clone()),
                                                VideoSchema::postUri.eq(new_post.uri.clone()),
                                                VideoSchema::indexedAt.eq(new_post.indexed_at.clone()),
                                                VideoSchema::createdAt.eq(new_post.created_at.clone()),
                                                VideoSchema::labels.eq(labels),
                                            );
                                            post_videos.push(new_video);
                                        },
                                        (_, Some(video_ref)) => {
                                            let new_video = (
                                                VideoSchema::cid.eq(video_ref.to_string()),
                                                VideoSchema::alt.eq(e.alt.clone()),
                                                VideoSchema::postCid.eq(new_post.cid.clone()),
                                                VideoSchema::postUri.eq(new_post.uri.clone()),
                                                VideoSchema::indexedAt.eq(new_post.indexed_at.clone()),
                                                VideoSchema::createdAt.eq(new_post.created_at.clone()),
                                                VideoSchema::labels.eq(labels),
                                            );
                                            post_videos.push(new_video);
                                        },
                                        _ => eprintln!("Unknown video type: {e:?}")
                                    };
                                }
                                Embeds::RecordWithMedia(e) => {
                                    new_post.quote_cid = Some(e.record.record.cid);
                                    new_post.quote_uri = Some(e.record.record.uri);
                                    match e.media {
                                        MediaUnion::Images(m) => {
                                            for image in m.images {
                                                let labels: Vec<Option<String>> = vec![];
                                                match (&image.image.cid, image.image.r#ref) {
                                                    (Some(image_cid), _) => {
                                                        let new_image = (
                                                            ImageSchema::cid.eq(image_cid.clone()),
                                                            ImageSchema::alt.eq(image.alt),
                                                            ImageSchema::postCid.eq(new_post.cid.clone()),
                                                            ImageSchema::postUri.eq(new_post.uri.clone()),
                                                            ImageSchema::indexedAt.eq(new_post.indexed_at.clone()),
                                                            ImageSchema::createdAt.eq(new_post.created_at.clone()),
                                                            ImageSchema::labels.eq(labels),
                                                        );
                                                        post_images.push(new_image);
                                                    },
                                                    (_, Some(image_ref)) => {
                                                        let new_image = (
                                                            ImageSchema::cid.eq(image_ref.to_string()),
                                                            ImageSchema::alt.eq(image.alt),
                                                            ImageSchema::postCid.eq(new_post.cid.clone()),
                                                            ImageSchema::postUri.eq(new_post.uri.clone()),
                                                            ImageSchema::indexedAt.eq(new_post.indexed_at.clone()),
                                                            ImageSchema::createdAt.eq(new_post.created_at.clone()),
                                                            ImageSchema::labels.eq(labels),
                                                        );
                                                        post_images.push(new_image);
                                                    },
                                                    _ => eprintln!("Unknown image type: {image:?}")
                                                }
                                            }
                                        },
                                        MediaUnion::Video(ref v) => {
                                            let labels: Vec<Option<String>> = vec![];
                                            match (&v.video.cid, v.video.r#ref) {
                                                (Some(video_cid), _) => {
                                                    let new_video = (
                                                        VideoSchema::cid.eq(video_cid.clone()),
                                                        VideoSchema::alt.eq(v.alt.clone()),
                                                        VideoSchema::postCid.eq(new_post.cid.clone()),
                                                        VideoSchema::postUri.eq(new_post.uri.clone()),
                                                        VideoSchema::indexedAt.eq(new_post.indexed_at.clone()),
                                                        VideoSchema::createdAt.eq(new_post.created_at.clone()),
                                                        VideoSchema::labels.eq(labels),
                                                    );
                                                    post_videos.push(new_video);
                                                },
                                                (_, Some(video_ref)) => {
                                                    let new_video = (
                                                        VideoSchema::cid.eq(video_ref.to_string()),
                                                        VideoSchema::alt.eq(v.alt.clone()),
                                                        VideoSchema::postCid.eq(new_post.cid.clone()),
                                                        VideoSchema::postUri.eq(new_post.uri.clone()),
                                                        VideoSchema::indexedAt.eq(new_post.indexed_at.clone()),
                                                        VideoSchema::createdAt.eq(new_post.created_at.clone()),
                                                        VideoSchema::labels.eq(labels),
                                                    );
                                                    post_videos.push(new_video);
                                                },
                                                _ => eprintln!("Unknown video type: {v:?}")
                                            };
                                        }
                                        MediaUnion::Gallery(m) => post_gallery_images.extend(m.items),
                                        MediaUnion::External(e) => {
                                            new_post.external_uri = Some(e.external.uri);
                                            new_post.external_title = Some(e.external.title);
                                            new_post.external_description = Some(e.external.description);
                                            if let Some(thumb_blob) = e.external.thumb {
                                                if let Some(thumb_cid) = thumb_blob.cid {
                                                    new_post.external_thumb = Some(thumb_cid);
                                                };
                                            };
                                        },
                                    }
                                },
                                Embeds::External(e) => {
                                    new_post.external_uri = Some(e.external.uri);
                                    new_post.external_title = Some(e.external.title);
                                    new_post.external_description = Some(e.external.description);
                                    if let Some(thumb_blob) = e.external.thumb {
                                        if let Some(thumb_cid) = thumb_blob.cid {
                                            new_post.external_thumb = Some(thumb_cid);
                                        };
                                    };
                                },
                                Embeds::Record(e) => {
                                    new_post.quote_cid = Some(e.record.cid);
                                    new_post.quote_uri = Some(e.record.uri);
                                },
                                Embeds::Gallery(e) => post_gallery_images.extend(e.items),
                            }
                        }
                        for GalleryItem::Image(image) in post_gallery_images {
                            let labels: Vec<Option<String>> = vec![];
                            let image_cid = image.image.cid.or(image.image.r#ref.map(|image_ref| image_ref.to_string()));
                            match image_cid {
                                Some(image_cid) => post_images.push((
                                    ImageSchema::cid.eq(image_cid),
                                    ImageSchema::alt.eq(image.alt),
                                    ImageSchema::postCid.eq(new_post.cid.clone()),
                                    ImageSchema::postUri.eq(new_post.uri.clone()),
                                    ImageSchema::indexedAt.eq(new_post.indexed_at.clone()),
                                    ImageSchema::createdAt.eq(new_post.created_at.clone()),
                                    ImageSchema::labels.eq(labels),
                                )),
                                None => eprintln!("Gallery image without a cid in {}", new_post.uri),
                            }
                        }
                    }

                    let hashtags = extract_hashtags(&post_text);
                    new_post.text = Some(post_text_original.clone());
                    if (!member_of.is_empty() ||
                        hashtags.contains("#blacksky") ||
                        hashtags.contains("#blackhairsky") ||
                        hashtags.contains("#afrolatinsky") ||
                        hashtags.contains("#addtoafrolatinsky") ||
                        hashtags.contains("#locsky") ||
                        hashtags.contains("#blackbluesky") ||
                        hashtags.contains("#blacktechsky") ||
                        hashtags.contains("#nbablacksky") ||
                        hashtags.contains("#addtoblacksky") ||
                        hashtags.contains("#blackademics") ||
                        hashtags.contains("#addtoblackskytravel") ||
                        hashtags.contains("#blackskytravel") ||
                        hashtags.contains("#addtoblackmedsky") ||
                        hashtags.contains("#blackmedsky") ||
                        hashtags.contains("#addtoblackedusky") ||
                        hashtags.contains("#blackedusky")) &&
                        !is_blocked &&
                        !hashtags.contains("#private") &&
                        !hashtags.contains("#nofeed") &&
                        !hashtags.contains("#removefromblacksky") &&
                        hashtags.len() < env_int("FEEDGEN_HASHTAG_LIMIT").unwrap_or(4) &&
                        !contains_explicit_slurs(post_text_original.as_str()) {
                        let uri_ = &new_post.uri;
                        let seq_ = &new_post.sequence;
                        println!("Sequence: {seq_:?} | Uri: {uri_:?} | Member: {member_of:?} | Hashtags: {hashtags:?}");

                        let new_post = (
                            PostSchema::uri.eq(new_post.uri),
                            PostSchema::cid.eq(new_post.cid),
                            PostSchema::replyParent.eq(new_post.reply_parent),
                            PostSchema::replyRoot.eq(new_post.reply_root),
                            PostSchema::indexedAt.eq(new_post.indexed_at),
                            PostSchema::prev.eq(new_post.prev),
                            PostSchema::sequence.eq(new_post.sequence),
                            PostSchema::text.eq(new_post.text),
                            PostSchema::lang.eq(new_post.lang),
                            PostSchema::author.eq(new_post.author),
                            PostSchema::externalUri.eq(new_post.external_uri),
                            PostSchema::externalTitle.eq(new_post.external_title),
                            PostSchema::externalDescription.eq(new_post.external_description),
                            PostSchema::externalThumb.eq(new_post.external_thumb),
                            PostSchema::quoteCid.eq(new_post.quote_cid),
                            PostSchema::quoteUri.eq(new_post.quote_uri),
                            PostSchema::createdAt.eq(new_post.created_at),
                            PostSchema::labels.eq(new_post.labels),
                        );
                        new_posts.push(new_post);
                        new_images.extend(post_images);
                        new_videos.extend(post_videos);

                        if hashtags.contains("#addtoblacksky") && !member_of.contains(&"blacksky".to_string()) {
                            println!("New Blacksky member: {:?}", &req.author);
                            let new_member = (
                                MembershipSchema::did.eq(req.author.clone()),
                                MembershipSchema::included.eq(true),
                                MembershipSchema::excluded.eq(false),
                                MembershipSchema::list.eq("blacksky")
                            );
                            new_members.push(new_member);
                        }
                        if hashtags.contains("#addtoafrolatinsky") && !member_of.contains(&"blacksky".to_string()) {
                            println!("New Blacksky member (AfroLatinsky): {:?}", &req.author);
                            let new_member = (
                                MembershipSchema::did.eq(req.author.clone()),
                                MembershipSchema::included.eq(true),
                                MembershipSchema::excluded.eq(false),
                                MembershipSchema::list.eq("blacksky")
                            );
                            new_members.push(new_member);
                        }
                        if hashtags.contains("#addtoblackskytravel") && !member_of.contains(&"blacksky-travel".to_string()) {
                            println!("New BlackskyTravel member: {:?}", &req.author);
                            let new_member = (
                                MembershipSchema::did.eq(req.author.clone()),
                                MembershipSchema::included.eq(true),
                                MembershipSchema::excluded.eq(false),
                                MembershipSchema::list.eq("blacksky-travel")
                            );
                            new_members.push(new_member);
                        }
                        if hashtags.contains("#addtoblackmedsky") && !member_of.contains(&"blacksky-med".to_string()) {
                            println!("New BlackMedSky member: {:?}", &req.author);
                            let new_member = (
                                MembershipSchema::did.eq(req.author.clone()),
                                MembershipSchema::included.eq(true),
                                MembershipSchema::excluded.eq(false),
                                MembershipSchema::list.eq("blacksky-med")
                            );
                            new_members.push(new_member);
                        }
                        if hashtags.contains("#addtoblackedusky") && !member_of.contains(&"blacksky-scholastic".to_string()) {
                            println!("New BlackEduSky member: {:?}", &req.author);
                            let new_member = (
                                MembershipSchema::did.eq(req.author.clone()),
                                MembershipSchema::included.eq(true),
                                MembershipSchema::excluded.eq(false),
                                MembershipSchema::list.eq("blacksky-scholastic")
                            );
                            new_members.push(new_member);
                        }
                        /* TEMP REMOVING THIS FEATURE AS IT'S CREATING SPAM
                        if hashtags.contains("#addtoblacksky") &&
                            !member_of.is_empty() &&
                            !root_author.is_empty() {
                            println!("New member: {:?}", &root_author);
                            let new_member = (
                                MembershipSchema::did.eq(root_author),
                                MembershipSchema::included.eq(true),
                                MembershipSchema::excluded.eq(false),
                                MembershipSchema::list.eq("blacksky")
                            );
                            new_members.push(new_member);
                        }*/
                    }
                    if !member_of.is_empty() &&
                        hashtags.contains("#removefromblacksky") {
                        println!("Removing member: {:?}", &req.author);
                        members_to_rm.push(req.author.clone());
                    }
                })
                .for_each(drop);

            if !new_posts.is_empty() {
                diesel::insert_into(PostSchema::post)
                    .values(&new_posts)
                    .on_conflict(PostSchema::uri)
                    .do_nothing()
                    .execute(conn)
                    .expect("Error inserting post records");
            }
            if !new_images.is_empty() {
                diesel::insert_into(ImageSchema::image)
                    .values(&new_images)
                    .on_conflict(ImageSchema::cid)
                    .do_nothing()
                    .execute(conn)
                    .expect("Error inserting image records");
            }
            if !new_videos.is_empty() {
                diesel::insert_into(VideoSchema::video)
                    .values(&new_videos)
                    .on_conflict(VideoSchema::cid)
                    .do_nothing()
                    .execute(conn)
                    .expect("Error inserting video records");
            }
            if !new_members.is_empty() {
                diesel::insert_into(MembershipSchema::membership)
                    .values(&new_members)
                    .on_conflict((MembershipSchema::did,MembershipSchema::list))
                    .do_nothing()
                    .execute(conn)
                    .expect("Error inserting member records");
            }
            if !members_to_rm.is_empty() {
                diesel::delete(MembershipSchema::membership
                    .filter(MembershipSchema::did.eq_any(&members_to_rm)))
                    .execute(conn)
                    .expect("Error deleting member records");
            }
            Ok(())
        } else if lex == "likes" {
            let mut new_likes = Vec::new();

            body
                .into_iter()
                .map(|req| {
                    if let CreateRecord::Lexicon(AppBskyFeedLike(like_record)) = req.record {
                        let subject_author: &String = &like_record.subject.uri[5..37].into(); // parse DID:PLC from URI
                        let member_of = is_included(vec![&req.author, subject_author].into(), conn).unwrap_or_else(|_| vec![]);
                        if !member_of.is_empty() {
                            let system_time = SystemTime::now();
                            let dt: DateTime<UtcOffset> = system_time.into();
                            let new_like = (
                                LikeSchema::uri.eq(req.uri),
                                LikeSchema::cid.eq(req.cid),
                                LikeSchema::author.eq(req.author),
                                LikeSchema::subjectCid.eq(like_record.subject.cid),
                                LikeSchema::subjectUri.eq(like_record.subject.uri),
                                LikeSchema::createdAt.eq(like_record.created_at),
                                LikeSchema::indexedAt.eq(dt),
                                LikeSchema::prev.eq(req.prev),
                                LikeSchema::sequence.eq(req.sequence)
                            );
                            new_likes.push(new_like);
                        }
                    }
                })
                .for_each(drop);
            if !new_likes.is_empty() {
                diesel::insert_into(LikeSchema::like)
                    .values(&new_likes)
                    .on_conflict(LikeSchema::uri)
                    .do_nothing()
                    .execute(conn)
                    .expect("Error inserting like records");
            }
            Ok(())
        } else if lex == "follows" {
            let mut new_follows = Vec::new();

            body
                .into_iter()
                .map(|req| {
                    if let CreateRecord::Lexicon(AppBskyFeedFollow(follow_record)) = req.record {
                        let member_of = is_included(vec![&req.author, &follow_record.subject].into(), conn).unwrap_or_else(|_| vec![]);
                        if !member_of.is_empty() {
                            let system_time = SystemTime::now();
                            let dt: DateTime<UtcOffset> = system_time.into();
                            let new_follow = (
                                FollowSchema::uri.eq(req.uri),
                                FollowSchema::cid.eq(req.cid),
                                FollowSchema::author.eq(req.author),
                                FollowSchema::subject.eq(follow_record.subject),
                                FollowSchema::createdAt.eq(follow_record.created_at),
                                FollowSchema::indexedAt.eq(format!("{}", dt.format("%+"))),
                                FollowSchema::prev.eq(req.prev),
                                FollowSchema::sequence.eq(req.sequence)
                            );
                            new_follows.push(new_follow);
                        }
                    }
                })
                .for_each(drop);
            if !new_follows.is_empty() {
                diesel::insert_into(FollowSchema::follow)
                    .values(&new_follows)
                    .on_conflict(FollowSchema::uri)
                    .do_nothing()
                    .execute(conn)
                    .expect("Error inserting like records");
            }
            Ok(())
        } else if lex == "labels" {
            body
                .into_iter()
                .map(|req| {
                    if let CreateRecord::Label(label) = req.record {
                        // @TODO: Handle account-level labels; Maybe put label on membership
                        if req.uri.starts_with("did:plc:") {
                            ()
                        } else {
                            // Raw SQL query
                            let updated_rows = sql_query(
                                "UPDATE post SET labels = labels || $1 WHERE uri = $2"
                            )
                                .bind::<Array<Nullable<Text>>, _>(vec![Some(&label.val)])
                                .bind::<Text, _>(&req.uri)
                                .execute(conn)
                                .expect("Error updating labels");
                            if updated_rows > 0 {
                                println!("@LOG: applied {} to {}", label.val, req.uri);
                            }
                        }
                    }
                })
                .for_each(drop);
            Ok(())
        } else {
            Err(format!("Unknown lexicon received {lex:?}"))
        }
    }).await;
    result
}

pub async fn queue_deletion(
    lex: String,
    body: Vec<DeleteRequest>,
    connection: WriteDbConn,
) -> Result<(), String> {
    use crate::schema::follow::dsl as FollowSchema;
    use crate::schema::like::dsl as LikeSchema;
    use crate::schema::post::dsl as PostSchema;

    let result = connection
        .run(move |conn| {
            let mut delete_rows = Vec::new();
            body.into_iter()
                .map(|req| {
                    delete_rows.push(req.uri);
                })
                .for_each(drop);
            if lex == "posts" {
                diesel::delete(PostSchema::post.filter(PostSchema::uri.eq_any(delete_rows)))
                    .execute(conn)
                    .expect("Error deleting post records");
            } else if lex == "likes" {
                diesel::delete(LikeSchema::like.filter(LikeSchema::uri.eq_any(delete_rows)))
                    .execute(conn)
                    .expect("Error deleting like records");
            } else if lex == "follows" {
                diesel::delete(FollowSchema::follow.filter(FollowSchema::uri.eq_any(delete_rows)))
                    .execute(conn)
                    .expect("Error deleting follow records");
            } else {
                eprintln!("Unknown lexicon received {lex:?}");
            }
            Ok(())
        })
        .await;
    result
}

pub async fn update_cursor(
    service_: String,
    sequence: i64,
    connection: WriteDbConn,
) -> Result<(), String> {
    use crate::schema::sub_state::dsl::*;

    let result = connection
        .run(move |conn| {
            let update_state = (service.eq(service_), cursor.eq(&sequence));

            diesel::insert_into(sub_state)
                .values(&update_state)
                .on_conflict(service)
                .do_update()
                .set(cursor.eq(&sequence))
                .execute(conn)
                .expect("Error updating cursor records");
            Ok(())
        })
        .await;

    result
}

pub fn add_visitor(
    user: String,
    service: String,
    requested_feed: String,
) -> Result<(), Box<dyn std::error::Error>> {
    use crate::schema::visitor::dsl::*;

    let connection = &mut establish_connection()?;

    let system_time = SystemTime::now();
    let dt: DateTime<UtcOffset> = system_time.into();
    let new_visitor = (
        did.eq(user),
        web.eq(service),
        visited_at.eq(format!("{}", dt.format("%+"))),
        feed.eq(requested_feed),
    );

    diesel::insert_into(visitor)
        .values(&new_visitor)
        .execute(connection)?;
    Ok(())
}

pub fn ban_from_tv(
    subject: &String,
    reason_param: Option<String>,
    tags_param: Option<Vec<String>>,
) -> Result<(), Box<dyn std::error::Error>> {
    use crate::schema::banned_from_tv::dsl::*;

    let connection = &mut establish_connection()?;

    diesel::insert_into(banned_from_tv)
        .values((
            did.eq(subject.clone()),
            reason.eq(reason_param),
            tags.eq(tags_param),
        ))
        .on_conflict(did)
        .do_nothing()
        .execute(connection)
        .expect("Error inserting into banned_from_tv");

    Ok(())
}

pub fn is_banned_from_tv(subject: &String) -> Result<bool, Box<dyn std::error::Error>> {
    use crate::schema::banned_from_tv::dsl::*;

    let connection = &mut establish_connection()?;

    let subject_to_check = subject.clone();
    let count = banned_from_tv
        .filter(did.eq(subject_to_check))
        .count()
        .get_result(connection)
        .unwrap_or(0);

    return if count > 0 { Ok(true) } else { Ok(false) };
}

pub fn unban_from_tv(subject: &String) -> Result<(), Box<dyn std::error::Error>> {
    use crate::schema::banned_from_tv::dsl::*;

    let connection = &mut establish_connection()?;

    diesel::delete(banned_from_tv.filter(did.eq(subject.clone())))
        .execute(connection)
        .expect("Error deleting from banned_from_tv");

    Ok(())
}

pub fn search_banned_from_tv(
    search_did: Option<String>,
    search_tag: Option<String>,
    limit: Option<i64>,
    offset: Option<i64>,
) -> Result<Vec<crate::models::BannedFromTv>, Box<dyn std::error::Error>> {
    use crate::models::BannedFromTv;
    use crate::schema::banned_from_tv::dsl::*;

    let connection = &mut establish_connection()?;

    let mut query = banned_from_tv
        .select(BannedFromTv::as_select())
        .order(createdAt.desc())
        .into_boxed();

    if let Some(search_did_val) = search_did {
        query = query.filter(did.like(format!("%{}%", search_did_val)));
    }

    if let Some(search_tag_val) = search_tag {
        query = query.filter(tags.contains(vec![Some(search_tag_val)]));
    }

    if let Some(limit_val) = limit {
        query = query.limit(limit_val);
    }

    if let Some(offset_val) = offset {
        query = query.offset(offset_val);
    }

    let results = query
        .load(connection)
        .expect("Error loading banned_from_tv records");

    Ok(results)
}

pub async fn get_cursor(
    service_: String,
    connection: ReadReplicaConn,
) -> Result<SubState, PathUnknownErrorMessageResponse> {
    use crate::schema::sub_state::dsl::*;

    let result = connection
        .run(move |conn| {
            let mut result = sub_state
                .filter(service.eq(service_))
                .order(cursor.desc())
                .limit(1)
                .select(SubState::as_select())
                .load(conn)
                .expect("Error loading cursor records");

            if let Some(cursor_) = result.pop() {
                Ok(cursor_)
            } else {
                let not_found_error = crate::models::PathUnknownErrorMessageResponse {
                    code: Some(crate::models::NotFoundErrorCode::NotFoundError),
                    message: Some("Not found.".into()),
                };
                Err(not_found_error)
            }
        })
        .await;

    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::routes::{index, BLACKSKY, BLACKSKY_PHOTOS, BLACKSKY_TREND, BLACKSKY_VIDEOS};
    use crate::{ReadReplicaConn1, ReadReplicaConn2};
    use rocket::figment::map;
    use rocket::figment::value::{Map, Value};
    use rocket::http::Status;
    use rocket::local::asynchronous::Client;
    use rocket::{routes, Build, Rocket};
    use std::env;
    use temp_env::async_with_vars;

    fn before(config: FeedGenConfig) -> Rocket<Build> {
        // Initialize Rocket with ReadReplicaConn and other necessary fairings/routes
        let write_database_url = env::var("DATABASE_URL").unwrap();
        let read_database_url_1 = env::var("READ_REPLICA_URL_1").unwrap();
        let read_database_url_2 = env::var("READ_REPLICA_URL_2").unwrap();

        let write_db: Map<_, Value> = map! {
            "url" => write_database_url.into(),
            "pool_size" => 20.into(),
            "timeout" => 30.into(),
        };

        let read_db_1: Map<_, Value> = map! {
            "url" => read_database_url_1.into(),
            "pool_size" => 20.into(),
            "timeout" => 30.into(),
        };

        let read_db_2: Map<_, Value> = map! {
            "url" => read_database_url_2.into(),
            "pool_size" => 20.into(),
            "timeout" => 30.into(),
        };

        let figment = rocket::Config::figment().merge((
            "databases",
            map![
                "pg_read_replica_1" => read_db_1,
                "pg_read_replica_2" => read_db_2,
                "pg_db" => write_db
            ],
        ));

        rocket::custom(figment)
            .attach(WriteDbConn::fairing())
            .attach(ReadReplicaConn1::fairing())
            .attach(ReadReplicaConn2::fairing())
            .mount("/", routes![index])
            .manage(config)
    }

    #[rocket::async_test]
    #[ignore]
    async fn test_no_sponsored_post_when_show_sponsored_post_is_false() {
        // Set environment variables temporarily using temp_env for this test
        async_with_vars(
            vec![
                (
                    "DATABASE_URL",
                    Some("postgresql://postgres@localhost:5432/local"),
                ),
                (
                    "READ_REPLICA_URL",
                    Some("postgresql://postgres@localhost:5432/local"),
                ),
            ],
            async {
                let config = FeedGenConfig {
                    show_sponsored_post: false,
                    sponsored_post_uri: "at://did:example/sponsored-post".to_string(),
                    pinned_post_uri: String::new(),
                    sponsored_post_probability: 1.0,
                    trending_percentile_min: 0.9,
                };
                let rocket = before(config.clone());

                // Create a client for testing
                let client = Client::tracked(rocket)
                    .await
                    .expect("valid rocket instance");

                // Make a request to the `get_all_posts` endpoint (adjust the route as necessary)
                let response = client
                    .get(format!(
                        "/xrpc/app.bsky.feed.getFeedSkeleton?feed={}",
                        BLACKSKY
                    ))
                    .dispatch()
                    .await;

                // Ensure the request succeeded
                assert_eq!(
                    response.status(),
                    Status::Ok,
                    "{}",
                    format!("{:?}", response.into_string().await)
                );

                // Extract the response body and check that the sponsored post is not present
                let body = response.into_json::<AlgoResponse>().await.unwrap();
                assert!(
                    !body
                        .feed
                        .iter()
                        .any(|post| &post.post == &config.sponsored_post_uri),
                    "Sponsored post should not be returned"
                );
            },
        )
        .await;
    }

    #[rocket::async_test]
    #[ignore]
    async fn test_sponsored_post_always_returned_when_probability_is_1() {
        async_with_vars(
            vec![
                (
                    "DATABASE_URL",
                    Some("postgresql://postgres@localhost:5432/local"),
                ),
                (
                    "READ_REPLICA_URL",
                    Some("postgresql://postgres@localhost:5432/local"),
                ),
            ],
            async {
                let config = FeedGenConfig {
                    show_sponsored_post: true,
                    sponsored_post_uri: "at://did:example/sponsored-post".to_string(),
                    pinned_post_uri: String::new(),
                    sponsored_post_probability: 1.0,
                    trending_percentile_min: 0.9,
                };
                let rocket = before(config.clone());

                // Create a client for testing
                let client = Client::tracked(rocket)
                    .await
                    .expect("valid rocket instance");

                // Make a request to the `get_all_posts` endpoint (adjust the route as necessary)
                let response = client
                    .get(format!(
                        "/xrpc/app.bsky.feed.getFeedSkeleton?feed={}",
                        BLACKSKY
                    ))
                    .dispatch()
                    .await;

                // Ensure the request succeeded
                assert_eq!(
                    response.status(),
                    Status::Ok,
                    "{}",
                    format!("{:?}", response.into_string().await)
                );

                // Extract the response body and check that the sponsored post is not present
                let body = response.into_json::<AlgoResponse>().await.unwrap();
                assert!(
                    body.feed
                        .iter()
                        .any(|post| &post.post == &config.sponsored_post_uri),
                    "Sponsored post should be returned"
                );
            },
        )
        .await;
    }

    #[rocket::async_test]
    #[ignore]
    async fn test_sponsored_post_never_returned_when_limit_is_2() {
        async_with_vars(
            vec![
                (
                    "DATABASE_URL",
                    Some("postgresql://postgres@localhost:5432/local"),
                ),
                (
                    "READ_REPLICA_URL",
                    Some("postgresql://postgres@localhost:5432/local"),
                ),
            ],
            async {
                let config = FeedGenConfig {
                    show_sponsored_post: true,
                    sponsored_post_uri: "at://did:example/sponsored-post".to_string(),
                    pinned_post_uri: String::new(),
                    sponsored_post_probability: 1.0,
                    trending_percentile_min: 0.9,
                };
                let rocket = before(config.clone());

                // Create a client for testing
                let client = Client::tracked(rocket)
                    .await
                    .expect("valid rocket instance");

                // Make a request to the `get_all_posts` endpoint (adjust the route as necessary)
                let response = client
                    .get(format!(
                        "/xrpc/app.bsky.feed.getFeedSkeleton?feed={}&limit=2",
                        BLACKSKY
                    ))
                    .dispatch()
                    .await;

                // Ensure the request succeeded
                assert_eq!(
                    response.status(),
                    Status::Ok,
                    "{}",
                    format!("{:?}", response.into_string().await)
                );

                // Extract the response body and check that the sponsored post is not present
                let body = response.into_json::<AlgoResponse>().await.unwrap();
                assert!(
                    !body
                        .feed
                        .iter()
                        .any(|post| &post.post == &config.sponsored_post_uri),
                    "Sponsored post should not be returned when limit is 2"
                );
            },
        )
        .await;
    }

    #[rocket::async_test]
    #[ignore]
    async fn test_sponsored_post_returned_50_percent_of_the_time() {
        async_with_vars(
            vec![
                (
                    "DATABASE_URL",
                    Some("postgresql://postgres@localhost:5432/local"),
                ),
                (
                    "READ_REPLICA_URL",
                    Some("postgresql://postgres@localhost:5432/local"),
                ),
            ],
            async {
                let config = FeedGenConfig {
                    show_sponsored_post: true,
                    sponsored_post_uri: "at://did:example/sponsored-post".to_string(),
                    pinned_post_uri: String::new(),
                    sponsored_post_probability: 0.5,
                    trending_percentile_min: 0.9,
                };
                let rocket = before(config.clone());

                // Create a client for testing
                let client = Client::tracked(rocket)
                    .await
                    .expect("valid rocket instance");

                let mut sponsored_count = 0;
                let iterations = 100;
                let mut cursor: Option<String> = None;

                for _ in 0..iterations {
                    let path = match cursor {
                        None => format!(
                            "/xrpc/app.bsky.feed.getFeedSkeleton?feed={}&limit=5",
                            BLACKSKY
                        ),
                        Some(cursor) => format!(
                            "/xrpc/app.bsky.feed.getFeedSkeleton?feed={}&limit=5&cursor={}",
                            BLACKSKY, cursor
                        ),
                    };
                    let response = client.get(path).dispatch().await;
                    let body = response.into_json::<AlgoResponse>().await.unwrap();

                    if body
                        .feed
                        .iter()
                        .any(|post| &post.post == &config.sponsored_post_uri)
                    {
                        sponsored_count += 1;
                    }
                    if let Some(c) = body.cursor {
                        cursor = Some(c);
                    } else {
                        cursor = None;
                    }
                }

                let proportion = sponsored_count as f64 / iterations as f64;
                assert!(
                    (0.45..=0.55).contains(&proportion),
                    "Sponsored post should be returned ~50% of the time, actual: {}",
                    proportion
                );
            },
        )
        .await;
    }

    #[rocket::async_test]
    #[ignore]
    async fn test_sponsored_post_never_last() {
        async_with_vars(
            vec![
                (
                    "DATABASE_URL",
                    Some("postgresql://postgres@localhost:5432/local"),
                ),
                (
                    "READ_REPLICA_URL",
                    Some("postgresql://postgres@localhost:5432/local"),
                ),
            ],
            async {
                let config = FeedGenConfig {
                    show_sponsored_post: true,
                    sponsored_post_uri: "at://did:example/sponsored-post".to_string(),
                    pinned_post_uri: String::new(),
                    sponsored_post_probability: 1.0,
                    trending_percentile_min: 0.9,
                };
                let rocket = before(config.clone());

                // Create a client for testing
                let client = Client::tracked(rocket)
                    .await
                    .expect("valid rocket instance");

                let mut times_last = 0;
                let iterations = 100;
                let mut cursor: Option<String> = None;

                for _ in 0..iterations {
                    let path = match cursor {
                        None => format!(
                            "/xrpc/app.bsky.feed.getFeedSkeleton?feed={}&limit=5",
                            BLACKSKY
                        ),
                        Some(cursor) => format!(
                            "/xrpc/app.bsky.feed.getFeedSkeleton?feed={}&limit=5&cursor={}",
                            BLACKSKY, cursor
                        ),
                    };
                    let response = client.get(path).dispatch().await;
                    let body = response.into_json::<AlgoResponse>().await.unwrap();

                    if let Some(last_post) = body.feed.iter().last() {
                        if &last_post.post == &config.sponsored_post_uri {
                            times_last += 1;
                        }
                    }

                    if let Some(c) = body.cursor {
                        cursor = Some(c);
                    } else {
                        cursor = None;
                    }
                }

                assert_eq!(times_last, 0);
            },
        )
        .await;
    }

    #[test]
    fn test_ban_from_tv() {
        let test_did = "did:plc:test123".to_string();
        let test_reason = Some("Test ban reason".to_string());
        let test_tags = Some(vec!["spam".to_string(), "abuse".to_string()]);

        // Insert the banned user
        let result = ban_from_tv(&test_did, test_reason.clone(), test_tags.clone());
        assert!(result.is_ok());

        // Verify the user is banned
        let is_banned = is_banned_from_tv(&test_did);
        assert!(is_banned.is_ok());
        assert_eq!(is_banned.unwrap(), true);

        // Test duplicate ban (should not error due to on_conflict)
        let duplicate_result = ban_from_tv(&test_did, None, None);
        assert!(duplicate_result.is_ok());

        // Unban the user
        let unban_result = unban_from_tv(&test_did);
        assert!(unban_result.is_ok());

        // Verify they are no longer banned
        let is_still_banned = is_banned_from_tv(&test_did);
        assert_eq!(is_still_banned.unwrap(), false);
    }

    #[test]
    fn test_search_banned_from_tv() {
        let test_did1 = "did:plc:search001".to_string();
        let test_did2 = "did:plc:search002".to_string();
        let test_did3 = "did:plc:search003".to_string();

        // Insert multiple banned users
        let _ = ban_from_tv(
            &test_did1,
            Some("Reason 1".to_string()),
            Some(vec!["tag1".to_string()]),
        );
        let _ = ban_from_tv(
            &test_did2,
            Some("Reason 2".to_string()),
            Some(vec!["tag2".to_string()]),
        );
        let _ = ban_from_tv(
            &test_did3,
            Some("Reason 3".to_string()),
            Some(vec!["tag1".to_string()]),
        );

        // Search without filters
        let all_results = search_banned_from_tv(None, None, Some(100), None);
        assert!(all_results.is_ok());
        let all_banned = all_results.unwrap();
        assert!(all_banned.len() >= 3);

        // Search by DID
        let did_results = search_banned_from_tv(Some("search001".to_string()), None, None, None);
        assert!(did_results.is_ok());
        let did_banned = did_results.unwrap();
        assert!(did_banned.iter().any(|b| b.did.contains("search001")));

        // Search by tag
        let tag_results = search_banned_from_tv(None, Some("tag1".to_string()), None, None);
        assert!(tag_results.is_ok());
        let tag_banned = tag_results.unwrap();
        assert!(tag_banned.len() >= 2);

        // Test pagination
        let limited_results = search_banned_from_tv(None, None, Some(1), Some(0));
        assert!(limited_results.is_ok());
        assert_eq!(limited_results.unwrap().len(), 1);

        // Clean up
        let _ = unban_from_tv(&test_did1);
        let _ = unban_from_tv(&test_did2);
        let _ = unban_from_tv(&test_did3);
    }

    const TREND_MEMBERS: [&str; 2] = ["did:plc:trendcursor1", "did:plc:trendcursor2"];
    const TREND_NEW: (&str, &str) = (
        "at://did:plc:trendcursor1/app.bsky.feed.post/new",
        "bafytrendcursornew",
    );
    const TREND_OLD: (&str, &str) = (
        "at://did:plc:trendcursor1/app.bsky.feed.post/old",
        "bafytrendcursorold",
    );
    const UNEXPECTED_URI: &str = "at://did:plc:unexpected/app.bsky.feed.post/unexpected";

    fn quoted_cursor_cid() -> String {
        format!(
            "x')) UNION SELECT '{UNEXPECTED_URI}','unexpectedcid',NULL,NULL,now(),NULL,NULL,NULL,\
             NULL,'did:plc:unexpected',NULL,NULL,NULL,NULL,NULL,NULL,now(),CAST(ARRAY[] AS text[]) --"
        )
    }

    fn clear_trending_fixture(conn: &mut PgConnection) {
        for statement in [
            "DELETE FROM public.like WHERE author LIKE 'did:plc:trendcursor%'",
            "DELETE FROM post WHERE author LIKE 'did:plc:trendcursor%'",
            "DELETE FROM membership WHERE did LIKE 'did:plc:trendcursor%'",
        ] {
            sql_query(statement).execute(conn).unwrap();
        }
    }

    fn seed_trending_fixture(conn: &mut PgConnection) -> DateTime<Utc> {
        use chrono::{Duration as ChronoDuration, Timelike};
        use diesel::sql_types::Timestamptz;

        clear_trending_fixture(conn);
        let new_indexed_at =
            Utc::now().with_nanosecond(500_000_000).unwrap() - ChronoDuration::minutes(10);
        let old_indexed_at = new_indexed_at - ChronoDuration::minutes(60);
        let liked_at = new_indexed_at - ChronoDuration::minutes(90);

        for did in TREND_MEMBERS {
            sql_query(
                "INSERT INTO membership (did, included, excluded, list) \
                 VALUES ($1, true, false, 'blacksky')",
            )
            .bind::<Text, _>(did)
            .execute(conn)
            .unwrap();
        }
        for ((uri, cid), indexed_at) in [(TREND_NEW, new_indexed_at), (TREND_OLD, old_indexed_at)] {
            sql_query(
                "INSERT INTO post (uri, cid, \"indexedAt\", author, \"createdAt\", labels) \
                 VALUES ($1, $2, $3, $4, $3, '{}')",
            )
            .bind::<Text, _>(uri)
            .bind::<Text, _>(cid)
            .bind::<Timestamptz, _>(indexed_at)
            .bind::<Text, _>(TREND_MEMBERS[0])
            .execute(conn)
            .unwrap();
            for did in TREND_MEMBERS {
                sql_query(
                    "INSERT INTO public.like \
                     (uri, cid, author, \"subjectCid\", \"subjectUri\", \"createdAt\", \"indexedAt\") \
                     VALUES ($1, $2, $3, $4, $5, $6, $6)",
                )
                .bind::<Text, _>(format!("at://{did}/app.bsky.feed.like/{cid}"))
                .bind::<Text, _>(format!("{cid}{}", did.len()))
                .bind::<Text, _>(did)
                .bind::<Text, _>(cid)
                .bind::<Text, _>(uri)
                .bind::<Timestamptz, _>(liked_at)
                .execute(conn)
                .unwrap();
            }
        }
        new_indexed_at
    }

    fn feed_position(response: &AlgoResponse, uri: &str) -> Option<usize> {
        response.feed.iter().position(|item| item.post == uri)
    }

    #[test]
    fn test_trending_cursor_absent() {
        assert_eq!(parse_trending_cursor(None), Ok(None));
    }

    #[test]
    fn test_trending_cursor_valid() {
        assert_eq!(
            parse_trending_cursor(Some("1798626322987::bafyreib2rxk3rh6kzwq")),
            Ok(Some(TrendingCursor {
                indexed_at: "2026-12-30 10:25:22.230".to_string(),
                cid: "bafyreib2rxk3rh6kzwq".to_string(),
            }))
        );
    }

    #[test]
    fn test_trending_cursor_rejects_malformed_input() {
        let quoted = format!("1798626322000::{}", quoted_cursor_cid());
        for cursor in [
            "1798626322000",
            "notanumber::bafyreib2rxk3rh6kzwq",
            "-1::bafyreib2rxk3rh6kzwq",
            "253402300800000::bafyreib2rxk3rh6kzwq",
            "1798626322000::",
            "1798626322000::x'",
            "1798626322000::bafyreib2rxk3rh6kzwq::extra",
            quoted.as_str(),
        ] {
            assert_eq!(
                parse_trending_cursor(Some(cursor)),
                Err(malformed_cursor()),
                "{cursor}"
            );
        }
    }

    #[test]
    fn test_trending_query_without_cursor() {
        let query = trending_query(false, None, 0.95, 7);
        assert!(query.contains("CURRENT_TIMESTAMP"));
        assert!(!query.contains('$'));
        assert!(!query.contains("JOIN image"));
        assert!(!query.contains("JOIN video"));
        assert!(query.contains("percentile_rank >= 0.9500"));
        assert!(query.contains("LIMIT 7;"));
    }

    #[test]
    fn test_trending_query_with_cursor_uses_placeholders() {
        let query = trending_query(true, Some(&TrendingMedia::OnlyImage), 0.5, 30);
        assert!(!query.contains("CURRENT_TIMESTAMP"));
        assert!(query.contains("\"indexedAt\" = $1::timestamp AND cid < $2"));
        assert!(query.contains("JOIN image"));
        assert!(
            trending_query(true, Some(&TrendingMedia::OnlyVideo), 0.5, 30).contains("JOIN video")
        );
    }

    #[test]
    #[serial_test::serial]
    fn test_trending_pages_with_a_bound_cursor() {
        let mut conn = establish_connection().unwrap();
        let new_indexed_at = seed_trending_fixture(&mut conn);

        let first = load_trending(&mut conn, trending_query(false, None, 0.0, 100), None);
        let new_position = feed_position(&first, TREND_NEW.0).unwrap();
        let old_position = feed_position(&first, TREND_OLD.0).unwrap();
        assert!(new_position < old_position);
        assert!(first.cursor.is_some());

        let cursor = parse_trending_cursor(Some(&format!(
            "{}::{}",
            new_indexed_at.timestamp_millis(),
            TREND_NEW.1
        )))
        .unwrap();
        let second = load_trending(&mut conn, trending_query(true, None, 0.0, 100), cursor);
        assert_eq!(feed_position(&second, TREND_NEW.0), None);
        assert!(feed_position(&second, TREND_OLD.0).is_some());

        clear_trending_fixture(&mut conn);
    }

    #[test]
    #[serial_test::serial]
    fn test_trending_binds_the_cursor_cid() {
        let mut conn = establish_connection().unwrap();
        let new_indexed_at = seed_trending_fixture(&mut conn);

        let cursor = TrendingCursor {
            indexed_at: (new_indexed_at + chrono::Duration::minutes(5))
                .format("%Y-%m-%d %H:%M:%S%.3f")
                .to_string(),
            cid: quoted_cursor_cid(),
        };
        let response = load_trending(
            &mut conn,
            trending_query(true, None, 0.0, 100),
            Some(cursor),
        );
        assert_eq!(feed_position(&response, UNEXPECTED_URI), None);
        assert!(feed_position(&response, TREND_NEW.0).is_some());
        assert!(feed_position(&response, TREND_OLD.0).is_some());

        clear_trending_fixture(&mut conn);
    }

    #[rocket::async_test]
    #[serial_test::serial]
    async fn test_trending_route_rejects_a_malformed_cursor() {
        let database_url = env::var("DATABASE_URL").unwrap();
        async_with_vars(
            vec![
                ("READ_REPLICA_URL_1", Some(database_url.clone())),
                ("READ_REPLICA_URL_2", Some(database_url)),
            ],
            async {
                let config = FeedGenConfig {
                    show_sponsored_post: false,
                    sponsored_post_uri: String::new(),
                    pinned_post_uri: String::new(),
                    sponsored_post_probability: 0.0,
                    trending_percentile_min: 0.0,
                };
                let client = Client::tracked(before(config))
                    .await
                    .expect("valid rocket instance");
                let bad_cursor = format!("1798626322000::{}", quoted_cursor_cid());

                for feed in [BLACKSKY_TREND, BLACKSKY_VIDEOS, BLACKSKY_PHOTOS] {
                    let rejected = client
                        .get(format!(
                            "/xrpc/app.bsky.feed.getFeedSkeleton?feed={}&cursor={}",
                            feed,
                            rocket::http::RawStr::new(&bad_cursor).percent_encode()
                        ))
                        .dispatch()
                        .await;
                    assert_eq!(rejected.status(), Status::BadRequest);
                    let body = rejected.into_string().await.unwrap();
                    assert!(body.contains("malformed cursor"), "{body}");
                    assert!(!body.contains(UNEXPECTED_URI));
                }

                let valid = client
                    .get(format!(
                        "/xrpc/app.bsky.feed.getFeedSkeleton?feed={}&cursor=1798626322000::bafyreib2rxk3rh6kzwq",
                        BLACKSKY_TREND
                    ))
                    .dispatch()
                    .await;
                assert_eq!(valid.status(), Status::Ok);
                let body = valid.into_json::<AlgoResponse>().await.unwrap();
                assert_eq!(feed_position(&body, UNEXPECTED_URI), None);
            },
        )
        .await;
    }
}
