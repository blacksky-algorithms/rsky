use crate::cursor::{SortDirection, StatusSortField};
use crate::error::ModError;
use crate::space_sm::SpaceSubjectType;
use crate::subject::{Did, ModSubject, SpaceRef};
use std::ops::Deref;

pub const MAX_ITEM_BYTES: usize = 1024;
pub const MAX_COMMENT_BYTES: usize = 512;

/// An element whose own size a [`BoundedList`] can check.
pub trait BoundedItem {
    fn byte_len(&self) -> usize;
}

impl BoundedItem for String {
    fn byte_len(&self) -> usize {
        self.len()
    }
}

impl<T: BoundedItem, const MAX: usize> BoundedItem for BoundedList<T, MAX> {
    fn byte_len(&self) -> usize {
        self.iter().map(T::byte_len).max().unwrap_or(0)
    }
}

/// At most `MAX` items of at most [`MAX_ITEM_BYTES`] bytes each. The inner
/// `Vec` is private so every value has passed those checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundedList<T, const MAX: usize>(Vec<T>);

impl<T, const MAX: usize> BoundedList<T, MAX> {
    pub fn try_from_vec(items: Vec<T>) -> Result<Self, ModError>
    where
        T: BoundedItem,
    {
        if items.len() > MAX {
            return Err(ModError::InvalidRequest(format!(
                "at most {MAX} items are allowed"
            )));
        }
        if items.iter().any(|i| i.byte_len() > MAX_ITEM_BYTES) {
            return Err(ModError::InvalidRequest(format!(
                "items must be at most {MAX_ITEM_BYTES} bytes"
            )));
        }
        Ok(Self(items))
    }

    pub fn as_slice(&self) -> &[T] {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn iter(&self) -> std::slice::Iter<'_, T> {
        self.0.iter()
    }

    pub fn into_vec(self) -> Vec<T> {
        self.0
    }

    /// Splits into matching and non-matching items; neither half can outgrow
    /// the original.
    pub fn partition(self, matches: impl FnMut(&T) -> bool) -> (Self, Self) {
        let (yes, no) = self.0.into_iter().partition(matches);
        (Self(yes), Self(no))
    }
}

impl<T, const MAX: usize> Default for BoundedList<T, MAX> {
    fn default() -> Self {
        Self(Vec::new())
    }
}

impl<T, const MAX: usize> Deref for BoundedList<T, MAX> {
    type Target = [T];

    fn deref(&self) -> &[T] {
        &self.0
    }
}

pub type FilterList = BoundedList<String, 100>;
pub type CollectionList = BoundedList<String, 20>;
pub type CommentKeywords = BoundedList<String, 25>;
pub type TagGroup = BoundedList<String, 10>;
pub type TagGroups = BoundedList<TagGroup, 25>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubjectTypeFilter {
    Account,
    Record,
    Conversation,
}

impl SubjectTypeFilter {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "account" => Some(Self::Account),
            "record" => Some(Self::Record),
            "conversation" => Some(Self::Conversation),
            _ => None,
        }
    }

    /// Space rows about a whole space match neither `account` nor `record`;
    /// they only appear in unfiltered queries.
    pub fn space_subject_type(self) -> Option<SpaceSubjectType> {
        match self {
            Self::Record => Some(SpaceSubjectType::Record),
            Self::Account => Some(SpaceSubjectType::Member),
            Self::Conversation => None,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct QueryEventsFilter {
    pub types: FilterList,
    pub created_by: Option<String>,
    pub sort_direction: SortDirection,
    pub created_after: Option<String>,
    pub created_before: Option<String>,
    pub subject: Option<String>,
    pub collections: CollectionList,
    pub subject_type: Option<SubjectTypeFilter>,
    pub include_all_user_records: bool,
    pub has_comment: bool,
    pub comment_keywords: CommentKeywords,
    pub added_labels: FilterList,
    pub removed_labels: FilterList,
    pub added_tags: FilterList,
    pub removed_tags: FilterList,
    pub report_types: FilterList,
    pub policies: FilterList,
    pub mod_tool: FilterList,
    pub batch_id: Option<String>,
    pub age_assurance_state: Option<String>,
    pub with_strike: Option<bool>,
    pub limit: i64,
    pub cursor: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct QueryStatusesFilter {
    pub now_iso: String,
    pub subject: Option<String>,
    pub include_all_user_records: bool,
    pub subject_type: Option<SubjectTypeFilter>,
    pub queue_count: Option<i64>,
    pub queue_index: Option<i64>,
    pub queue_seed: Option<String>,
    pub collections: CollectionList,
    pub ignore_subjects: FilterList,
    pub review_state: Option<String>,
    pub last_reviewed_by: Option<String>,
    pub reviewed_after: Option<String>,
    pub reviewed_before: Option<String>,
    pub reported_after: Option<String>,
    pub reported_before: Option<String>,
    pub hosting_updated_after: Option<String>,
    pub hosting_updated_before: Option<String>,
    pub hosting_deleted_after: Option<String>,
    pub hosting_deleted_before: Option<String>,
    pub hosting_statuses: FilterList,
    pub takendown: bool,
    pub appealed: Option<bool>,
    pub include_muted: bool,
    pub only_muted: bool,
    pub tag_groups: TagGroups,
    pub exclude_tags: FilterList,
    pub min_account_suspend_count: Option<i64>,
    pub min_reported_records_count: Option<i64>,
    pub min_takendown_records_count: Option<i64>,
    pub min_priority_score: Option<i64>,
    pub min_strike_count: Option<i64>,
    pub age_assurance_state: Option<String>,
    pub sort_field: StatusSortField,
    pub sort_direction: SortDirection,
    pub include_stats: bool,
    pub limit: i64,
    pub cursor: Option<String>,
}

/// Tag filters are OR-ed together; `&&` inside one entry ANDs its parts.
pub fn parse_tag_groups(tags: Vec<String>) -> Result<TagGroups, ModError> {
    let groups = BoundedList::<String, 25>::try_from_vec(tags)?
        .iter()
        .map(|t| {
            TagGroup::try_from_vec(
                t.split("&&")
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
                    .collect(),
            )
        })
        .filter(|g| !g.as_ref().is_ok_and(|g| g.is_empty()))
        .collect::<Result<Vec<_>, _>>()?;
    TagGroups::try_from_vec(groups)
}

/// Comment filters are OR-ed keywords separated by `||`.
pub fn parse_comment_keywords(comment: &str) -> Result<CommentKeywords, ModError> {
    if comment.len() > MAX_COMMENT_BYTES {
        return Err(ModError::InvalidRequest(format!(
            "must be at most {MAX_COMMENT_BYTES} bytes"
        )));
    }
    CommentKeywords::try_from_vec(
        comment
            .split("||")
            .filter(|k| !k.trim().is_empty())
            .map(ToOwned::to_owned)
            .collect(),
    )
}

/// Whether a public moderation query can match space rows at all, and if so
/// the equivalent space-side filter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpaceQueryPlan<F> {
    ExcludeSpaces,
    Include(F),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SpaceStatusSort {
    #[default]
    LastReportedAt,
    LastReviewedAt,
}

/// Keyset position: rows strictly after `(primary, id)` in the query's sort
/// direction, with NULL primaries last in both directions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpaceCursor {
    pub primary: Option<String>,
    pub id: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpaceSubjectMatch {
    /// Exact `subject_key`.
    Key(String),
    /// Every subject owned by this DID.
    Author(String),
}

/// One shard of a hash-partitioned queue; `0 <= index < count` always holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpaceQueueShard {
    count: i64,
    index: i64,
    seed: String,
}

impl SpaceQueueShard {
    pub fn new(count: i64, index: i64, seed: String) -> Option<Self> {
        (0..count)
            .contains(&index)
            .then_some(Self { count, index, seed })
    }

    pub fn count(&self) -> i64 {
        self.count
    }

    pub fn index(&self) -> i64 {
        self.index
    }

    pub fn seed(&self) -> &str {
        &self.seed
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SpaceStatusFilter {
    pub sort: SpaceStatusSort,
    pub sort_direction: SortDirection,
    pub limit: i64,
    pub cursor: Option<SpaceCursor>,
    pub now_iso: String,
    pub subject: Option<SpaceSubjectMatch>,
    pub subject_type: Option<SpaceSubjectType>,
    pub queue: Option<SpaceQueueShard>,
    pub collections: CollectionList,
    pub ignore_dids: FilterList,
    pub ignore_subject_keys: FilterList,
    pub review_state: Option<String>,
    pub last_reviewed_by: Option<String>,
    pub reviewed_after: Option<String>,
    pub reviewed_before: Option<String>,
    pub reported_after: Option<String>,
    pub reported_before: Option<String>,
    pub takendown: bool,
    pub appealed: Option<bool>,
    pub include_muted: bool,
    pub only_muted: bool,
    pub tag_groups: TagGroups,
    pub exclude_tags: FilterList,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SpaceEventFilter {
    pub sort_direction: SortDirection,
    pub limit: i64,
    pub cursor: Option<SpaceCursor>,
    pub types: FilterList,
    pub created_by: Option<String>,
    pub created_after: Option<String>,
    pub created_before: Option<String>,
    pub subject: Option<SpaceSubjectMatch>,
    pub subject_type: Option<SpaceSubjectType>,
    pub collections: CollectionList,
    pub has_comment: bool,
    pub comment_keywords: CommentKeywords,
    pub added_labels: FilterList,
    pub removed_labels: FilterList,
    pub added_tags: FilterList,
    pub removed_tags: FilterList,
    pub report_types: FilterList,
}

fn non_empty(value: &Option<String>) -> Option<&str> {
    value.as_deref().filter(|s| !s.is_empty())
}

fn subject_author(subject: &str) -> Option<String> {
    if Did::parse(subject).is_ok() {
        return Some(subject.to_owned());
    }
    if let Some((space, member)) = subject.split_once('#') {
        SpaceRef::parse(space).ok()?;
        return Did::parse(member).ok().map(String::from);
    }
    match ModSubject::parse_record_uri(subject, None).ok()? {
        ModSubject::PublicRecord { uri, .. } => Some(uri.parts().0.to_owned()),
        ModSubject::SpaceRecord { author, .. } => Some(author.into()),
        ModSubject::Space(space) => Some(space.space_did),
        ModSubject::Account(_)
        | ModSubject::ChatMessage { .. }
        | ModSubject::SpaceMember { .. } => None,
    }
}

struct SubjectScope {
    subject: Option<SpaceSubjectMatch>,
    subject_type: Option<SpaceSubjectType>,
    collections: CollectionList,
}

/// Same precedence as the public queries: an explicit subject overrides
/// `subjectType`, and `subjectType=account` disables `collections`.
/// `None` means no space row can match.
fn subject_scope(
    subject: &Option<String>,
    include_all_user_records: bool,
    subject_type: Option<SubjectTypeFilter>,
    collections: &CollectionList,
) -> Option<SubjectScope> {
    let subject = match non_empty(subject) {
        None if subject_type == Some(SubjectTypeFilter::Conversation) => return None,
        None => None,
        Some(s) if include_all_user_records => Some(SpaceSubjectMatch::Author(subject_author(s)?)),
        Some(s) => Some(SpaceSubjectMatch::Key(s.to_owned())),
    };
    Some(SubjectScope {
        subject_type: match subject {
            Some(_) => None,
            None => subject_type.and_then(SubjectTypeFilter::space_subject_type),
        },
        subject,
        collections: match subject_type {
            Some(SubjectTypeFilter::Account) => CollectionList::default(),
            _ => collections.clone(),
        },
    })
}

/// The destructuring is deliberately exhaustive: a new public filter must be
/// given a space disposition here before it compiles.
pub fn plan_space_status_query(
    filter: &QueryStatusesFilter,
    limit: i64,
    cursor: Option<SpaceCursor>,
) -> SpaceQueryPlan<SpaceStatusFilter> {
    let QueryStatusesFilter {
        now_iso,
        subject,
        include_all_user_records,
        subject_type,
        queue_count,
        queue_index,
        queue_seed,
        collections,
        ignore_subjects,
        review_state,
        last_reviewed_by,
        reviewed_after,
        reviewed_before,
        reported_after,
        reported_before,
        hosting_updated_after,
        hosting_updated_before,
        hosting_deleted_after,
        hosting_deleted_before,
        hosting_statuses,
        takendown,
        appealed,
        include_muted,
        only_muted,
        tag_groups,
        exclude_tags,
        min_account_suspend_count,
        min_reported_records_count,
        min_takendown_records_count,
        min_priority_score,
        min_strike_count,
        age_assurance_state,
        sort_field,
        sort_direction,
        include_stats: _,
        limit: _,
        cursor: _,
    } = filter;

    let sort = match sort_field {
        StatusSortField::LastReportedAt => SpaceStatusSort::LastReportedAt,
        StatusSortField::LastReviewedAt => SpaceStatusSort::LastReviewedAt,
        StatusSortField::ReportedRecordsCount
        | StatusSortField::TakendownRecordsCount
        | StatusSortField::PriorityScore => return SpaceQueryPlan::ExcludeSpaces,
    };
    // Thresholds the public query ignores (e.g. a zero default) leave the
    // result set unfiltered, so they must not drop space rows either.
    let public_only = [
        hosting_updated_after,
        hosting_updated_before,
        hosting_deleted_after,
        hosting_deleted_before,
        age_assurance_state,
    ]
    .iter()
    .any(|v| v.is_some())
        || !hosting_statuses.is_empty()
        || min_account_suspend_count.is_some_and(|n| n > 0)
        || min_reported_records_count.is_some_and(|n| n > 0)
        || min_takendown_records_count.is_some_and(|n| n > 0)
        || min_priority_score.is_some_and(|n| n >= 0)
        || min_strike_count.is_some_and(|n| n >= 0);
    if public_only {
        return SpaceQueryPlan::ExcludeSpaces;
    }
    let Some(scope) = subject_scope(
        subject,
        *include_all_user_records,
        *subject_type,
        collections,
    ) else {
        return SpaceQueryPlan::ExcludeSpaces;
    };
    let queue = match (queue_count, queue_index) {
        (Some(count), Some(index)) if scope.subject.is_none() => {
            SpaceQueueShard::new(*count, *index, queue_seed.clone().unwrap_or_default())
        }
        _ => None,
    };
    let (ignore_dids, ignore_subject_keys) = ignore_subjects
        .clone()
        .partition(|s| Did::parse(s.as_str()).is_ok());

    SpaceQueryPlan::Include(SpaceStatusFilter {
        sort,
        sort_direction: *sort_direction,
        limit,
        cursor,
        now_iso: now_iso.clone(),
        subject: scope.subject,
        subject_type: scope.subject_type,
        queue,
        collections: scope.collections,
        ignore_dids,
        ignore_subject_keys,
        review_state: non_empty(review_state).map(ToOwned::to_owned),
        last_reviewed_by: last_reviewed_by.clone(),
        reviewed_after: reviewed_after.clone(),
        reviewed_before: reviewed_before.clone(),
        reported_after: reported_after.clone(),
        reported_before: reported_before.clone(),
        takendown: *takendown,
        appealed: *appealed,
        include_muted: *include_muted,
        only_muted: *only_muted,
        tag_groups: tag_groups.clone(),
        exclude_tags: exclude_tags.clone(),
    })
}

/// See [`plan_space_status_query`] for the exhaustiveness rule.
pub fn plan_space_event_query(
    filter: &QueryEventsFilter,
    limit: i64,
    cursor: Option<SpaceCursor>,
) -> SpaceQueryPlan<SpaceEventFilter> {
    let QueryEventsFilter {
        types,
        created_by,
        sort_direction,
        created_after,
        created_before,
        subject,
        collections,
        subject_type,
        include_all_user_records,
        has_comment,
        comment_keywords,
        added_labels,
        removed_labels,
        added_tags,
        removed_tags,
        report_types,
        policies,
        mod_tool,
        batch_id,
        age_assurance_state,
        with_strike,
        limit: _,
        cursor: _,
    } = filter;

    // The public query treats any `withStrike` value as "has a strike count".
    if !policies.is_empty()
        || !mod_tool.is_empty()
        || batch_id.is_some()
        || age_assurance_state.is_some()
        || with_strike.is_some()
    {
        return SpaceQueryPlan::ExcludeSpaces;
    }
    let Some(scope) = subject_scope(
        subject,
        *include_all_user_records,
        *subject_type,
        collections,
    ) else {
        return SpaceQueryPlan::ExcludeSpaces;
    };

    SpaceQueryPlan::Include(SpaceEventFilter {
        sort_direction: *sort_direction,
        limit,
        cursor,
        types: types.clone(),
        created_by: created_by.clone(),
        created_after: created_after.clone(),
        created_before: created_before.clone(),
        subject: scope.subject,
        subject_type: scope.subject_type,
        collections: scope.collections,
        has_comment: *has_comment,
        comment_keywords: comment_keywords.clone(),
        added_labels: added_labels.clone(),
        removed_labels: removed_labels.clone(),
        added_tags: added_tags.clone(),
        removed_tags: removed_tags.clone(),
        report_types: report_types.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const AUTHOR: &str = "did:plc:ewvi7nxzyoun6zhxrhs64oiz";
    const SPACE: &str = "at:space/did:plc:d2mkddsbmnrgr3domzg5qexf/com.example.community/skey1";

    fn s(v: &str) -> Option<String> {
        Some(v.to_owned())
    }

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|i| (*i).to_owned()).collect()
    }

    fn v<const MAX: usize>(items: &[&str]) -> BoundedList<String, MAX> {
        BoundedList::try_from_vec(strings(items)).unwrap()
    }

    fn groups(items: &[&str]) -> TagGroups {
        parse_tag_groups(strings(items)).unwrap()
    }

    fn status(filter: QueryStatusesFilter) -> SpaceQueryPlan<SpaceStatusFilter> {
        plan_space_status_query(&filter, 11, None)
    }

    fn event(filter: QueryEventsFilter) -> SpaceQueryPlan<SpaceEventFilter> {
        plan_space_event_query(&filter, 11, None)
    }

    fn status_base() -> SpaceStatusFilter {
        SpaceStatusFilter {
            limit: 11,
            ..Default::default()
        }
    }

    fn event_base() -> SpaceEventFilter {
        SpaceEventFilter {
            limit: 11,
            ..Default::default()
        }
    }

    macro_rules! st {
        ($($field:ident : $value:expr),* $(,)?) => {
            status(QueryStatusesFilter { $($field: $value,)* ..Default::default() })
        };
    }

    macro_rules! st_ok {
        ($($field:ident : $value:expr),* $(,)?) => {
            SpaceQueryPlan::Include(SpaceStatusFilter { $($field: $value,)* ..status_base() })
        };
    }

    macro_rules! ev {
        ($($field:ident : $value:expr),* $(,)?) => {
            event(QueryEventsFilter { $($field: $value,)* ..Default::default() })
        };
    }

    macro_rules! ev_ok {
        ($($field:ident : $value:expr),* $(,)?) => {
            SpaceQueryPlan::Include(SpaceEventFilter { $($field: $value,)* ..event_base() })
        };
    }

    #[test]
    fn subject_type_parses_and_maps_to_space_rows() {
        for (raw, parsed, mapped) in [
            (
                "account",
                SubjectTypeFilter::Account,
                Some(SpaceSubjectType::Member),
            ),
            (
                "record",
                SubjectTypeFilter::Record,
                Some(SpaceSubjectType::Record),
            ),
            ("conversation", SubjectTypeFilter::Conversation, None),
        ] {
            assert_eq!(SubjectTypeFilter::parse(raw), Some(parsed));
            assert_eq!(parsed.space_subject_type(), mapped);
        }
        assert_eq!(SubjectTypeFilter::parse("space"), None);
    }

    fn assert_rejected<T: std::fmt::Debug>(result: Result<T, ModError>) {
        assert!(
            matches!(result, Err(ModError::InvalidRequest(_))),
            "{result:?}"
        );
    }

    #[test]
    fn bounded_list_enforces_item_count_and_size() {
        let items = |n: usize| vec!["x".to_owned(); n];
        assert_eq!(FilterList::try_from_vec(items(100)).unwrap().len(), 100);
        assert_rejected(FilterList::try_from_vec(items(101)));
        assert_eq!(CollectionList::try_from_vec(items(20)).unwrap().len(), 20);
        assert_rejected(CollectionList::try_from_vec(items(21)));
        assert!(FilterList::try_from_vec(vec!["x".repeat(1024)]).is_ok());
        assert_rejected(FilterList::try_from_vec(vec!["x".repeat(1025)]));

        let list: FilterList = v(&["a", "b", "c"]);
        assert_eq!(list.as_slice(), strings(&["a", "b", "c"]));
        let (b, rest) = list.partition(|i| i == "b");
        assert_eq!(b.into_vec(), strings(&["b"]));
        assert_eq!(rest.into_vec(), strings(&["a", "c"]));
        assert!(FilterList::default().is_empty());
    }

    #[test]
    fn tag_groups_split_and_are_bounded() {
        let parsed = groups(&["a && b", "c", " ", "&&"]);
        assert_eq!(parsed.as_slice(), [v(&["a", "b"]), v(&["c"])]);

        let terms = |n: usize| vec!["t"; n].join("&&");
        assert_eq!(groups(&[&terms(10)])[0].len(), 10);
        assert_rejected(parse_tag_groups(vec![terms(11)]));
        assert!(parse_tag_groups(vec!["t".to_owned(); 25]).is_ok());
        assert_rejected(parse_tag_groups(vec!["t".to_owned(); 26]));
        assert_rejected(parse_tag_groups(vec![" ".to_owned(); 26]));
    }

    #[test]
    fn comment_keywords_split_and_are_bounded() {
        let parsed = parse_comment_keywords("one|| ||two words").unwrap();
        assert_eq!(parsed.as_slice(), strings(&["one", "two words"]));

        let keywords = |n: usize| vec!["k"; n].join("||");
        assert_eq!(parse_comment_keywords(&keywords(25)).unwrap().len(), 25);
        assert_rejected(parse_comment_keywords(&keywords(26)));
        assert!(parse_comment_keywords(&"x".repeat(512)).is_ok());
        assert_rejected(parse_comment_keywords(&"x".repeat(513)));
        assert_rejected(parse_comment_keywords(&"|".repeat(513)));
    }

    #[test]
    fn status_filters_without_space_analog_exclude_spaces() {
        let excluded = [
            st!(sort_field: StatusSortField::PriorityScore),
            st!(sort_field: StatusSortField::ReportedRecordsCount),
            st!(sort_field: StatusSortField::TakendownRecordsCount),
            st!(min_priority_score: Some(0)),
            st!(min_priority_score: Some(1)),
            st!(min_strike_count: Some(0)),
            st!(min_strike_count: Some(1)),
            st!(min_account_suspend_count: Some(1)),
            st!(min_reported_records_count: Some(1)),
            st!(min_takendown_records_count: Some(1)),
            st!(hosting_statuses: v(&["active"])),
            st!(hosting_updated_after: s("t")),
            st!(hosting_updated_before: s("t")),
            st!(hosting_deleted_after: s("t")),
            st!(hosting_deleted_before: s("t")),
            st!(age_assurance_state: s("assured")),
            st!(subject_type: Some(SubjectTypeFilter::Conversation)),
            st!(subject: s("not a subject"), include_all_user_records: true),
        ];
        for (i, plan) in excluded.iter().enumerate() {
            assert_eq!(*plan, SpaceQueryPlan::ExcludeSpaces, "case {i}");
        }
    }

    #[test]
    fn status_thresholds_ignored_by_the_public_query_keep_spaces() {
        for plan in [
            st!(min_account_suspend_count: Some(0)),
            st!(min_reported_records_count: Some(0)),
            st!(min_takendown_records_count: Some(0)),
            st!(min_priority_score: Some(-1)),
            st!(min_strike_count: Some(-1)),
            st!(include_stats: true),
            st!(limit: 99, cursor: s("1::2")),
        ] {
            assert_eq!(plan, SpaceQueryPlan::Include(status_base()));
        }
    }

    #[test]
    fn status_supported_filters_pass_through() {
        let cases = [
            (st!(now_iso: "now".into()), st_ok!(now_iso: "now".into())),
            (
                st!(review_state: s("open")),
                st_ok!(review_state: s("open")),
            ),
            (st!(review_state: s("")), st_ok!()),
            (
                st!(last_reviewed_by: s("m")),
                st_ok!(last_reviewed_by: s("m")),
            ),
            (st!(reviewed_after: s("t")), st_ok!(reviewed_after: s("t"))),
            (
                st!(reviewed_before: s("t")),
                st_ok!(reviewed_before: s("t")),
            ),
            (st!(reported_after: s("t")), st_ok!(reported_after: s("t"))),
            (
                st!(reported_before: s("t")),
                st_ok!(reported_before: s("t")),
            ),
            (st!(takendown: true), st_ok!(takendown: true)),
            (st!(appealed: Some(false)), st_ok!(appealed: Some(false))),
            (st!(include_muted: true), st_ok!(include_muted: true)),
            (st!(only_muted: true), st_ok!(only_muted: true)),
            (
                st!(tag_groups: groups(&["a && b", "c"])),
                st_ok!(tag_groups: groups(&["a && b", "c"])),
            ),
            (
                st!(exclude_tags: v(&["x"])),
                st_ok!(exclude_tags: v(&["x"])),
            ),
            (
                st!(ignore_subjects: v(&[AUTHOR, SPACE])),
                st_ok!(ignore_dids: v(&[AUTHOR]), ignore_subject_keys: v(&[SPACE])),
            ),
            (
                st!(sort_field: StatusSortField::LastReviewedAt, sort_direction: SortDirection::Asc),
                st_ok!(sort: SpaceStatusSort::LastReviewedAt, sort_direction: SortDirection::Asc),
            ),
        ];
        for (i, (got, want)) in cases.iter().enumerate() {
            assert_eq!(got, want, "case {i}");
        }
    }

    #[test]
    fn status_cursor_and_limit_come_from_the_arguments() {
        let cursor = SpaceCursor {
            primary: None,
            id: -3,
        };
        let plan =
            plan_space_status_query(&QueryStatusesFilter::default(), 11, Some(cursor.clone()));
        assert_eq!(plan, st_ok!(cursor: Some(cursor.clone())));
        let plan = plan_space_event_query(&QueryEventsFilter::default(), 11, Some(cursor.clone()));
        assert_eq!(plan, ev_ok!(cursor: Some(cursor)));
    }

    #[test]
    fn queue_shard_applies_only_when_the_public_query_applies_it() {
        let shard = |seed: &str| SpaceQueueShard::new(4, 3, seed.to_owned());
        let valid = shard("x").unwrap();
        assert_eq!((valid.count(), valid.index(), valid.seed()), (4, 3, "x"));
        for (count, index) in [(0, 0), (-1, 0), (4, -1), (4, 4), (i64::MIN, i64::MIN)] {
            assert_eq!(SpaceQueueShard::new(count, index, String::new()), None);
        }
        assert_eq!(
            st!(queue_count: Some(4), queue_index: Some(3), queue_seed: s("x")),
            st_ok!(queue: shard("x"))
        );
        assert_eq!(
            st!(queue_count: Some(4), queue_index: Some(3)),
            st_ok!(queue: shard(""))
        );
        for plan in [
            st!(queue_count: Some(4)),
            st!(queue_index: Some(3)),
            st!(queue_seed: s("x")),
            st!(queue_count: Some(4), queue_index: Some(4)),
            st!(queue_count: Some(4), queue_index: Some(-1)),
            st!(queue_count: Some(0), queue_index: Some(0)),
        ] {
            assert_eq!(plan, st_ok!());
        }
        assert_eq!(
            st!(subject: s(AUTHOR), queue_count: Some(4), queue_index: Some(3)),
            st_ok!(subject: Some(SpaceSubjectMatch::Key(AUTHOR.into())))
        );
    }

    #[test]
    fn subject_type_and_collections_follow_public_precedence() {
        let posts = || v(&["app.bsky.feed.post"]);
        assert_eq!(
            st!(subject_type: Some(SubjectTypeFilter::Record), collections: posts()),
            st_ok!(subject_type: Some(SpaceSubjectType::Record), collections: posts())
        );
        assert_eq!(
            st!(subject_type: Some(SubjectTypeFilter::Account), collections: posts()),
            st_ok!(subject_type: Some(SpaceSubjectType::Member))
        );
        assert_eq!(
            ev!(subject_type: Some(SubjectTypeFilter::Record), collections: posts()),
            ev_ok!(subject_type: Some(SpaceSubjectType::Record), collections: posts())
        );
        assert_eq!(
            ev!(subject_type: Some(SubjectTypeFilter::Account), collections: posts()),
            ev_ok!(subject_type: Some(SpaceSubjectType::Member))
        );
        assert_eq!(
            ev!(subject: s(AUTHOR), subject_type: Some(SubjectTypeFilter::Record)),
            ev_ok!(subject: Some(SpaceSubjectMatch::Key(AUTHOR.into())))
        );
    }

    #[test]
    fn subject_overrides_the_conversation_subject_type() {
        let conversation = Some(SubjectTypeFilter::Conversation);
        for subject in [AUTHOR.to_owned(), format!("{SPACE}#{AUTHOR}")] {
            let key = Some(SpaceSubjectMatch::Key(subject.clone()));
            assert_eq!(
                st!(subject: Some(subject.clone()), subject_type: conversation),
                st_ok!(subject: key.clone())
            );
            assert_eq!(
                ev!(subject: Some(subject), subject_type: conversation),
                ev_ok!(subject: key)
            );
        }
        for subject in [None, s("")] {
            assert_eq!(
                st!(subject: subject.clone(), subject_type: conversation),
                SpaceQueryPlan::ExcludeSpaces
            );
            assert_eq!(
                ev!(subject: subject, subject_type: conversation),
                SpaceQueryPlan::ExcludeSpaces
            );
        }
    }

    #[test]
    fn include_all_user_records_matches_the_subject_owner() {
        let owner = "did:plc:d2mkddsbmnrgr3domzg5qexf";
        for (subject, did) in [
            (AUTHOR.to_owned(), AUTHOR),
            (format!("at://{AUTHOR}/app.bsky.feed.post/3k"), AUTHOR),
            (
                format!("{SPACE}/{AUTHOR}/app.bsky.feed.post/3k2yihcrp6f2c"),
                AUTHOR,
            ),
            (format!("{SPACE}#{AUTHOR}"), AUTHOR),
            (SPACE.to_owned(), owner),
        ] {
            assert_eq!(
                st!(subject: Some(subject.clone()), include_all_user_records: true),
                st_ok!(subject: Some(SpaceSubjectMatch::Author(did.into()))),
                "{subject}"
            );
            assert_eq!(
                ev!(subject: Some(subject.clone())),
                ev_ok!(subject: Some(SpaceSubjectMatch::Key(subject)))
            );
        }
        assert_eq!(
            st!(subject: s(""), include_all_user_records: true),
            st_ok!()
        );
    }

    #[test]
    fn event_filters_without_space_analog_exclude_spaces() {
        let excluded = [
            ev!(policies: v(&["p"])),
            ev!(mod_tool: v(&["t"])),
            ev!(batch_id: s("b")),
            ev!(age_assurance_state: s("assured")),
            ev!(with_strike: Some(true)),
            ev!(with_strike: Some(false)),
            ev!(subject_type: Some(SubjectTypeFilter::Conversation)),
        ];
        for (i, plan) in excluded.iter().enumerate() {
            assert_eq!(*plan, SpaceQueryPlan::ExcludeSpaces, "case {i}");
        }
    }

    #[test]
    fn event_supported_filters_pass_through() {
        let cases = [
            (ev!(types: v(&["t"])), ev_ok!(types: v(&["t"]))),
            (ev!(created_by: s("m")), ev_ok!(created_by: s("m"))),
            (ev!(created_after: s("t")), ev_ok!(created_after: s("t"))),
            (ev!(created_before: s("t")), ev_ok!(created_before: s("t"))),
            (ev!(has_comment: true), ev_ok!(has_comment: true)),
            (
                ev!(comment_keywords: v(&["one", "two words"])),
                ev_ok!(comment_keywords: v(&["one", "two words"])),
            ),
            (
                ev!(added_labels: v(&["l"])),
                ev_ok!(added_labels: v(&["l"])),
            ),
            (
                ev!(removed_labels: v(&["l"])),
                ev_ok!(removed_labels: v(&["l"])),
            ),
            (ev!(added_tags: v(&["g"])), ev_ok!(added_tags: v(&["g"]))),
            (
                ev!(removed_tags: v(&["g"])),
                ev_ok!(removed_tags: v(&["g"])),
            ),
            (
                ev!(report_types: v(&["r"])),
                ev_ok!(report_types: v(&["r"])),
            ),
            (
                ev!(sort_direction: SortDirection::Asc),
                ev_ok!(sort_direction: SortDirection::Asc),
            ),
            (ev!(limit: 99, cursor: s("1::2")), ev_ok!()),
        ];
        for (i, (got, want)) in cases.iter().enumerate() {
            assert_eq!(got, want, "case {i}");
        }
    }
}
