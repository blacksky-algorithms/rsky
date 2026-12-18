use crate::error::ModError;
use std::cmp::Ordering;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimeIdKeyset {
    pub primary: String,
    pub id: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusKeyset {
    pub primary: Option<String>,
    pub id: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CountKeyset {
    pub count: i64,
    pub id: i64,
}

pub fn compare_iso_ms_nulls_last_desc(
    a_ts: Option<&str>,
    a_id: i64,
    b_ts: Option<&str>,
    b_id: i64,
) -> Ordering {
    match (a_ts, b_ts) {
        (Some(a), Some(b)) => b.cmp(a).then_with(|| b_id.cmp(&a_id)),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => b_id.cmp(&a_id),
    }
}

pub fn parse_time_id_cursor(cursor: &str) -> Result<TimeIdKeyset, ModError> {
    let (primary, id_str) = cursor
        .split_once("::")
        .ok_or_else(|| ModError::InvalidRequest("malformed cursor".to_owned()))?;
    let id = id_str
        .parse::<i64>()
        .map_err(|_| ModError::InvalidRequest("malformed cursor id".to_owned()))?;
    Ok(TimeIdKeyset {
        primary: primary.to_owned(),
        id,
    })
}

pub fn format_time_id_cursor(keyset: &TimeIdKeyset) -> String {
    format!("{}::{}", keyset.primary, keyset.id)
}
