use crate::error::ModError;
use chrono::{DateTime, Datelike, Timelike, Utc};
use std::cmp::Ordering;

const JS_MAX_EPOCH_MS: i64 = 8_640_000_000_000_000;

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
    pub count: Option<i64>,
    pub id: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum SortDirection {
    Asc,
    #[default]
    Desc,
}

impl SortDirection {
    pub fn parse(input: Option<&str>) -> Result<Self, ModError> {
        match input {
            None => Ok(Self::Desc),
            Some("desc") => Ok(Self::Desc),
            Some("asc") => Ok(Self::Asc),
            Some(other) => Err(ModError::InvalidRequest(format!(
                "Invalid sortDirection: {other}"
            ))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Asc => "asc",
            Self::Desc => "desc",
        }
    }

    fn orient(self, ord: Ordering) -> Ordering {
        match self {
            Self::Asc => ord,
            Self::Desc => ord.reverse(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StatusSortField {
    LastReviewedAt,
    #[default]
    LastReportedAt,
    ReportedRecordsCount,
    TakendownRecordsCount,
    PriorityScore,
}

impl StatusSortField {
    pub fn parse(input: Option<&str>) -> Result<Self, ModError> {
        match input {
            None | Some("lastReportedAt") => Ok(Self::LastReportedAt),
            Some("lastReviewedAt") => Ok(Self::LastReviewedAt),
            Some("reportedRecordsCount") => Ok(Self::ReportedRecordsCount),
            Some("takendownRecordsCount") => Ok(Self::TakendownRecordsCount),
            Some("priorityScore") => Ok(Self::PriorityScore),
            Some(other) => Err(ModError::InvalidRequest(format!(
                "Invalid sortField: {other}"
            ))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::LastReviewedAt => "lastReviewedAt",
            Self::LastReportedAt => "lastReportedAt",
            Self::ReportedRecordsCount => "reportedRecordsCount",
            Self::TakendownRecordsCount => "takendownRecordsCount",
            Self::PriorityScore => "priorityScore",
        }
    }

    pub fn is_count(self) -> bool {
        matches!(
            self,
            Self::ReportedRecordsCount | Self::TakendownRecordsCount | Self::PriorityScore
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatusCursorRow<'a> {
    pub last_reviewed_at: Option<&'a str>,
    pub last_reported_at: Option<&'a str>,
    pub id: i64,
}

fn malformed() -> ModError {
    ModError::InvalidRequest("Malformed cursor".to_owned())
}

pub fn iso_to_epoch_ms(iso: &str) -> Result<i64, ModError> {
    DateTime::parse_from_rfc3339(iso)
        .map(|dt| dt.timestamp_millis())
        .map_err(|_| ModError::InvalidRequest(format!("invalid datetime: {iso}")))
}

pub fn epoch_ms_to_iso(ms: i64) -> Result<String, ModError> {
    let dt = DateTime::<Utc>::from_timestamp_millis(ms)
        .filter(|dt| (0..=9999).contains(&dt.year()))
        .ok_or_else(|| ModError::InvalidRequest(format!("datetime out of range: {ms}")))?;
    Ok(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        dt.year(),
        dt.month(),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second(),
        dt.timestamp_subsec_millis()
    ))
}

fn js_parse_int(input: &str) -> Option<i64> {
    let trimmed = input.trim_start();
    let (negative, rest) = match trimmed.as_bytes().first() {
        Some(b'-') => (true, &trimmed[1..]),
        Some(b'+') => (false, &trimmed[1..]),
        _ => (false, trimmed),
    };
    let digits_len = rest.bytes().take_while(u8::is_ascii_digit).count();
    let magnitude = rest[..digits_len].parse::<i64>().ok()?;
    Some(if negative { -magnitude } else { magnitude })
}

pub fn js_epoch_ms_to_iso(primary: &str) -> Result<String, ModError> {
    let ms = js_parse_int(primary)
        .filter(|ms| ms.abs() <= JS_MAX_EPOCH_MS)
        .ok_or_else(malformed)?;
    epoch_ms_to_iso(ms).map_err(|_| malformed())
}

fn split_cursor(cursor: &str, allow_empty_primary: bool) -> Result<(&str, &str), ModError> {
    let mut parts = cursor.split("::");
    let primary = parts.next().unwrap_or_default();
    let secondary = parts.next().unwrap_or_default();
    if parts.next().is_some()
        || secondary.is_empty()
        || (primary.is_empty() && !allow_empty_primary)
    {
        return Err(malformed());
    }
    Ok((primary, secondary))
}

fn parse_id(secondary: &str) -> Result<i64, ModError> {
    secondary.parse::<i64>().map_err(|_| malformed())
}

pub fn parse_time_id_cursor(cursor: &str) -> Result<TimeIdKeyset, ModError> {
    let (primary, secondary) = split_cursor(cursor, false)?;
    Ok(TimeIdKeyset {
        primary: js_epoch_ms_to_iso(primary)?,
        id: parse_id(secondary)?,
    })
}

pub fn decode_time_id_cursor(cursor: Option<&str>) -> Result<Option<TimeIdKeyset>, ModError> {
    match cursor {
        None | Some("") => Ok(None),
        Some(c) => parse_time_id_cursor(c).map(Some),
    }
}

pub fn format_time_id_cursor(keyset: &TimeIdKeyset) -> Result<String, ModError> {
    Ok(format!(
        "{}::{}",
        iso_to_epoch_ms(&keyset.primary)?,
        keyset.id
    ))
}

pub fn encode_status_cursor(
    sort_field: StatusSortField,
    row: &StatusCursorRow<'_>,
) -> Result<String, ModError> {
    let ts = match sort_field {
        StatusSortField::LastReviewedAt => row.last_reviewed_at,
        _ => row.last_reported_at,
    };
    let primary = match ts.filter(|t| !t.is_empty()) {
        Some(t) => iso_to_epoch_ms(t)
            .map_err(|e| ModError::Internal(e.to_string()))?
            .to_string(),
        None => String::new(),
    };
    Ok(format!("{primary}::{}", row.id))
}

pub fn decode_status_cursor(cursor: Option<&str>) -> Result<Option<StatusKeyset>, ModError> {
    let Some(cursor) = cursor.filter(|c| !c.is_empty()) else {
        return Ok(None);
    };
    let (primary, secondary) = split_cursor(cursor, true)?;
    let primary = if primary.is_empty() {
        None
    } else {
        Some(js_epoch_ms_to_iso(primary)?)
    };
    Ok(Some(StatusKeyset {
        primary,
        id: parse_id(secondary)?,
    }))
}

pub fn decode_count_cursor(cursor: Option<&str>) -> Result<Option<CountKeyset>, ModError> {
    match decode_status_cursor(cursor)? {
        None => Ok(None),
        Some(StatusKeyset { primary: None, id }) => Ok(Some(CountKeyset { count: None, id })),
        Some(StatusKeyset {
            primary: Some(_), ..
        }) => Err(malformed()),
    }
}

pub fn compare_time_id(
    a_ms: i64,
    a_id: i64,
    b_ms: i64,
    b_id: i64,
    direction: SortDirection,
) -> Ordering {
    direction.orient(a_ms.cmp(&b_ms).then_with(|| a_id.cmp(&b_id)))
}

pub fn time_id_row_after_cursor(
    row_ms: i64,
    row_id: i64,
    cursor: &TimeIdKeyset,
    direction: SortDirection,
) -> Result<bool, ModError> {
    let cursor_ms = iso_to_epoch_ms(&cursor.primary)?;
    Ok(compare_time_id(row_ms, row_id, cursor_ms, cursor.id, direction) == Ordering::Greater)
}

pub fn compare_nullable_keyset<T: Ord>(
    a_primary: Option<T>,
    a_id: i64,
    b_primary: Option<T>,
    b_id: i64,
    direction: SortDirection,
) -> Ordering {
    match (a_primary, b_primary) {
        (Some(a), Some(b)) => direction.orient(a.cmp(&b).then_with(|| a_id.cmp(&b_id))),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => direction.orient(a_id.cmp(&b_id)),
    }
}

pub fn nullable_row_after_cursor(
    row_primary: Option<i64>,
    row_id: i64,
    cursor_primary: Option<i64>,
    cursor_id: i64,
    direction: SortDirection,
) -> bool {
    let id_ok = match direction {
        SortDirection::Asc => row_id > cursor_id,
        SortDirection::Desc => row_id < cursor_id,
    };
    match (cursor_primary, row_primary) {
        (None, None) => id_ok,
        (None, Some(_)) => false,
        (Some(_), None) => true,
        (Some(c), Some(r)) => match direction {
            SortDirection::Asc => (r, row_id) > (c, cursor_id),
            SortDirection::Desc => (r, row_id) < (c, cursor_id),
        },
    }
}

pub fn status_row_after_cursor(
    row_primary_iso: Option<&str>,
    row_id: i64,
    cursor: &StatusKeyset,
    direction: SortDirection,
) -> Result<bool, ModError> {
    let row_ms = row_primary_iso.map(iso_to_epoch_ms).transpose()?;
    let cursor_ms = cursor.primary.as_deref().map(iso_to_epoch_ms).transpose()?;
    Ok(nullable_row_after_cursor(
        row_ms, row_id, cursor_ms, cursor.id, direction,
    ))
}

pub fn count_row_after_cursor(
    row_count: Option<i64>,
    row_id: i64,
    cursor: &CountKeyset,
    direction: SortDirection,
) -> bool {
    nullable_row_after_cursor(row_count, row_id, cursor.count, cursor.id, direction)
}

pub fn compare_iso_ms_nulls_last_desc(
    a_ts: Option<&str>,
    a_id: i64,
    b_ts: Option<&str>,
    b_id: i64,
) -> Ordering {
    let to_ms = |t: Option<&str>| t.and_then(|t| iso_to_epoch_ms(t).ok());
    compare_nullable_keyset(to_ms(a_ts), a_id, to_ms(b_ts), b_id, SortDirection::Desc)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ISO: &str = "2026-12-18T05:17:20.892Z";
    const MS: i64 = 1_797_571_040_892;

    #[test]
    fn iso_ms_roundtrip() -> Result<(), ModError> {
        assert_eq!(iso_to_epoch_ms(ISO)?, MS);
        assert_eq!(epoch_ms_to_iso(MS)?, ISO);
        assert_eq!(epoch_ms_to_iso(0)?, "1970-01-01T00:00:00.000Z");
        assert_eq!(iso_to_epoch_ms("2026-12-18T00:17:20.892-05:00")?, MS);
        assert!(iso_to_epoch_ms("not a date").is_err());
        assert!(epoch_ms_to_iso(JS_MAX_EPOCH_MS).is_err());
        Ok(())
    }

    #[test]
    fn time_id_cursor_matches_oracle_fixture() -> Result<(), ModError> {
        let ks = parse_time_id_cursor("1797571040892::1")?;
        assert_eq!(
            ks,
            TimeIdKeyset {
                primary: ISO.to_owned(),
                id: 1
            }
        );
        assert_eq!(format_time_id_cursor(&ks)?, "1797571040892::1");
        Ok(())
    }

    #[test]
    fn time_id_cursor_rejects_malformed() {
        for bad in [
            "",
            "::1",
            "123::",
            "123",
            "a::b::c",
            "abc::1",
            "123::abc",
            "99999999999999999999::1",
            "8640000000000001::1",
        ] {
            assert_eq!(parse_time_id_cursor(bad), Err(malformed()), "{bad}");
        }
    }

    #[test]
    fn time_id_cursor_parse_int_is_lenient_like_js() -> Result<(), ModError> {
        assert_eq!(parse_time_id_cursor("1797571040892abc::7")?.primary, ISO);
        assert_eq!(
            parse_time_id_cursor(" 0::7")?.primary,
            "1970-01-01T00:00:00.000Z"
        );
        assert_eq!(decode_time_id_cursor(None)?, None);
        assert_eq!(decode_time_id_cursor(Some(""))?, None);
        Ok(())
    }

    #[test]
    fn status_cursor_matches_oracle_fixture() -> Result<(), ModError> {
        let row = StatusCursorRow {
            last_reviewed_at: Some("2026-12-18T05:17:20.930Z"),
            last_reported_at: None,
            id: 1,
        };
        assert_eq!(
            encode_status_cursor(StatusSortField::LastReportedAt, &row)?,
            "::1"
        );
        assert_eq!(
            encode_status_cursor(StatusSortField::LastReviewedAt, &row)?,
            "1797571040930::1"
        );
        assert_eq!(
            decode_status_cursor(Some("::1"))?,
            Some(StatusKeyset {
                primary: None,
                id: 1
            })
        );
        assert_eq!(
            decode_status_cursor(Some("1797571040892::4"))?,
            Some(StatusKeyset {
                primary: Some(ISO.to_owned()),
                id: 4
            })
        );
        assert_eq!(decode_status_cursor(None)?, None);
        Ok(())
    }

    #[test]
    fn count_sorts_encode_last_reported_at_like_upstream() -> Result<(), ModError> {
        let row = StatusCursorRow {
            last_reviewed_at: Some("2026-12-18T05:17:20.930Z"),
            last_reported_at: Some(ISO),
            id: 9,
        };
        for f in [
            StatusSortField::ReportedRecordsCount,
            StatusSortField::TakendownRecordsCount,
            StatusSortField::PriorityScore,
        ] {
            assert!(f.is_count());
            assert_eq!(encode_status_cursor(f, &row)?, "1797571040892::9");
        }
        assert_eq!(
            decode_count_cursor(Some("::3"))?,
            Some(CountKeyset { count: None, id: 3 })
        );
        assert_eq!(
            decode_count_cursor(Some("1797571040892::3")),
            Err(malformed())
        );
        Ok(())
    }

    #[test]
    fn status_cursor_rejects_malformed() {
        for bad in ["::", "1::", "1::2::3", "x::1", "1::y"] {
            assert_eq!(decode_status_cursor(Some(bad)), Err(malformed()), "{bad}");
        }
    }

    #[test]
    fn sort_params_parse() -> Result<(), ModError> {
        assert_eq!(SortDirection::parse(None)?, SortDirection::Desc);
        assert_eq!(SortDirection::parse(Some("asc"))?, SortDirection::Asc);
        assert!(SortDirection::parse(Some("up")).is_err());
        for f in [
            StatusSortField::LastReviewedAt,
            StatusSortField::LastReportedAt,
            StatusSortField::ReportedRecordsCount,
            StatusSortField::TakendownRecordsCount,
            StatusSortField::PriorityScore,
        ] {
            assert_eq!(StatusSortField::parse(Some(f.as_str()))?, f);
        }
        assert_eq!(
            StatusSortField::parse(None)?,
            StatusSortField::LastReportedAt
        );
        assert!(!StatusSortField::LastReviewedAt.is_count());
        assert!(StatusSortField::parse(Some("createdAt")).is_err());
        Ok(())
    }

    #[test]
    fn nullable_ordering_is_nulls_last_both_directions() {
        let mut rows = vec![
            (None, 1),
            (Some(5), 2),
            (Some(5), 3),
            (None, 4),
            (Some(9), 5),
        ];
        rows.sort_by(|a, b| compare_nullable_keyset(a.0, a.1, b.0, b.1, SortDirection::Desc));
        assert_eq!(
            rows,
            vec![
                (Some(9), 5),
                (Some(5), 3),
                (Some(5), 2),
                (None, 4),
                (None, 1)
            ]
        );
        rows.sort_by(|a, b| compare_nullable_keyset(a.0, a.1, b.0, b.1, SortDirection::Asc));
        assert_eq!(
            rows,
            vec![
                (Some(5), 2),
                (Some(5), 3),
                (Some(9), 5),
                (None, 1),
                (None, 4)
            ]
        );
    }

    fn paginate(
        rows: &[(Option<i64>, i64)],
        direction: SortDirection,
        page: usize,
    ) -> Vec<(Option<i64>, i64)> {
        let mut sorted = rows.to_vec();
        sorted.sort_by(|a, b| compare_nullable_keyset(a.0, a.1, b.0, b.1, direction));
        let mut out = Vec::new();
        let mut cursor: Option<(Option<i64>, i64)> = None;
        loop {
            let next: Vec<_> = sorted
                .iter()
                .filter(|r| match cursor {
                    None => true,
                    Some((cp, cid)) => nullable_row_after_cursor(r.0, r.1, cp, cid, direction),
                })
                .take(page)
                .copied()
                .collect();
            let Some(last) = next.last().copied() else {
                break;
            };
            out.extend(next);
            cursor = Some(last);
        }
        out
    }

    #[test]
    fn keyset_pagination_visits_every_row_once_in_order() {
        let rows = vec![
            (None, 1),
            (Some(5), 2),
            (Some(5), 3),
            (None, 4),
            (Some(9), 5),
            (Some(1), 6),
            (None, 7),
        ];
        for direction in [SortDirection::Asc, SortDirection::Desc] {
            let mut sorted = rows.clone();
            sorted.sort_by(|a, b| compare_nullable_keyset(a.0, a.1, b.0, b.1, direction));
            for page in 1..=4 {
                assert_eq!(
                    paginate(&rows, direction, page),
                    sorted,
                    "{direction:?} {page}"
                );
            }
        }
    }

    #[test]
    fn status_and_count_cursor_filters() -> Result<(), ModError> {
        let cursor = StatusKeyset {
            primary: Some(ISO.to_owned()),
            id: 4,
        };
        let earlier = "2026-12-18T05:17:20.000Z";
        assert!(status_row_after_cursor(
            Some(earlier),
            9,
            &cursor,
            SortDirection::Desc
        )?);
        assert!(!status_row_after_cursor(
            Some(earlier),
            9,
            &cursor,
            SortDirection::Asc
        )?);
        assert!(status_row_after_cursor(
            Some(ISO),
            3,
            &cursor,
            SortDirection::Desc
        )?);
        assert!(!status_row_after_cursor(
            Some(ISO),
            4,
            &cursor,
            SortDirection::Desc
        )?);
        assert!(status_row_after_cursor(
            None,
            1,
            &cursor,
            SortDirection::Desc
        )?);
        let null_cursor = StatusKeyset {
            primary: None,
            id: 4,
        };
        assert!(!status_row_after_cursor(
            Some(ISO),
            1,
            &null_cursor,
            SortDirection::Desc
        )?);
        assert!(status_row_after_cursor(
            None,
            3,
            &null_cursor,
            SortDirection::Desc
        )?);
        assert!(status_row_after_cursor(
            None,
            5,
            &null_cursor,
            SortDirection::Asc
        )?);
        let count = CountKeyset {
            count: Some(3),
            id: 2,
        };
        assert!(count_row_after_cursor(
            Some(2),
            9,
            &count,
            SortDirection::Desc
        ));
        assert!(count_row_after_cursor(
            Some(3),
            1,
            &count,
            SortDirection::Desc
        ));
        assert!(!count_row_after_cursor(
            Some(3),
            2,
            &count,
            SortDirection::Desc
        ));
        assert!(count_row_after_cursor(
            Some(4),
            1,
            &count,
            SortDirection::Asc
        ));
        Ok(())
    }

    #[test]
    fn time_id_ordering_and_filter() -> Result<(), ModError> {
        let cursor = TimeIdKeyset {
            primary: ISO.to_owned(),
            id: 5,
        };
        assert!(time_id_row_after_cursor(
            MS,
            4,
            &cursor,
            SortDirection::Desc
        )?);
        assert!(time_id_row_after_cursor(
            MS - 1,
            99,
            &cursor,
            SortDirection::Desc
        )?);
        assert!(!time_id_row_after_cursor(
            MS,
            5,
            &cursor,
            SortDirection::Desc
        )?);
        assert!(time_id_row_after_cursor(
            MS,
            6,
            &cursor,
            SortDirection::Asc
        )?);
        assert_eq!(
            compare_time_id(MS, 1, MS, 2, SortDirection::Desc),
            Ordering::Greater
        );
        Ok(())
    }

    #[test]
    fn legacy_iso_comparator_still_nulls_last_desc() {
        assert_eq!(
            compare_iso_ms_nulls_last_desc(Some(ISO), 1, None, 2),
            Ordering::Less
        );
        assert_eq!(
            compare_iso_ms_nulls_last_desc(Some("2026-12-18T05:17:20.000Z"), 1, Some(ISO), 1),
            Ordering::Greater
        );
        assert_eq!(
            compare_iso_ms_nulls_last_desc(None, 1, None, 2),
            Ordering::Greater
        );
    }
}
