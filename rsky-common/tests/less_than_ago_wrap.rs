use chrono::{DateTime, Utc};
use rsky_common::time::less_than_ago_s;

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

/// less_than_ago_s is false for a pre-epoch timestamp with a small positive range.
#[test]
fn regression_less_than_ago_s_wraps_on_pre_epoch_time() {
    let t = DateTime::<Utc>::from_timestamp(-1000, 0).unwrap();
    let actual = less_than_ago_s(t, 100);
    assert!(
        !actual,
        "less_than_ago_s(pre-epoch, 100) returned true — (timestamp as usize) wrapped; \
         correct answer is false (now is decades past epoch-900s)"
    );
}

/// less_than_ago_s is false for a future timestamp with a negative range.
#[test]
fn regression_less_than_ago_s_wraps_on_negative_range() {
    let now = now_secs();
    let t = DateTime::<Utc>::from_timestamp(now + 100, 0).unwrap();
    let actual = less_than_ago_s(t, i32::MIN);
    assert!(
        !actual,
        "less_than_ago_s(future, i32::MIN) returned true — range as usize wrapped"
    );
}

/// less_than_ago_s is true for a future timestamp with a positive range.
#[test]
fn guard_future_timestamp_positive_range_is_true() {
    let t = DateTime::<Utc>::from_timestamp(now_secs() + 100, 0).unwrap();
    assert!(
        less_than_ago_s(t, 200),
        "future timestamp with positive range must stay true (behavior-preserving fix)"
    );
}

/// less_than_ago_s is true for a past timestamp within the range and false outside it.
#[test]
fn guard_ordinary_timestamps_unchanged() {
    let now = now_secs();
    let t = DateTime::<Utc>::from_timestamp(now - 50, 0).unwrap();
    assert!(
        less_than_ago_s(t, 100),
        "50s-old token with 100s range must be true"
    );
    let t = DateTime::<Utc>::from_timestamp(now - 200, 0).unwrap();
    assert!(
        !less_than_ago_s(t, 100),
        "200s-old token with 100s range must be false"
    );
}
