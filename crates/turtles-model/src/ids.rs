use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::num::NonZeroU32;
use std::str::FromStr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::limits::{
    DEFAULT_TIMEOUT_MULTIPLIER, MAX_TIMEOUT_MULTIPLIER, MAX_WORKSPACE_MUTANT_SITES,
};

pub const MAX_CANONICAL_TEST_KEY_BYTES: usize = 4096;
pub const MAX_SHARDS: u32 = MAX_WORKSPACE_MUTANT_SITES;

#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum IdValidationError {
    #[error("mutant id must be in range 1..={max}")]
    InvalidMutantId { max: u32 },
    #[error("shard specification must be '<index>/<total>' with 1 <= index <= total")]
    InvalidShardSpec,
    #[error("timeout multiplier must be finite and in (0.0, {max}]")]
    InvalidTimeoutMultiplier { max: f64 },
    #[error("score threshold must be finite and in 0.0..=100.0")]
    InvalidScoreThreshold,
    #[error("expected 64 lowercase hexadecimal characters for {kind}")]
    InvalidHexDigest { kind: &'static str },
    #[error(
        "canonical test key must be non-empty, <= {max} bytes, and contain no control characters"
    )]
    InvalidCanonicalTestKey { max: usize },
    #[error("timestamp must be a valid RFC 3339 UTC timestamp ending in 'Z'")]
    InvalidRfc3339Utc,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "u32", into = "u32")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct MutantId(NonZeroU32);

impl MutantId {
    pub const fn get(self) -> u32 {
        self.0.get()
    }

    pub const fn as_non_zero(self) -> NonZeroU32 {
        self.0
    }
}

impl TryFrom<u32> for MutantId {
    type Error = IdValidationError;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        if value == 0 || value > MAX_WORKSPACE_MUTANT_SITES {
            return Err(IdValidationError::InvalidMutantId {
                max: MAX_WORKSPACE_MUTANT_SITES,
            });
        }
        NonZeroU32::new(value)
            .map(Self)
            .ok_or(IdValidationError::InvalidMutantId {
                max: MAX_WORKSPACE_MUTANT_SITES,
            })
    }
}

impl From<MutantId> for u32 {
    fn from(value: MutantId) -> Self {
        value.0.get()
    }
}

impl FromStr for MutantId {
    type Err = IdValidationError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let parsed = parse_canonical_u32(s).ok_or(IdValidationError::InvalidMutantId {
            max: MAX_WORKSPACE_MUTANT_SITES,
        })?;
        Self::try_from(parsed)
    }
}

impl fmt::Display for MutantId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0.get())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(with = "String"))]
pub struct ShardSpec {
    index: u32,
    total: u32,
}

impl ShardSpec {
    pub fn new(index: u32, total: u32) -> Result<Self, IdValidationError> {
        if total == 0 || total > MAX_SHARDS || index == 0 || index > total {
            return Err(IdValidationError::InvalidShardSpec);
        }
        Ok(Self { index, total })
    }

    pub const fn index(self) -> u32 {
        self.index
    }

    pub const fn total(self) -> u32 {
        self.total
    }
}

impl TryFrom<&str> for ShardSpec {
    type Error = IdValidationError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        let Some((lhs, rhs)) = value.split_once('/') else {
            return Err(IdValidationError::InvalidShardSpec);
        };
        if rhs.contains('/') {
            return Err(IdValidationError::InvalidShardSpec);
        }
        let index = parse_canonical_u32(lhs).ok_or(IdValidationError::InvalidShardSpec)?;
        let total = parse_canonical_u32(rhs).ok_or(IdValidationError::InvalidShardSpec)?;
        Self::new(index, total)
    }
}

impl TryFrom<String> for ShardSpec {
    type Error = IdValidationError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::try_from(value.as_str())
    }
}

impl FromStr for ShardSpec {
    type Err = IdValidationError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::try_from(s)
    }
}

impl From<ShardSpec> for String {
    fn from(value: ShardSpec) -> Self {
        value.to_string()
    }
}

impl fmt::Display for ShardSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.index, self.total)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "f64", into = "f64")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct TimeoutMultiplier(f64);

impl TimeoutMultiplier {
    pub const fn get(self) -> f64 {
        self.0
    }
}

impl Default for TimeoutMultiplier {
    fn default() -> Self {
        Self(DEFAULT_TIMEOUT_MULTIPLIER)
    }
}

impl TryFrom<f64> for TimeoutMultiplier {
    type Error = IdValidationError;

    fn try_from(value: f64) -> Result<Self, Self::Error> {
        if !value.is_finite() || value <= 0.0 || value > MAX_TIMEOUT_MULTIPLIER {
            return Err(IdValidationError::InvalidTimeoutMultiplier {
                max: MAX_TIMEOUT_MULTIPLIER,
            });
        }
        Ok(Self(value))
    }
}

impl From<TimeoutMultiplier> for f64 {
    fn from(value: TimeoutMultiplier) -> Self {
        value.0
    }
}

impl FromStr for TimeoutMultiplier {
    type Err = IdValidationError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.is_empty() || s.trim() != s {
            return Err(IdValidationError::InvalidTimeoutMultiplier {
                max: MAX_TIMEOUT_MULTIPLIER,
            });
        }
        let parsed = s
            .parse::<f64>()
            .map_err(|_| IdValidationError::InvalidTimeoutMultiplier {
                max: MAX_TIMEOUT_MULTIPLIER,
            })?;
        Self::try_from(parsed)
    }
}

impl fmt::Display for TimeoutMultiplier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(try_from = "f64", into = "f64")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ScoreThreshold(f64);

impl ScoreThreshold {
    pub const fn get(self) -> f64 {
        self.0
    }

    pub const fn to_bits(self) -> u64 {
        self.0.to_bits()
    }
}

impl PartialEq for ScoreThreshold {
    fn eq(&self, other: &Self) -> bool {
        self.to_bits() == other.to_bits()
    }
}

impl Eq for ScoreThreshold {}

impl PartialOrd for ScoreThreshold {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ScoreThreshold {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.total_cmp(&other.0)
    }
}

impl Hash for ScoreThreshold {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.to_bits().hash(state);
    }
}

impl TryFrom<f64> for ScoreThreshold {
    type Error = IdValidationError;

    fn try_from(value: f64) -> Result<Self, Self::Error> {
        if !value.is_finite() || !(0.0..=100.0).contains(&value) {
            return Err(IdValidationError::InvalidScoreThreshold);
        }
        let normalized = if value == 0.0 { 0.0 } else { value };
        Ok(Self(normalized))
    }
}

impl From<ScoreThreshold> for f64 {
    fn from(value: ScoreThreshold) -> Self {
        value.0
    }
}

impl FromStr for ScoreThreshold {
    type Err = IdValidationError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.is_empty() || s.trim() != s {
            return Err(IdValidationError::InvalidScoreThreshold);
        }
        let parsed = s
            .parse::<f64>()
            .map_err(|_| IdValidationError::InvalidScoreThreshold)?;
        Self::try_from(parsed)
    }
}

impl fmt::Display for ScoreThreshold {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Fingerprint(String);

impl Fingerprint {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for Fingerprint {
    type Error = IdValidationError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if !is_valid_blake3_hex(&value) {
            return Err(IdValidationError::InvalidHexDigest {
                kind: "fingerprint",
            });
        }
        Ok(Self(value))
    }
}

impl TryFrom<&str> for Fingerprint {
    type Error = IdValidationError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from(value.to_owned())
    }
}

impl FromStr for Fingerprint {
    type Err = IdValidationError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::try_from(s)
    }
}

impl From<Fingerprint> for String {
    fn from(value: Fingerprint) -> Self {
        value.0
    }
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CacheKey(String);

impl CacheKey {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for CacheKey {
    type Error = IdValidationError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if !is_valid_blake3_hex(&value) {
            return Err(IdValidationError::InvalidHexDigest { kind: "cache_key" });
        }
        Ok(Self(value))
    }
}

impl TryFrom<&str> for CacheKey {
    type Error = IdValidationError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from(value.to_owned())
    }
}

impl FromStr for CacheKey {
    type Err = IdValidationError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::try_from(s)
    }
}

impl From<CacheKey> for String {
    fn from(value: CacheKey) -> Self {
        value.0
    }
}

impl fmt::Display for CacheKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CanonicalTestKey(String);

impl CanonicalTestKey {
    pub fn from_parts(
        package: &str,
        target_kind: &str,
        target_name: &str,
        test_name: &str,
    ) -> Result<Self, IdValidationError> {
        if package.is_empty()
            || target_kind.is_empty()
            || target_name.is_empty()
            || test_name.is_empty()
            || package.contains(':')
            || target_kind.contains(':')
            || target_name.contains(':')
            || package.chars().any(is_control_char)
            || target_kind.chars().any(is_control_char)
            || target_name.chars().any(is_control_char)
            || test_name.chars().any(is_control_char)
        {
            return Err(IdValidationError::InvalidCanonicalTestKey {
                max: MAX_CANONICAL_TEST_KEY_BYTES,
            });
        }
        Self::try_from(format!(
            "{package}::{target_kind}::{target_name}::{test_name}"
        ))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for CanonicalTestKey {
    type Error = IdValidationError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if value.is_empty()
            || value.len() > MAX_CANONICAL_TEST_KEY_BYTES
            || value.chars().any(is_control_char)
        {
            return Err(IdValidationError::InvalidCanonicalTestKey {
                max: MAX_CANONICAL_TEST_KEY_BYTES,
            });
        }
        Ok(Self(value))
    }
}

impl TryFrom<&str> for CanonicalTestKey {
    type Error = IdValidationError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from(value.to_owned())
    }
}

impl FromStr for CanonicalTestKey {
    type Err = IdValidationError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::try_from(s)
    }
}

impl From<CanonicalTestKey> for String {
    fn from(value: CanonicalTestKey) -> Self {
        value.0
    }
}

impl fmt::Display for CanonicalTestKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Rfc3339Utc(String);

impl Rfc3339Utc {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn now_utc() -> Self {
        let duration = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO);
        let secs = duration.as_secs();
        let millis = duration.subsec_millis();

        let days = (secs / 86_400) as i64;
        let rem = secs % 86_400;
        let hour = rem / 3_600;
        let minute = (rem % 3_600) / 60;
        let second = rem % 60;

        // Civil date from Unix epoch days (Howard Hinnant algorithm).
        let z = days + 719_468;
        let era = z.div_euclid(146_097);
        let doe = (z - era * 146_097) as u64;
        let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
        let y = yoe as i64 + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let day = doy - (153 * mp + 2) / 5 + 1;
        let month = if mp < 10 { mp + 3 } else { mp - 9 };
        let year = y + i64::from(month <= 2);

        let rendered =
            format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z");
        debug_assert!(is_valid_rfc3339_utc(&rendered));
        Self(rendered)
    }
}

impl TryFrom<String> for Rfc3339Utc {
    type Error = IdValidationError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if !is_valid_rfc3339_utc(&value) {
            return Err(IdValidationError::InvalidRfc3339Utc);
        }
        Ok(Self(value))
    }
}

impl TryFrom<&str> for Rfc3339Utc {
    type Error = IdValidationError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from(value.to_owned())
    }
}

impl FromStr for Rfc3339Utc {
    type Err = IdValidationError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::try_from(s)
    }
}

impl From<Rfc3339Utc> for String {
    fn from(value: Rfc3339Utc) -> Self {
        value.0
    }
}

impl fmt::Display for Rfc3339Utc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn parse_canonical_u32(s: &str) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if s.len() > 1 && s.starts_with('0') {
        return None;
    }
    s.parse::<u32>().ok()
}

fn is_valid_blake3_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_control_char(c: char) -> bool {
    let code = u32::from(c);
    code < 0x20 || code == 0x7f || (0x80..=0x9f).contains(&code)
}

fn is_valid_rfc3339_utc(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() < 20 || !s.ends_with('Z') {
        return false;
    }
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return false;
    }

    let Some(year) = parse_fixed_digits(&s[0..4]) else {
        return false;
    };
    let Some(month) = parse_fixed_digits(&s[5..7]) else {
        return false;
    };
    let Some(day) = parse_fixed_digits(&s[8..10]) else {
        return false;
    };
    let Some(hour) = parse_fixed_digits(&s[11..13]) else {
        return false;
    };
    let Some(minute) = parse_fixed_digits(&s[14..16]) else {
        return false;
    };
    let Some(second) = parse_fixed_digits(&s[17..19]) else {
        return false;
    };

    if !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 59 {
        return false;
    }

    let max_day = days_in_month(year, month);
    if day < 1 || day > max_day {
        return false;
    }

    if bytes.len() == 20 {
        return true;
    }

    if bytes[19] != b'.' {
        return false;
    }
    let frac = &s[20..bytes.len() - 1];
    (1..=9).contains(&frac.len()) && frac.bytes().all(|b| b.is_ascii_digit())
}

fn parse_fixed_digits(s: &str) -> Option<u32> {
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u32>().ok()
}

fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::str::FromStr;

    use proptest::prelude::*;
    use rstest::rstest;

    use super::{
        CacheKey, CanonicalTestKey, Fingerprint, MAX_SHARDS, MutantId, Rfc3339Utc, ScoreThreshold,
        ShardSpec, TimeoutMultiplier,
    };
    use crate::limits::{MAX_TIMEOUT_MULTIPLIER, MAX_WORKSPACE_MUTANT_SITES};

    #[rstest]
    #[case(1, true)]
    #[case(42, true)]
    #[case(MAX_WORKSPACE_MUTANT_SITES, true)]
    #[case(0, false)]
    #[case(MAX_WORKSPACE_MUTANT_SITES + 1, false)]
    fn mutant_id_bounds(#[case] raw: u32, #[case] ok: bool) {
        assert_eq!(MutantId::try_from(raw).is_ok(), ok);
    }

    #[rstest]
    #[case("1/1", Some((1, 1)))]
    #[case("2/4", Some((2, 4)))]
    #[case("1/1000000", Some((1, MAX_SHARDS)))]
    #[case("1000000/1000000", Some((MAX_SHARDS, MAX_SHARDS)))]
    #[case("1/1000001", None)]
    #[case("0/4", None)]
    #[case("5/4", None)]
    #[case("1/0", None)]
    #[case("1/2/3", None)]
    #[case("01/2", None)]
    #[case(" 1/2", None)]
    #[case("", None)]
    fn shard_spec_parsing(#[case] raw: &str, #[case] expected: Option<(u32, u32)>) {
        match expected {
            Some((idx, total)) => {
                let parsed = ShardSpec::try_from(raw).unwrap();
                assert_eq!((parsed.index(), parsed.total()), (idx, total));
                assert_eq!(parsed.to_string(), raw);
            }
            None => assert!(ShardSpec::try_from(raw).is_err()),
        }
    }

    #[rstest]
    #[case(0.5, true)]
    #[case(5.0, true)]
    #[case(MAX_TIMEOUT_MULTIPLIER, true)]
    #[case(0.0, false)]
    #[case(-1.0, false)]
    #[case(f64::NAN, false)]
    #[case(f64::INFINITY, false)]
    #[case(f64::NEG_INFINITY, false)]
    #[case(MAX_TIMEOUT_MULTIPLIER + 0.1, false)]
    fn timeout_multiplier_validation(#[case] raw: f64, #[case] ok: bool) {
        assert_eq!(TimeoutMultiplier::try_from(raw).is_ok(), ok);
    }

    #[rstest]
    #[case(0.0, true)]
    #[case(-0.0, true)]
    #[case(80.5, true)]
    #[case(100.0, true)]
    #[case(-0.0001, false)]
    #[case(100.0001, false)]
    #[case(f64::NAN, false)]
    #[case(f64::INFINITY, false)]
    #[case(f64::NEG_INFINITY, false)]
    fn score_threshold_validation(#[case] raw: f64, #[case] ok: bool) {
        assert_eq!(ScoreThreshold::try_from(raw).is_ok(), ok);
    }

    #[test]
    fn score_threshold_normalizes_neg_zero_orders_hashes_and_parses_strictly() {
        use std::collections::HashSet;

        let pos_zero = ScoreThreshold::try_from(0.0).unwrap();
        let neg_zero = ScoreThreshold::try_from(-0.0).unwrap();
        assert_eq!(pos_zero, neg_zero);
        assert_eq!(pos_zero.to_bits(), 0.0_f64.to_bits());
        assert_eq!(neg_zero.to_bits(), 0.0_f64.to_bits());
        assert_eq!(neg_zero.get(), 0.0);
        assert_eq!(f64::from(neg_zero), 0.0);
        assert_eq!(neg_zero.to_string(), "0");

        let mid = ScoreThreshold::from_str("85.25").unwrap();
        let high = ScoreThreshold::from_str("100").unwrap();
        assert!(pos_zero < mid);
        assert!(mid < high);
        assert_eq!(mid.partial_cmp(&high), Some(std::cmp::Ordering::Less));

        let mut set = HashSet::new();
        set.insert(pos_zero);
        assert!(set.contains(&neg_zero));
        set.insert(mid);
        assert_eq!(set.len(), 2);

        for bad in ["", " ", " 80", "80 ", "-1", "100.1", "NaN", "inf", "abc"] {
            assert!(
                ScoreThreshold::from_str(bad).is_err(),
                "expected err for {bad:?}"
            );
        }
    }

    #[rstest]
    #[case("2026-11-29T13:20:57Z", true)]
    #[case("2024-02-29T23:59:59.123456789Z", true)]
    #[case("2025-02-29T00:00:00Z", false)]
    #[case("2026-11-29T13:20:57+00:00", false)]
    #[case("2026-11-29 13:20:57Z", false)]
    #[case("2026-11-29T13:20:57.Z", false)]
    #[case("2026-13-01T00:00:00Z", false)]
    fn rfc3339_utc_validation(#[case] raw: &str, #[case] ok: bool) {
        assert_eq!(Rfc3339Utc::try_from(raw).is_ok(), ok);
    }

    #[test]
    fn rfc3339_utc_now_utc_is_valid_and_roundtrips() {
        let now = Rfc3339Utc::now_utc();
        assert!(now.as_str().ends_with('Z'));
        let reparsed = Rfc3339Utc::try_from(now.as_str()).expect("now_utc must parse cleanly");
        assert_eq!(reparsed, now);
    }

    #[test]
    fn hex_digests_and_canonical_test_key_reject_malformed_values() {
        let valid_hex = "a".repeat(64);
        assert!(Fingerprint::try_from(valid_hex.as_str()).is_ok());
        assert!(CacheKey::try_from(valid_hex.as_str()).is_ok());

        let upper_hex = "A".repeat(64);
        assert!(Fingerprint::try_from(upper_hex.as_str()).is_err());
        assert!(CacheKey::try_from(upper_hex.as_str()).is_err());

        assert!(CanonicalTestKey::try_from("pkg::tests::happy_path").is_ok());
        assert!(CanonicalTestKey::try_from("").is_err());
        assert!(CanonicalTestKey::try_from("pkg::tests::bad\x1b[31m").is_err());
    }

    #[test]
    fn canonical_test_key_from_parts_builds_collision_free_keys_and_rejects_bad_segments() {
        let unit = CanonicalTestKey::from_parts("crate_a", "lib", "crate_a", "math::adds")
            .expect("valid unit test key");
        let integ = CanonicalTestKey::from_parts("crate_a", "test", "int_math", "math::adds")
            .expect("valid integration test key");
        let sibling = CanonicalTestKey::from_parts("crate_b", "lib", "crate_b", "math::adds")
            .expect("valid sibling crate key");
        assert_eq!(unit.as_str(), "crate_a::lib::crate_a::math::adds");
        assert_eq!(integ.as_str(), "crate_a::test::int_math::math::adds");
        assert_ne!(unit, integ);
        assert_ne!(unit, sibling);

        assert!(CanonicalTestKey::from_parts("", "lib", "pkg", "t").is_err());
        assert!(CanonicalTestKey::from_parts("pkg", "", "pkg", "t").is_err());
        assert!(CanonicalTestKey::from_parts("pkg", "lib", "", "t").is_err());
        assert!(CanonicalTestKey::from_parts("pkg", "lib", "pkg", "").is_err());
        assert!(CanonicalTestKey::from_parts("bad:pkg", "lib", "pkg", "t").is_err());
        assert!(CanonicalTestKey::from_parts("pkg", "lib:x", "pkg", "t").is_err());
        assert!(CanonicalTestKey::from_parts("pkg", "lib", "bad:target", "t").is_err());
        assert!(CanonicalTestKey::from_parts("pkg\n", "lib", "pkg", "t").is_err());
        assert!(CanonicalTestKey::from_parts("pkg", "lib", "pkg", "t\x1b[31m").is_err());
        let huge = "a".repeat(super::MAX_CANONICAL_TEST_KEY_BYTES);
        assert!(CanonicalTestKey::from_parts("pkg", "lib", "pkg", &huge).is_err());
    }

    #[test]
    fn identifier_accessors_from_str_display_and_conversions_round_trip() {
        let id = MutantId::from_str("42").expect("valid mutant id");
        assert_eq!(id.get(), 42);
        assert_eq!(id.as_non_zero().get(), 42);
        assert_eq!(u32::from(id), 42);
        assert_eq!(id.to_string(), "42");
        assert!(MutantId::from_str("0").is_err());
        assert!(MutantId::from_str("01").is_err());
        assert!(MutantId::from_str("abc").is_err());

        let shard = ShardSpec::from_str("2/5").expect("valid shard");
        assert_eq!(String::from(shard), "2/5");
        assert_eq!(ShardSpec::try_from("2/5".to_owned()).unwrap(), shard);

        let mult = TimeoutMultiplier::from_str("2.5").expect("valid multiplier");
        assert_eq!(mult.get(), 2.5);
        assert_eq!(f64::from(mult), 2.5);
        assert_eq!(mult.to_string(), "2.5");
        assert_eq!(TimeoutMultiplier::default().get(), 5.0);
        assert!(TimeoutMultiplier::from_str("").is_err());
        assert!(TimeoutMultiplier::from_str(" 2.5").is_err());
        assert!(TimeoutMultiplier::from_str("nope").is_err());
        assert!(TimeoutMultiplier::from_str("-1.0").is_err());

        let valid_hex = "0123456789abcdef".repeat(4);
        let fp = Fingerprint::from_str(&valid_hex).expect("valid fingerprint");
        assert_eq!(fp.as_str(), valid_hex);
        assert_eq!(fp.to_string(), valid_hex);
        assert_eq!(String::from(fp.clone()), valid_hex);

        let ck = CacheKey::from_str(&valid_hex).expect("valid cache key");
        assert_eq!(ck.as_str(), valid_hex);
        assert_eq!(ck.to_string(), valid_hex);
        assert_eq!(String::from(ck.clone()), valid_hex);

        let tk = CanonicalTestKey::from_str("crate::mod::test_fn").expect("valid test key");
        assert_eq!(tk.as_str(), "crate::mod::test_fn");
        assert_eq!(tk.to_string(), "crate::mod::test_fn");
        assert_eq!(String::from(tk.clone()), "crate::mod::test_fn");

        let ts = Rfc3339Utc::from_str("2000-02-29T00:00:00Z").expect("leap century valid");
        assert_eq!(ts.as_str(), "2000-02-29T00:00:00Z");
        assert_eq!(ts.to_string(), "2000-02-29T00:00:00Z");
        assert_eq!(String::from(ts.clone()), "2000-02-29T00:00:00Z");
        assert!(Rfc3339Utc::from_str("1900-02-29T00:00:00Z").is_err());
        assert!(Rfc3339Utc::from_str("2026-04-30T23:59:59Z").is_ok());
        assert!(Rfc3339Utc::from_str("2026-04-31T00:00:00Z").is_err());
        assert!(Rfc3339Utc::from_str("2026-04-30T00:00:00X123Z").is_err());
        assert!(Rfc3339Utc::from_str("abcd-04-30T00:00:00Z").is_err());
        assert!(Rfc3339Utc::from_str("2026-ab-30T00:00:00Z").is_err());
        assert!(Rfc3339Utc::from_str("2026-04-abT00:00:00Z").is_err());
        assert!(Rfc3339Utc::from_str("2026-04-30Tab:00:00Z").is_err());
        assert!(Rfc3339Utc::from_str("2026-04-30T00:ab:00Z").is_err());
        assert!(Rfc3339Utc::from_str("2026-04-30T00:00:abZ").is_err());
    }

    proptest! {
        #[test]
        fn shard_spec_roundtrips_for_valid_pairs(total in 1u32..=10_000u32, offset in 0u32..10_000u32) {
            let index = (offset % total) + 1;
            let spec = ShardSpec::new(index, total).unwrap();
            let rendered = spec.to_string();
            let reparsed = ShardSpec::try_from(rendered.as_str()).unwrap();
            prop_assert_eq!(spec, reparsed);
        }

        #[test]
        fn fingerprint_rejects_arbitrary_non_64_hex(s in "[g-zA-Z0-9_-]{0,80}") {
            let is_valid = s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
            prop_assert_eq!(Fingerprint::try_from(s.as_str()).is_ok(), is_valid);
        }
    }
}
