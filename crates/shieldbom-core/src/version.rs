//! Version comparison utilities for vulnerability matching.
//!
//! Handles semantic versioning, pre-release versions, and NVD-style version ranges.

use std::cmp::Ordering;
use std::fmt;

/// A parsed semantic version with optional pre-release tag.
///
/// Supports formats like:
/// - `1.2.3`
/// - `1.2.3-alpha.1`
/// - `1.2.3-rc1`
/// - `1.2` (treated as `1.2.0`)
/// - `1` (treated as `1.0.0`)
/// - `1.2.3.4` (`1.2.3` is `1.2.3.0`; a fourth part that does not
///   start with a digit, such as `Final` in `4.1.100.Final`, is read as 0)
/// - `1.0.1g`, `1.0.2zh` (OpenSSL-style letter releases: `1.0.1 < 1.0.1a <
///   1.0.1z < 1.0.1za < 1.0.2`)
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    /// Fourth numeric part (`2` in `5.2.4.2`), 0 when there is none.
    pub fourth: u64,
    /// Letter release suffix on the last numeric part (`g` in `1.0.1g`).
    /// Sorts after the bare version.
    pub letter: Option<String>,
    pub pre: Option<String>,
    /// Package revision (`r0` in `1.2.3-r0`), a later build of the same
    /// release. Only set by [`Suffix::Revision`] parsing.
    pub revision: Option<String>,
}

/// How to read what follows the first `-` of a version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Suffix {
    /// Always a pre-release, as in semver: `1.2.3-1 < 1.2.3`.
    PreRelease,
    /// A package revision, as in Alpine `1.2.3-r0` or Debian `1.2.3-1`:
    /// `1.2.3 < 1.2.3-1`. Pre-release words (`rc1`, `beta`) stay pre-releases.
    Revision,
}

/// Words that mark a pre-release. Single letters (`a1`, `b2`) are left out:
/// they also start build numbers (`b132`) and commit hashes.
const PRERELEASE_WORDS: [&str; 14] = [
    "alpha",
    "beta",
    "rc",
    "cr",
    "pre",
    "prerelease",
    "preview",
    "dev",
    "devel",
    "snapshot",
    "milestone",
    "canary",
    "nightly",
    "ea",
];

fn is_prerelease_word(word: &str) -> bool {
    PRERELEASE_WORDS.contains(&word.to_ascii_lowercase().as_str())
}

/// True when a version suffix starts with a word that marks a pre-release.
pub(crate) fn is_prerelease_suffix(suffix: &str) -> bool {
    suffix
        .split(|c: char| !c.is_ascii_alphabetic())
        .next()
        .is_some_and(is_prerelease_word)
}

/// True when a pre-release word is anywhere in the version
/// (`1.2.3-0.1.rc1.el8`, `1.2.3.4~rc1-1`).
pub(crate) fn has_prerelease_word(version: &str) -> bool {
    version
        .split(|c: char| !c.is_ascii_alphabetic())
        .any(is_prerelease_word)
}

/// Compare package revisions, with runs of digits as numbers (`r9 < r10`,
/// `1ubuntu2 < 1ubuntu10`).
fn compare_revision(a: &str, b: &str) -> Ordering {
    fn next_run(s: &str) -> (&str, &str) {
        let digit = s.starts_with(|c: char| c.is_ascii_digit());
        let end = s
            .find(|c: char| c.is_ascii_digit() != digit)
            .unwrap_or(s.len());
        s.split_at(end)
    }
    let (mut a, mut b) = (a, b);
    while !a.is_empty() && !b.is_empty() {
        let ((x, rest_a), (y, rest_b)) = (next_run(a), next_run(b));
        let ord = match (x.parse::<u64>(), y.parse::<u64>()) {
            (Ok(m), Ok(n)) => m.cmp(&n),
            _ => x.cmp(y),
        };
        if ord != Ordering::Equal {
            return ord;
        }
        (a, b) = (rest_a, rest_b);
    }
    a.len().cmp(&b.len())
}

/// Split a numeric version part with an optional OpenSSL-style letter
/// release (`1g` -> (1, Some("g"))). Only 1-2 lowercase letters are taken,
/// and not `rc`, so pre-release spellings like `1rc` or `0beta` stay
/// unparseable instead of being ordered after the release.
///
/// Known limitation: the letter is always read the OpenSSL way, as a later
/// release (also right for libjpeg `9e` or tzdata `2024a`). A project that
/// writes a pre-release as a bare letter (`2.0b` for a beta of 2.0) is
/// ordered wrongly: `2.0b` sorts after `2.0`, so a CVE fixed in 2.0 can be
/// missed on `2.0b`. Spellings with digits (`2.0b1`, `8.0p1`) are not parsed.
fn parse_numeric_part(s: &str) -> Option<(u64, Option<String>)> {
    let digits_end = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let (num, rest) = s.split_at(digits_end);
    let num = num.parse::<u64>().ok()?;
    if rest.is_empty() {
        return Some((num, None));
    }
    if rest.len() <= 2 && rest != "rc" && rest.bytes().all(|b| b.is_ascii_lowercase()) {
        return Some((num, Some(rest.to_string())));
    }
    None
}

/// The number a string starts with (`2` in `2`, `2p1` and `2+dfsg`).
fn leading_number(s: &str) -> Option<u64> {
    let end = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    s[..end].parse().ok()
}

/// True when the version has a fourth part that gives no number
/// (`5.2.4.Final`, `5.2.4.rc1`). [`SemVer::parse`] reads it as 0, so its order
/// relative to `5.2.4.1` is not known.
pub(crate) fn has_unread_fourth_part(version: &str) -> bool {
    version
        .split('-')
        .next()
        .and_then(|v| v.split('.').nth(3))
        .is_some_and(|p| leading_number(p).is_none())
}

impl SemVer {
    /// Parse a version string into a SemVer.
    /// Returns None if the string cannot be parsed at all.
    /// A suffix is read as a pre-release; see [`SemVer::parse_as`].
    pub fn parse(input: &str) -> Option<Self> {
        Self::parse_as(input, Suffix::PreRelease)
    }

    /// Parse a version string, reading its suffix as `suffix` says.
    pub fn parse_as(input: &str, suffix: Suffix) -> Option<Self> {
        let input = input.trim().trim_start_matches('v').trim_start_matches('V');

        if input.is_empty() {
            return None;
        }

        // Split off pre-release: "1.2.3-alpha" -> ("1.2.3", Some("alpha"))
        let (version_part, pre) = if let Some(idx) = input.find('-') {
            let pre_str = &input[idx + 1..];
            (
                &input[..idx],
                if pre_str.is_empty() {
                    None
                } else {
                    Some(pre_str.to_string())
                },
            )
        } else {
            (input, None)
        };

        let parts: Vec<&str> = version_part.split('.').collect();
        if parts.is_empty() || parts.len() > 4 {
            return None;
        }

        // A letter release is only accepted on the last part ("1.0.1g"),
        // not in the middle ("1.0a.1").
        // With a fourth part ("1.2.3.4"), no letter is accepted at all.
        let last = if parts.len() > 3 {
            usize::MAX
        } else {
            parts.len() - 1
        };
        let mut nums = [0u64; 3];
        let mut letter = None;
        for (i, part) in parts.iter().take(3).enumerate() {
            let (n, l) = parse_numeric_part(part)?;
            if l.is_some() && i != last {
                return None;
            }
            nums[i] = n;
            letter = l;
        }
        // Never reject a fourth part: a component version that does not parse
        // matches every CVE of the product. See `has_unread_fourth_part`.
        let fourth = parts.get(3).and_then(|p| leading_number(p)).unwrap_or(0);

        let (pre, revision) = match (pre, suffix) {
            (Some(s), Suffix::Revision) if !is_prerelease_suffix(&s) => (None, Some(s)),
            (pre, _) => (pre, None),
        };

        Some(SemVer {
            major: nums[0],
            minor: nums[1],
            patch: nums[2],
            fourth,
            letter,
            pre,
            revision,
        })
    }

    /// True when `self` is `base` plus a fourth part (`5.2.4.2` of `5.2.4`).
    /// A package revision on `self` (`5.2.4.2-r0`, read as `pre`) does not
    /// matter.
    pub fn is_fourth_part_of(&self, base: &SemVer) -> bool {
        self.fourth > 0
            && base.fourth == 0
            && base.letter.is_none()
            && base.pre.is_none()
            && self.same_three_parts(base)
    }

    /// The version to compare with `bound`. A bound without a revision
    /// (`<=1.2.3`) speaks of the release, so `1.2.3-r0` counts as `1.2.3`.
    fn against(&self, bound: &SemVer) -> SemVer {
        let mut v = self.clone();
        if bound.revision.is_none() {
            v.revision = None;
        }
        v
    }

    /// True when `version` is this release, or a package revision of it.
    pub fn names(&self, version: &SemVer) -> bool {
        *self == version.against(self)
    }

    fn same_three_parts(&self, other: &SemVer) -> bool {
        (self.major, self.minor, self.patch) == (other.major, other.minor, other.patch)
    }

    /// True when `self` has a fourth part and `other` is of the same
    /// three-part release (`5.2.4.3` and `5.2.4`).
    pub fn splits_release_of(&self, other: &SemVer) -> bool {
        self.fourth > 0 && self.same_three_parts(other)
    }

    /// True when `bound` numbers its builds after a `-` and `self` may write
    /// the same number as a fourth part: ImageMagick `7.1.1-43` is `7.1.1.43`
    /// in Debian. The order of the two is then not known.
    pub fn may_be_build_of(&self, bound: &SemVer) -> bool {
        self.fourth > 0
            && bound.fourth == 0
            && self.same_three_parts(bound)
            && bound
                .pre
                .as_ref()
                .or(bound.revision.as_ref())
                .is_some_and(|s| s.starts_with(|c: char| c.is_ascii_digit()))
    }

    /// Returns true if this is a pre-release version.
    pub fn is_prerelease(&self) -> bool {
        self.pre.is_some()
    }
}

impl fmt::Display for SemVer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        if self.fourth > 0 {
            write!(f, ".{}", self.fourth)?;
        }
        if let Some(letter) = &self.letter {
            write!(f, "{}", letter)?;
        }
        if let Some(pre) = &self.pre {
            write!(f, "-{}", pre)?;
        }
        if let Some(revision) = &self.revision {
            write!(f, "-{}", revision)?;
        }
        Ok(())
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        match self.major.cmp(&other.major) {
            Ordering::Equal => {}
            ord => return ord,
        }
        match self.minor.cmp(&other.minor) {
            Ordering::Equal => {}
            ord => return ord,
        }
        match self.patch.cmp(&other.patch) {
            Ordering::Equal => {}
            ord => return ord,
        }
        match self.fourth.cmp(&other.fourth) {
            Ordering::Equal => {}
            ord => return ord,
        }
        // Letter releases come after the bare version, shorter first:
        // 1.0.1 < 1.0.1a < 1.0.1z < 1.0.1za
        let letter_key = |l: &Option<String>| l.as_ref().map(|s| (s.len(), s.clone()));
        match letter_key(&self.letter).cmp(&letter_key(&other.letter)) {
            Ordering::Equal => {}
            ord => return ord,
        }

        // Pre-release versions have lower precedence than release versions.
        // 1.0.0-alpha < 1.0.0
        let ord = match (&self.pre, &other.pre) {
            (None, None) => Ordering::Equal,
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (Some(a), Some(b)) => compare_pre_release(a, b),
        };
        // A package revision comes after the bare release.
        ord.then_with(|| match (&self.revision, &other.revision) {
            (Some(a), Some(b)) => compare_revision(a, b),
            (a, b) => a.is_some().cmp(&b.is_some()),
        })
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Compare pre-release identifiers.
/// Split by '.' and compare each segment numerically if possible, otherwise lexicographically.
fn compare_pre_release(a: &str, b: &str) -> Ordering {
    let a_parts: Vec<&str> = a.split('.').collect();
    let b_parts: Vec<&str> = b.split('.').collect();

    for (ap, bp) in a_parts.iter().zip(b_parts.iter()) {
        let ord = match (ap.parse::<u64>(), bp.parse::<u64>()) {
            (Ok(an), Ok(bn)) => an.cmp(&bn),
            (Ok(_), Err(_)) => Ordering::Less,
            (Err(_), Ok(_)) => Ordering::Greater,
            (Err(_), Err(_)) => ap.cmp(bp),
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }

    a_parts.len().cmp(&b_parts.len())
}

/// NVD-style version range for CPE matching.
///
/// Represents conditions like:
/// - versionStartIncluding: "1.0.0", versionEndExcluding: "1.5.3"
///   meaning: affected if 1.0.0 <= version < 1.5.3
#[derive(Debug, Clone)]
pub struct VersionRange {
    pub start_including: Option<SemVer>,
    pub start_excluding: Option<SemVer>,
    pub end_including: Option<SemVer>,
    pub end_excluding: Option<SemVer>,
    /// A boundary was given but could not be parsed. The range is then not
    /// comparable: dropping the boundary would widen it (v0.3.2 reported
    /// Heartbleed, `>=1.0.1, <1.0.1g`, on OpenSSL 3.0.8).
    pub unparsed: bool,
}

impl VersionRange {
    /// Create a range from NVD-style version boundary strings.
    /// A boundary that is present but unparseable sets `unparsed`.
    pub fn from_nvd(
        start_including: Option<&str>,
        start_excluding: Option<&str>,
        end_including: Option<&str>,
        end_excluding: Option<&str>,
    ) -> Self {
        Self::from_nvd_as(
            Suffix::PreRelease,
            start_including,
            start_excluding,
            end_including,
            end_excluding,
        )
    }

    /// [`VersionRange::from_nvd`], reading suffixes of the boundaries the same
    /// way as those of the version to compare.
    pub fn from_nvd_as(
        suffix: Suffix,
        start_including: Option<&str>,
        start_excluding: Option<&str>,
        end_including: Option<&str>,
        end_excluding: Option<&str>,
    ) -> Self {
        let mut unparsed = false;
        let mut parse = |s: Option<&str>| {
            let s = s?;
            // A date ("2023-11-16") would parse as 2023.0.0 with a pre-release
            // tag and be compared as a version; treat it as not comparable.
            let v = SemVer::parse_as(s, suffix).filter(|_| !is_date_like(s));
            if v.is_none() {
                unparsed = true;
            }
            v
        };
        let start_including = parse(start_including);
        let start_excluding = parse(start_excluding);
        let end_including = parse(end_including);
        let end_excluding = parse(end_excluding);
        Self {
            start_including,
            start_excluding,
            end_including,
            end_excluding,
            unparsed,
        }
    }

    /// Check whether a version falls within this range.
    /// Always false when a boundary could not be parsed (`unparsed`); callers
    /// must check that first rather than read false as "not affected".
    pub fn contains(&self, version: &SemVer) -> bool {
        if self.unparsed {
            return false;
        }
        // Check lower bound
        if let Some(ref start) = self.start_including {
            if version.against(start) < *start {
                return false;
            }
        }
        if let Some(ref start) = self.start_excluding {
            if version.against(start) <= *start {
                return false;
            }
        }

        // Check upper bound
        if let Some(ref end) = self.end_including {
            if version.against(end) > *end {
                return false;
            }
        }
        if let Some(ref end) = self.end_excluding {
            if version.against(end) >= *end {
                return false;
            }
        }

        true
    }

    /// True when the range ends at the three-part release the version is built
    /// on (`<=5.2.4` for `5.2.4.2`) and the version is only outside it by its
    /// fourth part. NVD may mean 5.2.4 alone or all of 5.2.4.x, so the version
    /// is not "not affected".
    pub fn ends_at_base_of(&self, version: &SemVer) -> bool {
        self.end_including
            .as_ref()
            .is_some_and(|end| version.is_fourth_part_of(end))
            && Self {
                end_including: None,
                ..self.clone()
            }
            .contains(version)
    }

    /// True when a boundary is a four-part version of the same three-part
    /// release as `version` (`<5.2.4.3` for `5.2.4.Final`).
    pub fn splits_release_of(&self, version: &SemVer) -> bool {
        self.bounds().any(|bound| bound.splits_release_of(version))
    }

    /// True when `version` may be a build that a boundary numbers after a `-`
    /// (`7.1.1.43` and `<7.1.1-44`).
    pub fn numbers_builds_of(&self, version: &SemVer) -> bool {
        self.bounds().any(|bound| version.may_be_build_of(bound))
    }

    fn bounds(&self) -> impl Iterator<Item = &SemVer> {
        [
            &self.start_including,
            &self.start_excluding,
            &self.end_including,
            &self.end_excluding,
        ]
        .into_iter()
        .flatten()
    }

    /// Returns true if this range has no bounds at all (matches everything).
    /// A range with an unparseable boundary is not unbounded.
    pub fn is_unbounded(&self) -> bool {
        !self.unparsed
            && self.start_including.is_none()
            && self.start_excluding.is_none()
            && self.end_including.is_none()
            && self.end_excluding.is_none()
    }
}

/// True for a date written as `YYYY-MM-DD` or `YYYY-MM`. NVD uses dates as
/// version boundaries for projects without releases (CVE-2023-6992,
/// cloudflare zlib `<2023-11-16`); [`SemVer::parse`] would misread them as
/// `2023.0.0` with a pre-release tag.
pub(crate) fn is_date_like(s: &str) -> bool {
    let parts: Vec<&str> = s.trim().split('-').collect();
    let num = |p: &str, len: std::ops::RangeInclusive<usize>, max: u32| {
        len.contains(&p.len())
            && p.bytes().all(|b| b.is_ascii_digit())
            && p.parse::<u32>().is_ok_and(|n| (1..=max).contains(&n))
    };
    matches!(parts.len(), 2 | 3)
        && parts[0].len() == 4
        && parts[0].bytes().all(|b| b.is_ascii_digit())
        && num(parts[1], 1..=2, 12)
        && parts.get(2).is_none_or(|d| num(d, 1..=2, 31))
}

/// Suffixes NVD adds to vendor and product names.
pub(crate) const NVD_NAME_SUFFIXES: [&str; 5] = [
    "_project",
    "_software_foundation",
    "_developers",
    "_team",
    "_org",
];

/// Fuzzy vendor matching for CPE strings.
///
/// Handles common discrepancies between CPE vendor names and actual package names:
/// - "openssl" vs "openssl_project"
/// - "apache" vs "apache_software_foundation"
/// - "busybox" vs "busybox_project"
pub fn fuzzy_vendor_match(cpe_vendor: &str, component_name: &str) -> bool {
    let cpe_v = normalize_vendor(cpe_vendor);
    let comp_n = normalize_vendor(component_name);

    // Every name starts with an empty one.
    if cpe_v.is_empty() || comp_n.is_empty() {
        return false;
    }

    // Exact match after normalization
    if cpe_v == comp_n {
        return true;
    }

    // Check if one is a prefix/suffix of the other (handles "_project", "_software_foundation")
    if cpe_v.starts_with(&comp_n) || comp_n.starts_with(&cpe_v) {
        return true;
    }

    // Check common suffixes that NVD adds
    for suffix in NVD_NAME_SUFFIXES {
        let stripped = cpe_v.trim_end_matches(suffix);
        if stripped == comp_n {
            return true;
        }
        let stripped = comp_n.trim_end_matches(suffix);
        if stripped == cpe_v {
            return true;
        }
    }

    false
}

/// Normalize a vendor/product name for comparison.
fn normalize_vendor(name: &str) -> String {
    name.to_lowercase().replace(['-', ' '], "_")
}

/// Rewrite a CPE 2.2 URI (`cpe:/a:openssl:openssl:3.0.7`) as a CPE 2.3
/// formatted string. `None` if it is not a CPE 2.2 URI or cannot be read.
///
/// NISTIR 7695: `cpe:/part:vendor:product:version:update:edition:language`.
/// Characters are percent-encoded, `%01` and `%02` are the wildcards `?` and
/// `*`, and the edition can hold the fields that CPE 2.3 added
/// (`~edition~sw_edition~target_sw~target_hw~other`).
pub(crate) fn cpe22_to_23(uri: &str) -> Option<String> {
    let fields: Vec<&str> = uri.strip_prefix("cpe:/")?.split(':').collect();
    if fields.len() > 7 {
        return None;
    }
    let part = fields[0].to_ascii_lowercase();
    if !matches!(part.as_str(), "a" | "o" | "h") {
        return None;
    }
    let raw = |i: usize| fields.get(i).copied().unwrap_or("");
    // `1:3.0.7` is an epoch that is not encoded (`1%3a3.0.7`), not version 1
    // with the update 3.0.7. Looking up version 1 would miss CVEs silently.
    if !raw(3).is_empty()
        && raw(3).bytes().all(|b| b.is_ascii_digit())
        && raw(4).starts_with(|c: char| c.is_ascii_digit())
    {
        return None;
    }
    let field = |i: usize| cpe22_value(raw(i));
    let (vendor, product) = (field(1)?, field(2)?);
    if vendor == "*" || product == "*" {
        return None;
    }
    let edition = raw(5);
    let [edition, sw_edition, target_sw, target_hw, other] = match edition.strip_prefix('~') {
        Some(packed) => <[&str; 5]>::try_from(packed.split('~').collect::<Vec<_>>()).ok()?,
        None => [edition, "", "", "", ""],
    };
    let values = [
        part,
        vendor,
        product,
        field(3)?,
        field(4)?,
        cpe22_value(edition)?,
        field(6)?,
        cpe22_value(sw_edition)?,
        cpe22_value(target_sw)?,
        cpe22_value(target_hw)?,
        cpe22_value(other)?,
    ];
    Some(format!("cpe:2.3:{}", values.join(":")))
}

/// One field of a CPE 2.2 URI as a field of a CPE 2.3 formatted string.
fn cpe22_value(raw: &str) -> Option<String> {
    if raw.is_empty() || raw == "*" {
        return Some("*".to_string());
    }
    let mut out = String::new();
    let mut bytes = raw.bytes();
    while let Some(b) = bytes.next() {
        let c = if b == b'%' {
            let hex = |b: u8| (b as char).to_digit(16);
            let code = hex(bytes.next()?)? * 16 + hex(bytes.next()?)?;
            match code {
                1 => {
                    out.push('?');
                    continue;
                }
                2 => {
                    out.push('*');
                    continue;
                }
                _ => char::from_u32(code)?,
            }
        } else {
            b as char
        };
        // Wildcards are written `%01` and `%02`, and `\\` is CPE 2.3 syntax: a
        // literal one would be a version that NVD does not have.
        if !c.is_ascii_graphic() || (b != b'%' && matches!(c, '*' | '?' | '\\')) {
            return None;
        }
        if !(c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')) {
            out.push('\\');
        }
        out.push(c.to_ascii_lowercase());
    }
    Some(out)
}

/// Extract vendor, product and version from a CPE 2.3 formatted string or a
/// CPE 2.2 URI.
///
/// CPE 2.3 format: cpe:2.3:part:vendor:product:version:update:edition:language:...
/// Example: cpe:2.3:a:openssl_project:openssl:1.1.1:*:*:*:*:*:*:*
pub fn parse_cpe_parts(cpe: &str) -> Option<CpeParts> {
    if let Some(cpe) = cpe22_to_23(cpe) {
        return parse_cpe_parts(&cpe);
    }
    let parts: Vec<&str> = cpe.split(':').collect();
    if parts.len() < 6 {
        return None;
    }

    // cpe:2.3:part:vendor:product:version:...
    if parts[1] != "2.3" {
        return None;
    }
    let (vendor, product, version) = (parts[3], parts[4], parts[5]);

    Some(CpeParts {
        vendor: vendor.to_string(),
        product: product.to_string(),
        version: if version == "*" {
            None
        } else {
            Some(version.to_string())
        },
    })
}

/// Parsed components from a CPE string.
#[derive(Debug, Clone)]
pub struct CpeParts {
    pub vendor: String,
    pub product: String,
    pub version: Option<String>,
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // Issue #4: dates used as NVD boundaries are not versions.
    #[test]
    fn test_is_date_like() {
        for d in ["2023-11-16", "2023-1-6", "2023-11"] {
            assert!(is_date_like(d), "{d}");
        }
        for v in [
            "1.2.11",
            "1.0.2-rc1",
            "2023.11.16",
            "20231116",
            "2023-13-01",
            "2023-11-32",
            "1-2-3",
            "2.0-beta",
        ] {
            assert!(!is_date_like(v), "{v}");
        }
        let r = VersionRange::from_nvd(None, None, None, Some("2023-11-16"));
        assert!(r.unparsed);
        assert!(!r.contains(&SemVer::parse("1.2.11").unwrap()));
    }

    // -- SemVer parsing tests --

    #[test]
    fn test_parse_basic() {
        let v = SemVer::parse("1.2.3").unwrap();
        assert_eq!(v.major, 1);
        assert_eq!(v.minor, 2);
        assert_eq!(v.patch, 3);
        assert_eq!(v.pre, None);
    }

    #[test]
    fn test_parse_with_v_prefix() {
        let v = SemVer::parse("v2.0.1").unwrap();
        assert_eq!(v.major, 2);
        assert_eq!(v.minor, 0);
        assert_eq!(v.patch, 1);
    }

    #[test]
    fn test_parse_two_parts() {
        let v = SemVer::parse("1.2").unwrap();
        assert_eq!(v.major, 1);
        assert_eq!(v.minor, 2);
        assert_eq!(v.patch, 0);
    }

    #[test]
    fn test_parse_single_part() {
        let v = SemVer::parse("5").unwrap();
        assert_eq!(v.major, 5);
        assert_eq!(v.minor, 0);
        assert_eq!(v.patch, 0);
    }

    #[test]
    fn test_parse_prerelease() {
        let v = SemVer::parse("1.0.0-alpha.1").unwrap();
        assert_eq!(v.major, 1);
        assert_eq!(v.minor, 0);
        assert_eq!(v.patch, 0);
        assert_eq!(v.pre, Some("alpha.1".to_string()));
        assert!(v.is_prerelease());
    }

    #[test]
    fn test_parse_rc() {
        let v = SemVer::parse("3.2.1-rc2").unwrap();
        assert_eq!(v.pre, Some("rc2".to_string()));
    }

    #[test]
    fn test_parse_empty() {
        assert!(SemVer::parse("").is_none());
    }

    #[test]
    fn test_parse_garbage() {
        assert!(SemVer::parse("not-a-version").is_none());
    }

    // -- SemVer ordering tests --

    #[test]
    fn test_ordering_basic() {
        let v1 = SemVer::parse("1.0.0").unwrap();
        let v2 = SemVer::parse("2.0.0").unwrap();
        assert!(v1 < v2);
    }

    #[test]
    fn test_ordering_minor() {
        let v1 = SemVer::parse("1.2.0").unwrap();
        let v2 = SemVer::parse("1.3.0").unwrap();
        assert!(v1 < v2);
    }

    #[test]
    fn test_ordering_patch() {
        let v1 = SemVer::parse("1.0.1").unwrap();
        let v2 = SemVer::parse("1.0.2").unwrap();
        assert!(v1 < v2);
    }

    #[test]
    fn test_ordering_prerelease_vs_release() {
        // Pre-release < release for same version
        let pre = SemVer::parse("1.0.0-alpha").unwrap();
        let rel = SemVer::parse("1.0.0").unwrap();
        assert!(pre < rel);
    }

    #[test]
    fn test_ordering_prerelease_alpha_vs_beta() {
        let alpha = SemVer::parse("1.0.0-alpha").unwrap();
        let beta = SemVer::parse("1.0.0-beta").unwrap();
        assert!(alpha < beta);
    }

    #[test]
    fn test_ordering_prerelease_numeric() {
        let rc1 = SemVer::parse("1.0.0-rc.1").unwrap();
        let rc2 = SemVer::parse("1.0.0-rc.2").unwrap();
        assert!(rc1 < rc2);
    }

    #[test]
    fn test_ordering_equal() {
        let v1 = SemVer::parse("1.2.3").unwrap();
        let v2 = SemVer::parse("1.2.3").unwrap();
        assert_eq!(v1, v2);
    }

    // -- VersionRange tests --

    #[test]
    fn test_range_start_including_end_excluding() {
        // Affected: 1.0.0 <= v < 1.5.0
        let range = VersionRange::from_nvd(Some("1.0.0"), None, None, Some("1.5.0"));

        assert!(range.contains(&SemVer::parse("1.0.0").unwrap()));
        assert!(range.contains(&SemVer::parse("1.2.3").unwrap()));
        assert!(range.contains(&SemVer::parse("1.4.9").unwrap()));
        assert!(!range.contains(&SemVer::parse("1.5.0").unwrap()));
        assert!(!range.contains(&SemVer::parse("0.9.9").unwrap()));
        assert!(!range.contains(&SemVer::parse("2.0.0").unwrap()));
    }

    #[test]
    fn test_range_start_excluding_end_including() {
        // Affected: 1.0.0 < v <= 2.0.0
        let range = VersionRange::from_nvd(None, Some("1.0.0"), Some("2.0.0"), None);

        assert!(!range.contains(&SemVer::parse("1.0.0").unwrap()));
        assert!(range.contains(&SemVer::parse("1.0.1").unwrap()));
        assert!(range.contains(&SemVer::parse("2.0.0").unwrap()));
        assert!(!range.contains(&SemVer::parse("2.0.1").unwrap()));
    }

    #[test]
    fn test_range_only_end_excluding() {
        // Affected: v < 3.0.0 (all versions before 3.0.0)
        let range = VersionRange::from_nvd(None, None, None, Some("3.0.0"));

        assert!(range.contains(&SemVer::parse("0.1.0").unwrap()));
        assert!(range.contains(&SemVer::parse("2.9.9").unwrap()));
        assert!(!range.contains(&SemVer::parse("3.0.0").unwrap()));
    }

    #[test]
    fn test_range_unbounded() {
        let range = VersionRange::from_nvd(None, None, None, None);
        assert!(range.is_unbounded());
        assert!(range.contains(&SemVer::parse("99.99.99").unwrap()));
    }

    #[test]
    fn test_range_with_prerelease() {
        let range = VersionRange::from_nvd(Some("1.0.0"), None, None, Some("1.5.0"));

        // 1.0.0-alpha < 1.0.0, so it should NOT be in range
        assert!(!range.contains(&SemVer::parse("1.0.0-alpha").unwrap()));
        // 1.5.0-rc1 < 1.5.0, so it IS in range
        assert!(range.contains(&SemVer::parse("1.5.0-rc1").unwrap()));
    }

    // -- Fuzzy vendor matching tests --

    #[test]
    fn test_fuzzy_vendor_exact() {
        assert!(fuzzy_vendor_match("openssl", "openssl"));
    }

    #[test]
    fn test_fuzzy_vendor_project_suffix() {
        assert!(fuzzy_vendor_match("openssl_project", "openssl"));
        assert!(fuzzy_vendor_match("openssl", "openssl_project"));
    }

    #[test]
    fn test_fuzzy_vendor_foundation_suffix() {
        assert!(fuzzy_vendor_match("apache_software_foundation", "apache"));
    }

    #[test]
    fn test_fuzzy_vendor_case_insensitive() {
        assert!(fuzzy_vendor_match("OpenSSL", "openssl"));
    }

    #[test]
    fn test_fuzzy_vendor_hyphen_vs_underscore() {
        assert!(fuzzy_vendor_match("my-project", "my_project"));
    }

    #[test]
    fn test_fuzzy_vendor_no_match() {
        assert!(!fuzzy_vendor_match("curl", "openssl"));
    }

    #[test]
    fn test_fuzzy_vendor_busybox() {
        assert!(fuzzy_vendor_match("busybox_project", "busybox"));
    }

    // -- CPE parsing tests --

    #[test]
    fn test_parse_cpe_23() {
        let cpe = parse_cpe_parts("cpe:2.3:a:openssl_project:openssl:1.1.1:*:*:*:*:*:*:*").unwrap();
        assert_eq!(cpe.vendor, "openssl_project");
        assert_eq!(cpe.product, "openssl");
        assert_eq!(cpe.version, Some("1.1.1".to_string()));
    }

    #[test]
    fn test_parse_cpe_23_wildcard_version() {
        let cpe = parse_cpe_parts("cpe:2.3:a:busybox_project:busybox:*:*:*:*:*:*:*:*").unwrap();
        assert_eq!(cpe.vendor, "busybox_project");
        assert_eq!(cpe.product, "busybox");
        assert_eq!(cpe.version, None);
    }

    #[test]
    fn test_parse_cpe_invalid() {
        assert!(parse_cpe_parts("not-a-cpe").is_none());
    }

    #[test]
    fn test_cpe22_to_23() {
        for (uri, want) in [
            (
                "cpe:/a:openssl:openssl:3.0.7",
                Some("cpe:2.3:a:openssl:openssl:3.0.7:*:*:*:*:*:*:*"),
            ),
            (
                "cpe:/o:linux:linux_kernel:5.14.0:rc1",
                Some("cpe:2.3:o:linux:linux_kernel:5.14.0:rc1:*:*:*:*:*:*"),
            ),
            (
                "cpe:/a:denx:u-boot:2023.07",
                Some("cpe:2.3:a:denx:u-boot:2023.07:*:*:*:*:*:*:*"),
            ),
            (
                "cpe:/a:OpenSSL:OpenSSL:1%3a3.0.7-5.el9",
                Some("cpe:2.3:a:openssl:openssl:1\\:3.0.7-5.el9:*:*:*:*:*:*:*"),
            ),
            (
                "cpe:/a:gnu:libstdc%2b%2b:1.2.13%2Bdfsg",
                Some("cpe:2.3:a:gnu:libstdc\\+\\+:1.2.13\\+dfsg:*:*:*:*:*:*:*"),
            ),
            (
                "cpe:/a:hp:insight:7.4.0.1570:-:~~online~win2003~x64~",
                Some("cpe:2.3:a:hp:insight:7.4.0.1570:-:*:*:online:win2003:x64:*"),
            ),
            (
                "cpe:/a:v:p:8.%02:sp%01:pro:en",
                Some("cpe:2.3:a:v:p:8.*:sp?:pro:en:*:*:*:*"),
            ),
            ("cpe:/a:v:p", Some("cpe:2.3:a:v:p:*:*:*:*:*:*:*:*")),
            // Not a CPE 2.2 URI, or not readable.
            ("cpe:2.3:a:openssl:openssl:3.0.7:*:*:*:*:*:*:*", None),
            ("", None),
            ("cpe:/", None),
            ("cpe:/a", None),
            ("cpe:/a:v", None),
            ("cpe:/a::p:1", None),
            ("cpe:/x:v:p:1", None),
            ("cpe:/a:v:p:1%", None),
            ("cpe:/a:v:p:1%zz", None),
            ("cpe:/a:v:p:1%00", None),
            ("cpe:/a:v:p:1%e3%81%82", None),
            ("cpe:/a:v:p:\u{3042}", None),
            ("cpe:/a:v:p:1 2", None),
            ("cpe:/a:v:p:1:u:~a~b:en", None),
            ("cpe:/a:v:p:3.0.*", None),
            ("cpe:/a:v:p:3.0.?", None),
            ("cpe:/a:v:p:1\\:3.0.7", None),
            ("cpe:/a:v:p:1:3.0.7-5.el9", None),
            ("cpe:/a:v:p:1:3-1", None),
            ("cpe:/a:v:p:7:sp1", Some("cpe:2.3:a:v:p:7:sp1:*:*:*:*:*:*")),
            ("cpe:/a:v:p:1:u:e:en:x", None),
        ] {
            assert_eq!(cpe22_to_23(uri).as_deref(), want, "{uri}");
        }
        let cpe = parse_cpe_parts("cpe:/a:openssl_project:openssl:1.1.1").unwrap();
        assert_eq!(cpe.vendor, "openssl_project");
        assert_eq!(cpe.product, "openssl");
        assert_eq!(cpe.version.as_deref(), Some("1.1.1"));
        assert!(parse_cpe_parts("cpe:/a:v").is_none());
    }

    #[test]
    fn test_empty_name_matches_nothing() {
        assert!(!fuzzy_vendor_match("openssl", ""));
        assert!(!fuzzy_vendor_match("", "openssl"));
        assert!(!fuzzy_vendor_match("", ""));
    }

    // -- OpenSSL-style letter releases (v0.3.3) --

    #[test]
    fn test_parse_letter_release() {
        let v = SemVer::parse("1.0.1g").unwrap();
        assert_eq!((v.major, v.minor, v.patch), (1, 0, 1));
        assert_eq!(v.letter.as_deref(), Some("g"));
        assert_eq!(v.pre, None);
        assert_eq!(v.to_string(), "1.0.1g");
        assert_eq!(
            SemVer::parse("1.0.2zh").unwrap().letter.as_deref(),
            Some("zh")
        );
        assert_eq!(
            SemVer::parse("0.9.8t").unwrap().letter.as_deref(),
            Some("t")
        );
    }

    #[test]
    fn test_parse_letter_release_rejects_other_suffixes() {
        // Pre-release spellings must not sort after the release.
        assert!(SemVer::parse("1.0.0rc").is_none());
        assert!(SemVer::parse("1.0.0beta").is_none());
        assert!(SemVer::parse("1.0.0rc1").is_none());
        assert!(SemVer::parse("1.0.0G").is_none());
        // Only on the last part.
        assert!(SemVer::parse("1.0a.1").is_none());
        assert!(SemVer::parse("1.2.3a.4").is_none());
        // Dates are still not versions.
        assert!(SemVer::parse("2024-05-20").is_some_and(|v| v.major == 2024));
    }

    #[test]
    fn test_letter_release_edge_cases() {
        let p = |s| SemVer::parse(s).unwrap();
        // Two parts: the letter belongs to the last given part.
        assert_eq!(p("1.0g"), p("1.0.0g"));
        // Debian revision is read as a pre-release of the letter release.
        assert!(p("0.9.8b") < p("0.9.8c-1"));
        assert!(p("0.9.8c-1") < p("0.9.8c"));
        // Known limitation (see parse_numeric_part): a bare letter is a
        // later release, never a pre-release.
        assert!(p("2.0b") > p("2.0"));
    }

    #[test]
    fn test_ordering_letter_release() {
        let p = |s| SemVer::parse(s).unwrap();
        assert!(p("1.0.1") < p("1.0.1a"));
        assert!(p("1.0.1a") < p("1.0.1g"));
        assert!(p("1.0.1z") < p("1.0.1za"));
        assert!(p("1.0.2zh") < p("1.0.3"));
        assert!(p("1.0.1zz") < p("1.0.2"));
        assert!(p("0.9.8zh") < p("1.0.0"));
        assert!(p("3.0.8") > p("1.0.1g"));
    }

    #[test]
    fn test_range_letter_bounds() {
        // Regression (v0.3.2): "1.0.1g" did not parse and the bound was
        // dropped, so Heartbleed's range matched OpenSSL 3.0.8.
        let heartbleed = VersionRange::from_nvd(Some("1.0.1"), None, None, Some("1.0.1g"));
        assert!(!heartbleed.unparsed);
        assert!(heartbleed.contains(&SemVer::parse("1.0.1f").unwrap()));
        assert!(heartbleed.contains(&SemVer::parse("1.0.1").unwrap()));
        assert!(!heartbleed.contains(&SemVer::parse("1.0.1g").unwrap()));
        assert!(!heartbleed.contains(&SemVer::parse("3.0.8").unwrap()));

        let upto = VersionRange::from_nvd(None, None, Some("0.9.8t"), None);
        assert!(!upto.contains(&SemVer::parse("3.0.8").unwrap()));
        assert!(upto.contains(&SemVer::parse("0.9.8t").unwrap()));
    }

    #[test]
    fn test_range_unparseable_bound_is_not_dropped() {
        let r = VersionRange::from_nvd(Some("1.0.0"), None, None, Some("2.4.x"));
        let r2 = VersionRange::from_nvd(None, None, Some("not a version"), None);
        for r in [r, r2] {
            assert!(r.unparsed);
            assert!(!r.is_unbounded());
            assert!(!r.contains(&SemVer::parse("3.0.8").unwrap()));
        }
    }

    // -- Four-part versions --

    #[test]
    fn test_parse_and_order_four_parts() {
        let p = |s| SemVer::parse(s).unwrap();
        assert_eq!(p("5.2.4.2").fourth, 2);
        assert_eq!(p("5.2.4"), p("5.2.4.0"));
        assert!(p("5.2.4") < p("5.2.4.2"));
        assert!(p("5.2.4.2") < p("5.2.4.3"));
        assert!(p("5.2.4.9") < p("5.2.4.10"));
        assert!(p("5.2.4.10") < p("5.2.5"));
        assert!(p("5.2.4.2-rc1") < p("5.2.4.2"));
        assert_eq!(p("5.2.4.2").to_string(), "5.2.4.2");
        assert_eq!(p("5.2.4").to_string(), "5.2.4");
        assert!(SemVer::parse("1.2.3.4.5").is_none());
    }

    #[test]
    fn test_fourth_part_not_a_number() {
        let p = |s| SemVer::parse(s).unwrap();
        assert_eq!(p("5.2.4.2+dfsg").fourth, 2);
        assert_eq!(p("5.2.4.2p1").fourth, 2);
        for v in ["4.1.100.Final", "1.2.3.rc1", "9.4.41.v20210516-r0"] {
            assert!(has_unread_fourth_part(v), "{v}");
        }
        for v in ["5.2.4", "5.2.4.2", "5.2.4.2+dfsg", "5.2.4-a.b.c", "1.2"] {
            assert!(!has_unread_fourth_part(v), "{v}");
        }
        assert_eq!(p("4.1.100.Final"), p("4.1.100"));
        assert_eq!(p("9.4.41.v20210516"), p("9.4.41"));
        assert_eq!(p("1.2.3.99999999999999999999999"), p("1.2.3"));
    }

    #[test]
    fn test_range_four_part_bounds() {
        let p = |s| SemVer::parse(s).unwrap();
        let r = VersionRange::from_nvd(Some("5.0.0"), None, None, Some("5.2.4.3"));
        assert!(r.contains(&p("5.2.4")));
        assert!(r.contains(&p("5.2.4.2")));
        assert!(!r.contains(&p("5.2.4.3")));
        assert!(!r.contains(&p("5.2.5")));

        let r = VersionRange::from_nvd(None, None, Some("1.2.3.5"), None);
        assert!(r.contains(&p("1.2.3.5")));
        assert!(!r.contains(&p("1.2.3.9")));
        assert!(!r.ends_at_base_of(&p("1.2.3.9")));

        let r = VersionRange::from_nvd(None, Some("5.2.4"), None, None);
        assert!(!r.contains(&p("5.2.4")));
        assert!(r.contains(&p("5.2.4.2")));

        let r = VersionRange::from_nvd(None, Some("1.2.3.4"), None, None);
        assert!(!r.contains(&p("1.2.3.4")));
        assert!(r.contains(&p("1.2.3.5")));
    }

    #[test]
    fn test_range_ends_at_base_of_four_part_version() {
        let p = |s| SemVer::parse(s).unwrap();
        let r = VersionRange::from_nvd(Some("5.0.0"), None, Some("5.2.4"), None);
        assert!(!r.contains(&p("5.2.4.2")));
        assert!(r.ends_at_base_of(&p("5.2.4.2")));
        assert!(r.ends_at_base_of(&p("5.2.4.2-r0")));
        assert!(!r.ends_at_base_of(&p("5.2.4")));
        assert!(!r.ends_at_base_of(&p("5.2.5.1")));
        // The other bounds still count.
        let r = VersionRange::from_nvd(Some("5.2.4.3"), None, Some("5.2.4"), None);
        assert!(!r.ends_at_base_of(&p("5.2.4.2")));
        let r = VersionRange::from_nvd(Some("5.x"), None, Some("5.2.4"), None);
        assert!(!r.ends_at_base_of(&p("5.2.4.2")));
    }

    // -- Package revisions --

    #[test]
    fn test_revision_suffix() {
        let r = |s| SemVer::parse_as(s, Suffix::Revision).unwrap();
        assert!(r("1.2.3") < r("1.2.3-r0"));
        assert!(r("1.2.3-r9") < r("1.2.3-r10"));
        assert!(r("1.2.3-1ubuntu2") < r("1.2.3-1ubuntu10"));
        assert!(r("1.2.3-99") < r("1.2.4"));
        assert!(r("1.2.3-rc1") < r("1.2.3"));
        assert!(r("1.2.3-beta.2") < r("1.2.3"));
        assert_eq!(r("1.2.3-r0").to_string(), "1.2.3-r0");
        // The default reading is unchanged.
        assert!(SemVer::parse("1.2.3-1").unwrap() < SemVer::parse("1.2.3").unwrap());
        // A bare release names its revisions; a revision only itself.
        assert!(r("1.2.3").names(&r("1.2.3-r0")));
        assert!(!r("1.2.3-r1").names(&r("1.2.3-r0")));
        assert!(!r("1.2.3").names(&r("1.2.3-rc1")));
    }

    #[test]
    fn test_range_with_package_revision() {
        let r = |s| SemVer::parse_as(s, Suffix::Revision).unwrap();
        let range = |a, b, c, d| VersionRange::from_nvd_as(Suffix::Revision, a, b, c, d);
        let v = r("1.2.3-r0");
        assert!(range(Some("1.2.3"), None, None, None).contains(&v));
        assert!(!range(None, Some("1.2.3"), None, None).contains(&v));
        assert!(range(None, None, Some("1.2.3"), None).contains(&v));
        assert!(!range(None, None, None, Some("1.2.3")).contains(&v));
        // A boundary that has a revision itself.
        assert!(range(None, None, None, Some("1.2.3-r2")).contains(&r("1.2.3-r1")));
        assert!(!range(None, None, None, Some("1.2.3-r2")).contains(&r("1.2.3-r10")));
    }

    #[test]
    fn test_display_semver() {
        assert_eq!(SemVer::parse("1.2.3").unwrap().to_string(), "1.2.3");
        assert_eq!(
            SemVer::parse("1.0.0-beta.1").unwrap().to_string(),
            "1.0.0-beta.1"
        );
    }
}
