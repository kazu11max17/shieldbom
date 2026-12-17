//! Decides whether one version is affected by an OSV `affected` entry.
//!
//! The online lookup leaves this to OSV.dev. Offline, the local database holds
//! every record for a package, so the version check happens here. Whenever
//! the data cannot be compared with the version, the answer is
//! [`Decision::Unconfirmed`], never [`Decision::NotAffected`].

use crate::version::SemVer;
use crate::vuln::osv::{OsvAffected, OsvRange};

/// Outcome for one component version against one or more `affected` entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Decision {
    /// Every range and the version list could be compared, and none
    /// contains the version.
    NotAffected,
    /// The data could not be compared with the version (unparseable version
    /// or bound, unknown version scheme, only GIT ranges, no data at all).
    Unconfirmed,
    /// Listed in `versions`, or inside a range.
    Affected,
}

/// A decision plus, for an affected version, the version that fixes the
/// range containing it (`None` when that range has no fix, or when the
/// version was found only in the `versions` list).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Outcome {
    pub(crate) decision: Decision,
    pub(crate) fixed: Option<String>,
}

impl Outcome {
    fn of(decision: Decision) -> Self {
        Self {
            decision,
            fixed: None,
        }
    }
}

/// Combines the outcomes of several entries for the same package: affected
/// beats unconfirmed beats not affected. The fixed version is taken only
/// from an affected outcome.
pub(crate) fn combine(outcomes: impl IntoIterator<Item = Outcome>) -> Outcome {
    let mut best = Outcome::of(Decision::NotAffected);
    for o in outcomes {
        if o.decision > best.decision
            || (o.decision == Decision::Affected && best.fixed.is_none() && o.fixed.is_some())
        {
            best = o;
        }
    }
    best
}

/// Decides one `affected` entry for `version` (the component's version as
/// written in the SBOM).
pub(crate) fn decide(affected: &OsvAffected, version: &str) -> Outcome {
    let version = version.trim();
    if version.is_empty() {
        return Outcome::of(Decision::Unconfirmed);
    }
    let ecosystem = affected
        .package
        .as_ref()
        .and_then(|p| p.ecosystem.as_deref())
        .unwrap_or("");

    // Ranges first: an affected range also says which version fixes it.
    let mut uncertain = false;
    let mut any_range = false;
    for range in &affected.ranges {
        let Some(scheme) = Scheme::for_range(range, ecosystem) else {
            // GIT (commits) and unknown range types cannot be compared.
            if !is_git(range) {
                uncertain = true;
            }
            continue;
        };
        any_range = true;
        match scheme.in_range(range, version) {
            Some(Some(fixed)) => {
                return Outcome {
                    decision: Decision::Affected,
                    fixed,
                }
            }
            Some(None) => {}
            None => uncertain = true,
        }
    }

    match listed(affected, ecosystem, version) {
        Some(true) => return Outcome::of(Decision::Affected),
        Some(false) => {}
        None => uncertain = true,
    }

    let only_git = !affected.ranges.is_empty() && !any_range;
    let no_data = affected.ranges.is_empty() && affected.versions.is_empty();
    if uncertain || only_git || no_data {
        Outcome::of(Decision::Unconfirmed)
    } else {
        Outcome::of(Decision::NotAffected)
    }
}

/// True when the versions of this entry's ecosystem are ordered here.
pub(crate) fn orders_ecosystem_of(affected: &OsvAffected) -> bool {
    affected
        .package
        .as_ref()
        .and_then(|p| p.ecosystem.as_deref())
        .and_then(Scheme::for_ecosystem)
        .is_some()
}

fn is_git(range: &OsvRange) -> bool {
    range.range_type.as_deref() == Some("GIT")
}

/// Whether `version` is in the entry's `versions` list: `Some(true)` when
/// listed, `Some(false)` when every listed version could be compared and none
/// is equal, `None` when that cannot be told.
///
/// Listed versions are compared as written, then without a leading `v`
/// (PYSEC lists git tags such as `v0.10.0`), then by value (`1.3` is `1.3.0`).
fn listed(affected: &OsvAffected, ecosystem: &str, version: &str) -> Option<bool> {
    if affected.versions.is_empty() {
        return Some(false);
    }
    let strip = |s: &str| s.trim().trim_start_matches(['v', 'V']).to_string();
    let want = strip(version);
    if affected
        .versions
        .iter()
        .any(|l| l.trim() == version || strip(l) == want)
    {
        return Some(true);
    }
    let has_semver_range = affected
        .ranges
        .iter()
        .any(|r| r.range_type.as_deref() == Some("SEMVER"));
    let scheme = Scheme::for_ecosystem(ecosystem).or(has_semver_range.then_some(Scheme::Semver));
    let want_key = scheme.and_then(|s| s.parse(&want));
    let want_core = split_release(&want).map(|(core, _)| core);
    let mut uncertain = false;
    for l in &affected.versions {
        let l = strip(l);
        match (&want_key, scheme.and_then(|s| s.parse(&l))) {
            (Some(w), Some(k)) if !w.ambiguous_with(&k) => {
                if k == *w {
                    return Some(true);
                }
            }
            // Not comparable as a whole: versions with different numbers
            // (`2.10.0.pr1` and `2.22.3`) are still not the same version.
            _ => {
                let l_core = split_release(&l).map(|(core, _)| core);
                if want_core.is_none() || l_core.is_none() || l_core == want_core {
                    uncertain = true;
                }
            }
        }
    }
    if uncertain {
        None
    } else {
        Some(false)
    }
}

/// How the versions of a range are ordered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scheme {
    /// Semantic Versioning (SEMVER ranges; npm, crates.io and Go).
    Semver,
    /// PEP 440 (PyPI), without epochs and local versions.
    Pep440,
    /// Maven `ComparableVersion`, for a numeric version with at most one
    /// well-known qualifier.
    Maven,
}

impl Scheme {
    fn for_ecosystem(ecosystem: &str) -> Option<Self> {
        match ecosystem {
            "npm" | "crates.io" | "Go" => Some(Self::Semver),
            "PyPI" => Some(Self::Pep440),
            "Maven" => Some(Self::Maven),
            _ => None,
        }
    }

    fn for_range(range: &OsvRange, ecosystem: &str) -> Option<Self> {
        match range.range_type.as_deref() {
            Some("SEMVER") => Some(Self::Semver),
            // An ecosystem whose ordering is not implemented here cannot be
            // compared (and is reported as unconfirmed).
            Some("ECOSYSTEM") => Self::for_ecosystem(ecosystem),
            _ => None,
        }
    }

    fn parse(self, s: &str) -> Option<Key> {
        match self {
            Self::Semver => parse_semver(s).map(Key::Semver),
            Self::Pep440 => parse_pep440(s).map(Key::Pep440),
            Self::Maven => parse_maven(s).map(Key::Maven),
        }
    }

    /// `Some(Some(fixed))` when `version` is inside the range (`fixed` is the
    /// version closing that interval, if it is a "fixed" event),
    /// `Some(None)` when it is outside, `None` when it cannot be compared.
    fn in_range(self, range: &OsvRange, version: &str) -> Option<Option<Option<String>>> {
        let v = self.parse(version)?;
        in_range_with(range, &v, |s| self.parse(s))
    }
}

/// A parsed version; only keys of the same scheme are ever compared.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Key {
    Semver(SemVer),
    Pep440(Pep440Key),
    Maven(MavenKey),
}

impl Key {
    /// True when the order of the two keys is not known: a Maven version
    /// with an unknown qualifier against one with the same numbers.
    fn ambiguous_with(&self, other: &Key) -> bool {
        match (self, other) {
            (Key::Maven(a), Key::Maven(b)) => (a.unknown || b.unknown) && a.release == b.release,
            _ => false,
        }
    }
}

/// Parses a SemVer version, or `None` when its order cannot be trusted.
/// Letter suffixes (`1.0b`, an OpenSSL-style later release to [`SemVer`])
/// and more than three numeric parts are not SemVer. Build metadata (`+...`)
/// does not take part in ordering.
fn parse_semver(s: &str) -> Option<SemVer> {
    let s = s.trim().split('+').next()?;
    let core = s.split('-').next()?;
    if core.split('.').count() > 3 {
        return None;
    }
    SemVer::parse(s).filter(|v| v.letter.is_none())
}

/// Splits `1.2.3rest` into ([1, 2, 3], "rest"), with trailing zeros removed
/// so that `1.3` and `1.3.0` are equal.
fn split_release(s: &str) -> Option<(Vec<u64>, &str)> {
    let mut nums = Vec::new();
    let mut rest = s;
    loop {
        let end = rest
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(rest.len());
        if end == 0 {
            return None;
        }
        nums.push(rest[..end].parse::<u64>().ok()?);
        rest = &rest[end..];
        match rest.strip_prefix('.') {
            Some(r) if r.starts_with(|c: char| c.is_ascii_digit()) => rest = r,
            _ => break,
        }
    }
    while nums.len() > 1 && nums.last() == Some(&0) {
        nums.pop();
    }
    Some((nums, rest))
}

/// Splits a leading `[.-_]?word[.-_]?digits` segment: (word, number, rest).
/// The word is lowercased; a missing number is `None`.
fn take_segment(s: &str) -> Option<(String, Option<u64>, &str)> {
    let s = s.strip_prefix(['.', '-', '_']).unwrap_or(s);
    let word_end = s
        .find(|c: char| !c.is_ascii_alphabetic())
        .unwrap_or(s.len());
    let (word, rest) = s.split_at(word_end);
    let after_sep = rest.strip_prefix(['.', '-', '_']).unwrap_or(rest);
    let num_end = after_sep
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(after_sep.len());
    if num_end == 0 {
        return Some((word.to_ascii_lowercase(), None, rest));
    }
    let num = after_sep[..num_end].parse::<u64>().ok()?;
    Some((word.to_ascii_lowercase(), Some(num), &after_sep[num_end..]))
}

/// PEP 440 sort key: release, pre-release, post-release, dev-release.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Pep440Key {
    release: Vec<u64>,
    /// (0, 0, 0) dev release of the version itself (`1.0.dev1`),
    /// (1, kind, n) pre-release (a < b < rc), (2, 0, 0) none.
    pre: (u8, u8, u64),
    /// (0, 0) none, (1, n) post-release.
    post: (u8, u64),
    /// (0, n) dev release, (1, 0) none.
    dev: (u8, u64),
}

/// Parses a PEP 440 version (`1.0`, `1.0a1`, `1.0rc1`, `1.0.post1`, `1.0-1`,
/// `1.0.dev2`, a leading `v`). Epochs (`1!`) and local versions (`+abc`) are
/// not parsed.
fn parse_pep440(s: &str) -> Option<Pep440Key> {
    let s = s.trim();
    let s = s.strip_prefix(['v', 'V']).unwrap_or(s);
    let (release, mut rest) = split_release(s)?;
    let mut pre = None;
    let mut post = None;
    let mut dev = None;

    // Implicit post-release: "1.0-1".
    if let Some(r) = rest.strip_prefix('-') {
        let end = r.find(|c: char| !c.is_ascii_digit()).unwrap_or(r.len());
        if end > 0 {
            post = Some(r[..end].parse::<u64>().ok()?);
            rest = &r[end..];
        }
    }
    while !rest.is_empty() {
        let (word, num, r) = take_segment(rest)?;
        let n = num.unwrap_or(0);
        match word.as_str() {
            "a" | "alpha" if pre.is_none() && post.is_none() && dev.is_none() => pre = Some((0, n)),
            "b" | "beta" if pre.is_none() && post.is_none() && dev.is_none() => pre = Some((1, n)),
            "c" | "rc" | "pre" | "preview" if pre.is_none() && post.is_none() && dev.is_none() => {
                pre = Some((2, n))
            }
            "post" | "rev" | "r" if post.is_none() && dev.is_none() => post = Some(n),
            "dev" if dev.is_none() => dev = Some(n),
            _ => return None,
        }
        if r.len() == rest.len() {
            return None;
        }
        rest = r;
    }

    Some(Pep440Key {
        release,
        pre: match (pre, post, dev) {
            (Some((kind, n)), _, _) => (1, kind, n),
            (None, None, Some(_)) => (0, 0, 0),
            _ => (2, 0, 0),
        },
        post: post.map_or((0, 0), |n| (1, n)),
        dev: dev.map_or((1, 0), |n| (0, n)),
    })
}

/// Maven sort key for `numbers[-qualifier[number]]`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct MavenKey {
    release: Vec<u64>,
    /// alpha < beta < milestone < rc < snapshot < release < sp < unknown.
    qualifier: u8,
    number: u64,
    /// An unknown qualifier (`pr1`, `jre`, bare `a`). Maven sorts it after
    /// the release with the same numbers and before any higher number, so
    /// it is ordered only against versions with other numbers (see
    /// [`Key::ambiguous_with`]).
    unknown: bool,
}

const MAVEN_RELEASE: u8 = 5;
const MAVEN_UNKNOWN: u8 = 7;

/// Parses a Maven version with at most one qualifier. `ComparableVersion`
/// knows `alpha`, `beta`, `milestone`, `rc`/`cr`, `snapshot`,
/// `ga`/`final`/`release`, `sp`, and `a`/`b`/`m` only when followed by a
/// number. Any other word (`pr1`, `dev`, `jre`, bare `a`) is an unknown
/// qualifier (see [`MavenKey::unknown`]). A numeric qualifier (`1.0-1`) or
/// more than one qualifier is not parsed.
fn parse_maven(s: &str) -> Option<MavenKey> {
    let (release, rest) = split_release(s.trim())?;
    if rest.is_empty() {
        return Some(MavenKey {
            release,
            qualifier: MAVEN_RELEASE,
            number: 0,
            unknown: false,
        });
    }
    let (word, num, tail) = take_segment(rest)?;
    if !tail.is_empty() {
        return None;
    }
    let qualifier = match (word.as_str(), num) {
        ("alpha", _) | ("a", Some(_)) => 0,
        ("beta", _) | ("b", Some(_)) => 1,
        ("milestone", _) | ("m", Some(_)) => 2,
        ("rc" | "cr", _) => 3,
        ("snapshot", None) => 4,
        ("ga" | "final" | "release", None) => MAVEN_RELEASE,
        ("sp", _) => 6,
        ("", _) => return None,
        _ => MAVEN_UNKNOWN,
    };
    Some(MavenKey {
        release,
        qualifier,
        number: num.unwrap_or(0),
        unknown: qualifier == MAVEN_UNKNOWN,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum EventKind {
    // Order at equal versions: an introduced and a fixed event at the same
    // version leave that version unaffected.
    Introduced,
    Fixed,
    LastAffected,
}

/// Follows the OSV evaluation: events sorted by version, "introduced" opens,
/// "fixed" (exclusive) and "last_affected" (inclusive) close; "introduced: 0"
/// means from the first version. Any unparseable bound makes the range
/// incomparable (`None`). When `v` is inside, also returns the "fixed"
/// version that closes its interval, if any.
fn in_range_with(
    range: &OsvRange,
    v: &Key,
    parse: impl Fn(&str) -> Option<Key>,
) -> Option<Option<Option<String>>> {
    // `None` as the version stands for "0" (before every version).
    let mut events: Vec<(Option<Key>, EventKind, &str)> = Vec::new();
    for e in &range.events {
        let items = [
            (e.introduced.as_deref(), EventKind::Introduced),
            (e.fixed.as_deref(), EventKind::Fixed),
            (e.last_affected.as_deref(), EventKind::LastAffected),
        ];
        for (raw, ek) in items {
            let Some(raw) = raw else { continue };
            if ek == EventKind::Introduced && raw.trim() == "0" {
                events.push((None, ek, raw));
            } else {
                events.push((Some(parse(raw)?), ek, raw));
            }
        }
    }
    if !events.iter().any(|(_, k, _)| *k == EventKind::Introduced) {
        return None;
    }
    let bounds: Vec<&Key> = events.iter().filter_map(|(b, _, _)| b.as_ref()).collect();
    for (i, b) in bounds.iter().enumerate() {
        if b.ambiguous_with(v) || bounds[i + 1..].iter().any(|c| b.ambiguous_with(c)) {
            return None;
        }
    }
    events.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));

    let mut affected = false;
    for (bound, ek, _) in &events {
        match (ek, bound) {
            (EventKind::Introduced, None) => affected = true,
            (EventKind::Introduced, Some(b)) if v >= b => affected = true,
            (EventKind::Fixed, Some(b)) if v >= b => affected = false,
            (EventKind::LastAffected, Some(b)) if v > b => affected = false,
            _ => {}
        }
    }
    if !affected {
        return Some(None);
    }
    // The first closing event above `v` ends its interval.
    let fixed = events
        .iter()
        .find_map(|(bound, ek, raw)| match (ek, bound) {
            (EventKind::Fixed, Some(b)) if v < b => Some(Some(raw.trim().to_string())),
            (EventKind::LastAffected, Some(b)) if v <= b => Some(None),
            _ => None,
        })
        .flatten();
    Some(Some(fixed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vuln::osv::{OsvAffectedPackage, OsvEvent};

    fn ev(introduced: Option<&str>, fixed: Option<&str>, last: Option<&str>) -> OsvEvent {
        OsvEvent {
            introduced: introduced.map(String::from),
            fixed: fixed.map(String::from),
            last_affected: last.map(String::from),
        }
    }

    fn range(ty: &str, events: Vec<OsvEvent>) -> OsvRange {
        OsvRange {
            range_type: Some(ty.to_string()),
            events,
        }
    }

    fn entry_in(ecosystem: &str, ranges: Vec<OsvRange>, versions: &[&str]) -> OsvAffected {
        OsvAffected {
            package: Some(OsvAffectedPackage {
                ecosystem: Some(ecosystem.to_string()),
                purl: None,
            }),
            ranges,
            versions: versions.iter().map(|v| v.to_string()).collect(),
        }
    }

    fn entry(ranges: Vec<OsvRange>, versions: &[&str]) -> OsvAffected {
        entry_in("npm", ranges, versions)
    }

    fn intro_fixed_in(ecosystem: &str, ty: &str, i: &str, f: &str) -> OsvAffected {
        entry_in(
            ecosystem,
            vec![range(
                ty,
                vec![ev(Some(i), None, None), ev(None, Some(f), None)],
            )],
            &[],
        )
    }

    fn intro_fixed(ty: &str, i: &str, f: &str) -> OsvAffected {
        intro_fixed_in("npm", ty, i, f)
    }

    fn d(a: &OsvAffected, v: &str) -> Decision {
        decide(a, v).decision
    }

    use Decision::{Affected, NotAffected, Unconfirmed};

    #[test]
    fn test_introduced_fixed() {
        let a = intro_fixed("SEMVER", "0", "0.10.55");
        assert_eq!(d(&a, "0.10.40"), Affected);
        assert_eq!(d(&a, "0.10.55"), NotAffected);
        assert_eq!(d(&a, "0.10.73"), NotAffected);

        let a = intro_fixed("SEMVER", "1.2.0", "1.5.0");
        assert_eq!(d(&a, "1.1.9"), NotAffected);
        assert_eq!(d(&a, "1.2.0"), Affected);
        assert_eq!(d(&a, "1.4.99"), Affected);
        assert_eq!(d(&a, "1.5.0"), NotAffected);
    }

    #[test]
    fn test_multiple_intervals_unsorted_and_their_fixes() {
        // Events out of order must still give two separate intervals.
        let a = entry(
            vec![range(
                "SEMVER",
                vec![
                    ev(Some("2.0.0"), None, None),
                    ev(None, Some("2.5.0"), None),
                    ev(Some("1.0.0"), None, None),
                    ev(None, Some("1.5.0"), None),
                ],
            )],
            &[],
        );
        let o = decide(&a, "1.2.0");
        assert_eq!(o.decision, Affected);
        assert_eq!(o.fixed.as_deref(), Some("1.5.0"));
        assert_eq!(d(&a, "1.7.0"), NotAffected);
        assert_eq!(decide(&a, "2.1.0").fixed.as_deref(), Some("2.5.0"));
        assert_eq!(d(&a, "3.0.0"), NotAffected);
    }

    #[test]
    fn test_last_affected_is_inclusive_and_has_no_fix() {
        let a = entry_in(
            "PyPI",
            vec![range(
                "ECOSYSTEM",
                vec![ev(Some("1.0"), None, None), ev(None, None, Some("1.4.2"))],
            )],
            &[],
        );
        assert_eq!(decide(&a, "1.4.2"), Outcome::of(Affected));
        assert_eq!(d(&a, "1.4.3"), NotAffected);
        assert_eq!(d(&a, "0.9"), NotAffected);
    }

    #[test]
    fn test_introduced_without_fix_is_open_ended() {
        let a = entry(vec![range("SEMVER", vec![ev(Some("0"), None, None)])], &[]);
        assert_eq!(decide(&a, "99.0.0"), Outcome::of(Affected));
    }

    #[test]
    fn test_versions_list() {
        // Listed exactly: affected even when the ranges say otherwise.
        let a = entry(
            vec![range("GIT", vec![ev(Some("abc123"), None, None)])],
            &["4.17.15", "4.17.16"],
        );
        assert_eq!(d(&a, "4.17.15"), Affected);
        // Not listed, only a GIT range: cannot be decided.
        assert_eq!(d(&a, "4.17.21"), Unconfirmed);

        // A versions list and no ranges at all is complete.
        let a = entry(vec![], &["1.0.0"]);
        assert_eq!(d(&a, "1.0.0"), Affected);
        assert_eq!(d(&a, "1.0.1"), NotAffected);
        // ...but not for an empty version.
        assert_eq!(d(&a, ""), Unconfirmed);
    }

    // PYSEC records list git tags and short versions, while their ECOSYSTEM
    // range covers only some of them (requests 0.10.0 in CVE-2015-2296,
    // django 1.3.0 in CVE-2013-4249).
    #[test]
    fn test_versions_list_normalized() {
        let a = entry_in(
            "PyPI",
            vec![
                range(
                    "GIT",
                    vec![ev(Some("0"), None, None), ev(None, Some("3bd8afb"), None)],
                ),
                range(
                    "ECOSYSTEM",
                    vec![ev(Some("2.1.0"), None, None), ev(None, Some("2.6.0"), None)],
                ),
            ],
            &["v0.10.0", "1.3", "0.5", "2.1.0", "1.5c1"],
        );
        assert_eq!(d(&a, "0.10.0"), Affected);
        assert_eq!(d(&a, "1.3.0"), Affected);
        assert_eq!(d(&a, "1.3"), Affected);
        assert_eq!(d(&a, "0.5.0"), Affected);
        assert_eq!(d(&a, "1.5rc1"), Affected);
        // Found by the range: its fix is known.
        assert_eq!(decide(&a, "2.1.0").fixed.as_deref(), Some("2.6.0"));
        // Found only in the list: no fixed version.
        assert_eq!(decide(&a, "1.3.0").fixed, None);
        // Not listed and outside the ECOSYSTEM range: the GIT range is
        // already expanded into the list, so this is a definite answer
        // (OSV.dev answers the same).
        assert_eq!(d(&a, "3.0.0"), NotAffected);
        // A listed version that cannot be parsed: unconfirmed, not "not affected".
        let a = entry_in("PyPI", vec![], &["1.0", "release-two"]);
        assert_eq!(d(&a, "2.0"), Unconfirmed);
        // A component version that cannot be parsed against a list.
        let a = entry_in("PyPI", vec![], &["1.0"]);
        assert_eq!(d(&a, "custom-build"), Unconfirmed);
        // Listed versions with other numbers are not the same version, even
        // when they cannot be parsed (Maven unknown qualifiers).
        let a = entry_in("Maven", vec![], &["2.10.0.pr1", "2.10.0", "2.13.4.2"]);
        assert_eq!(d(&a, "2.22.3"), NotAffected);
        assert_eq!(d(&a, "2.10.0-pr1"), Unconfirmed);
        let a = entry_in("PyPI", vec![], &["1.0", "1!3.0", "2.0+local"]);
        assert_eq!(d(&a, "2.5"), NotAffected);
        assert_eq!(d(&a, "2.0"), Unconfirmed);
        // An ecosystem whose versions are not parsed here.
        let a = entry_in("Debian", vec![], &["1.0-1"]);
        assert_eq!(d(&a, "1.0-2"), Unconfirmed);
    }

    #[test]
    fn test_no_data_is_unconfirmed() {
        assert_eq!(d(&entry(vec![], &[]), "1.0.0"), Unconfirmed);
    }

    #[test]
    fn test_unparseable_is_unconfirmed() {
        let a = intro_fixed("SEMVER", "0", "1.5.0");
        assert_eq!(d(&a, "not-a-version"), Unconfirmed);
        assert_eq!(d(&a, ""), Unconfirmed);
        // Letter suffixes and four parts are not SemVer.
        assert_eq!(d(&a, "1.0.1g"), Unconfirmed);
        assert_eq!(d(&a, "1.0.0.1"), Unconfirmed);

        let bad_bound = intro_fixed("SEMVER", "0", "release-five");
        assert_eq!(d(&bad_bound, "1.0.0"), Unconfirmed);

        // PyPI: epochs and local versions are not parsed.
        let a = intro_fixed_in("PyPI", "ECOSYSTEM", "0", "2.0");
        assert_eq!(d(&a, "1!1.0"), Unconfirmed);
        assert_eq!(d(&a, "1.0+local"), Unconfirmed);
        assert_eq!(d(&a, "1.0rc1rc2"), Unconfirmed);

        // An ECOSYSTEM range of an ecosystem without a parser here.
        let a = intro_fixed_in("Debian", "ECOSYSTEM", "0", "2.0");
        assert_eq!(d(&a, "1.0"), Unconfirmed);
    }

    #[test]
    fn test_pep440_order() {
        let a = intro_fixed_in("PyPI", "ECOSYSTEM", "4.2a1", "4.2.28");
        assert_eq!(d(&a, "3.2.0"), NotAffected);
        assert_eq!(d(&a, "4.1.99"), NotAffected);
        assert_eq!(d(&a, "4.2.dev1"), NotAffected); // dev of 4.2 < 4.2a1
        assert_eq!(d(&a, "4.2a1"), Affected);
        assert_eq!(d(&a, "4.2b1"), Affected);
        assert_eq!(d(&a, "4.2rc1"), Affected);
        assert_eq!(d(&a, "4.2"), Affected);
        assert_eq!(d(&a, "4.2.27.post1"), Affected);
        assert_eq!(d(&a, "4.2.28"), NotAffected);
        assert_eq!(d(&a, "4.2.28.dev0"), Affected); // before 4.2.28
        assert_eq!(d(&a, "4.3rc1"), NotAffected);

        let ord = |x: &str, y: &str| parse_pep440(x).unwrap() < parse_pep440(y).unwrap();
        assert!(ord("1.0.dev1", "1.0a1"));
        assert!(ord("1.0a1.dev1", "1.0a1"));
        assert!(ord("1.0a2", "1.0b1"));
        assert!(ord("1.0b1", "1.0rc1"));
        assert!(ord("1.0rc1", "1.0"));
        assert!(ord("1.0", "1.0.post1"));
        assert!(ord("1.0.post1", "1.0.1"));
        assert_eq!(parse_pep440("1.0-1"), parse_pep440("1.0.post1"));
        assert_eq!(parse_pep440("1.0c1"), parse_pep440("1.0rc1"));
        assert_eq!(parse_pep440("v1.3"), parse_pep440("1.3.0"));
    }

    #[test]
    fn test_maven_order() {
        // jackson-databind: [2.4.0-rc1, 2.12.7.1)
        let a = intro_fixed_in("Maven", "ECOSYSTEM", "2.4.0-rc1", "2.12.7.1");
        assert_eq!(d(&a, "2.13.4.1"), NotAffected);
        assert_eq!(d(&a, "2.12.7"), Affected);
        assert_eq!(d(&a, "2.3.5"), NotAffected);
        assert_eq!(d(&a, "2.4.0-beta1"), NotAffected);
        assert_eq!(d(&a, "2.4.0-SNAPSHOT"), Affected); // rc < snapshot
        assert_eq!(d(&a, "2.4.0"), Affected);

        // "pr1" is not a known Maven qualifier: it sorts after the release,
        // so 2.10.0.pr1 is not before 2.10.0. Not comparable with 2.10.0.
        let a = intro_fixed_in("Maven", "ECOSYSTEM", "2.10.0", "2.10.1");
        assert_eq!(d(&a, "2.10.0.pr1"), Unconfirmed);
        let a = intro_fixed_in("Maven", "ECOSYSTEM", "2.10.0.pr1", "2.10.1");
        assert_eq!(d(&a, "2.10.0"), Unconfirmed);
        // ...but it is ordered against other numbers.
        assert_eq!(d(&a, "2.9.9"), NotAffected);
        assert_eq!(d(&a, "2.10.1"), NotAffected);
        assert_eq!(d(&a, "2.22.3"), NotAffected);
        let a = intro_fixed_in("Maven", "ECOSYSTEM", "2.9.0", "2.10.1");
        assert_eq!(d(&a, "2.10.0.pr1"), Affected);
        let a = intro_fixed_in("Maven", "ECOSYSTEM", "2.10.0", "2.10.0.pr1");
        assert_eq!(d(&a, "2.9.0"), Unconfirmed); // bounds not ordered

        // Bare a/b/m are unknown qualifiers; followed by a number they are
        // alpha/beta/milestone.
        let a = intro_fixed_in("Maven", "ECOSYSTEM", "0", "2.0");
        assert_eq!(d(&a, "2.0-a"), Unconfirmed);
        assert_eq!(d(&a, "1.9-a"), Affected); // unknown, but below 2.0
        assert_eq!(d(&a, "2.0-a1"), Affected);
        assert_eq!(d(&a, "2.0-m3"), Affected);
        assert_eq!(d(&a, "2.0-Final"), NotAffected);
        assert_eq!(d(&a, "2.0-sp1"), NotAffected); // sp sorts after the release
        assert_eq!(d(&a, "2.0-jre"), Unconfirmed);
        assert_eq!(d(&a, "1.0-1"), Unconfirmed);

        let ord = |x: &str, y: &str| parse_maven(x).unwrap() < parse_maven(y).unwrap();
        assert!(ord("1.0-alpha1", "1.0-beta1"));
        assert!(ord("1.0-beta1", "1.0-M1"));
        assert!(ord("1.0-M1", "1.0-RC1"));
        assert!(ord("1.0-RC1", "1.0-SNAPSHOT"));
        assert!(ord("1.0-SNAPSHOT", "1.0"));
        assert!(ord("1.0", "1.0-sp1"));
        assert_eq!(parse_maven("1.0-cr1"), parse_maven("1.0-rc1"));
        assert_eq!(parse_maven("1.0.0"), parse_maven("1-ga"));
    }

    #[test]
    fn test_four_part_versions() {
        // jackson-databind style: 2.13.4.1 < 2.13.4.2.
        let a = intro_fixed_in("Maven", "ECOSYSTEM", "2.13.0", "2.13.4.2");
        assert_eq!(d(&a, "2.13.4.1"), Affected);
        assert_eq!(d(&a, "2.13.4"), Affected);
        assert_eq!(d(&a, "2.13.4.2"), NotAffected);
        assert_eq!(d(&a, "2.14.0"), NotAffected);
    }

    #[test]
    fn test_comparable_range_wins_over_unparseable_one() {
        let a = entry(
            vec![
                range(
                    "SEMVER",
                    vec![ev(Some("0"), None, None), ev(None, Some("x"), None)],
                ),
                range(
                    "SEMVER",
                    vec![ev(Some("1.0.0"), None, None), ev(None, Some("1.2.0"), None)],
                ),
            ],
            &[],
        );
        assert_eq!(d(&a, "1.1.0"), Affected);
        assert_eq!(d(&a, "1.3.0"), Unconfirmed);
    }

    #[test]
    fn test_git_ranges_ignored_next_to_comparable_ones() {
        let a = entry_in(
            "PyPI",
            vec![
                range(
                    "GIT",
                    vec![ev(Some("0"), None, None), ev(None, Some("deadbeef"), None)],
                ),
                range(
                    "ECOSYSTEM",
                    vec![ev(Some("3.0"), None, None), ev(None, Some("3.2.5"), None)],
                ),
            ],
            &[],
        );
        // The fixed version comes from the matching ECOSYSTEM range, never
        // from a commit.
        assert_eq!(
            decide(&a, "3.2.4"),
            Outcome {
                decision: Affected,
                fixed: Some("3.2.5".to_string())
            }
        );
        assert_eq!(d(&a, "4.0"), NotAffected);
    }

    #[test]
    fn test_semver_prerelease_and_build_metadata() {
        let a = intro_fixed("SEMVER", "0", "1.0.0");
        assert_eq!(d(&a, "1.0.0-rc.1"), Affected);
        assert_eq!(d(&a, "1.0.0+build.5"), NotAffected);
        assert_eq!(d(&a, "v0.9.0"), Affected);
    }

    #[test]
    fn test_combine() {
        let fixed = |f: &str| Outcome {
            decision: Affected,
            fixed: Some(f.to_string()),
        };
        assert_eq!(combine([]), Outcome::of(NotAffected));
        assert_eq!(
            combine([Outcome::of(NotAffected), Outcome::of(Unconfirmed)]),
            Outcome::of(Unconfirmed)
        );
        assert_eq!(
            combine([
                Outcome::of(Unconfirmed),
                Outcome::of(Affected),
                fixed("2.0"),
                fixed("3.0"),
                Outcome::of(NotAffected)
            ]),
            fixed("2.0")
        );
    }
}
