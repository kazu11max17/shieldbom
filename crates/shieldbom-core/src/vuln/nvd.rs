use std::collections::HashSet;
use std::env;
use std::time::Duration;

use anyhow::Result;
use serde::Deserialize;

use crate::models::{
    AffectedVersions, Component, ScanGap, Severity, VersionRangeInfo, VulnMatch, VulnSource,
};
use crate::version::{
    cpe22_to_23, fuzzy_vendor_match, has_prerelease_word, has_unread_fourth_part, is_date_like,
    is_prerelease_suffix, parse_cpe_parts, SemVer, Suffix, VersionRange, NVD_NAME_SUFFIXES,
};

const NVD_API_URL: &str = "https://services.nvd.nist.gov/rest/json/cves/2.0";

/// Rate limit: 5 req/30s without key, 50 req/30s with key.
/// We use a conservative per-request delay to stay within limits.
const DELAY_WITHOUT_KEY: Duration = Duration::from_millis(6500); // ~4.6 req/30s
const DELAY_WITH_KEY: Duration = Duration::from_millis(650); // ~46 req/30s

// -- NVD API 2.0 response structures --

#[derive(Debug, Deserialize)]
struct NvdResponse {
    #[allow(dead_code)]
    #[serde(default, rename = "resultsPerPage")]
    results_per_page: u32,
    /// Required on purpose: a 200 response without it is not an NVD result
    /// page and must not be read as "0 vulnerabilities".
    #[serde(rename = "totalResults")]
    total_results: u32,
    #[serde(default)]
    vulnerabilities: Vec<NvdVulnWrapper>,
}

/// Upper bound on result pages fetched per component (2000 CVEs each).
/// Beyond this the lookup is reported as truncated rather than complete.
const MAX_PAGES: usize = 5;

#[derive(Debug, Deserialize)]
struct NvdVulnWrapper {
    cve: NvdCve,
}

#[derive(Debug, Deserialize)]
struct NvdCve {
    id: String,
    /// "Analyzed", "Awaiting Analysis", "Rejected", ... A rejected record is
    /// not a vulnerability (withdrawn, duplicate or "DO NOT USE").
    #[serde(default, rename = "vulnStatus")]
    vuln_status: Option<String>,
    #[serde(default)]
    descriptions: Vec<NvdDescription>,
    #[serde(default)]
    metrics: NvdMetrics,
    #[serde(default)]
    configurations: Vec<NvdConfiguration>,
}

#[derive(Debug, Default, Deserialize)]
struct NvdMetrics {
    #[serde(default, rename = "cvssMetricV31")]
    cvss_v31: Vec<NvdCvssV31>,
    #[serde(default, rename = "cvssMetricV30")]
    cvss_v30: Vec<NvdCvssV30>,
}

#[derive(Debug, Deserialize)]
struct NvdCvssV31 {
    #[serde(rename = "cvssData")]
    cvss_data: CvssData,
}

#[derive(Debug, Deserialize)]
struct NvdCvssV30 {
    #[serde(rename = "cvssData")]
    cvss_data: CvssData,
}

#[derive(Debug, Deserialize)]
struct CvssData {
    #[serde(rename = "baseScore")]
    base_score: f64,
    #[allow(dead_code)]
    #[serde(rename = "baseSeverity")]
    base_severity: Option<String>,
}

#[derive(Debug, Deserialize)]
struct NvdDescription {
    lang: String,
    value: String,
}

/// NVD configuration node - contains CPE match criteria with version ranges.
#[derive(Debug, Deserialize)]
struct NvdConfiguration {
    #[serde(default)]
    nodes: Vec<NvdNode>,
}

#[derive(Debug, Deserialize)]
struct NvdNode {
    #[serde(default, rename = "cpeMatch")]
    cpe_match: Vec<NvdCpeMatch>,
}

/// A single CPE match criterion from NVD, including version range boundaries.
#[derive(Debug, Deserialize)]
struct NvdCpeMatch {
    vulnerable: bool,
    criteria: String,
    #[serde(default, rename = "versionStartIncluding")]
    version_start_including: Option<String>,
    #[serde(default, rename = "versionStartExcluding")]
    version_start_excluding: Option<String>,
    #[serde(default, rename = "versionEndIncluding")]
    version_end_including: Option<String>,
    #[serde(default, rename = "versionEndExcluding")]
    version_end_excluding: Option<String>,
}

/// Query NVD for each component.
///
/// Every lookup that fails (network error, rate limit, auth, bad response) or
/// cannot be attempted is returned as a [`ScanGap`] instead of being dropped.
pub async fn query_batch<'a>(
    components: &[&'a Component],
) -> Result<(Vec<(&'a Component, VulnMatch)>, Vec<ScanGap>)> {
    // A key that cannot be sent as a header is treated as no key, loudly:
    // sending nothing at the with-key rate would only produce HTTP 429s.
    let mut headers = reqwest::header::HeaderMap::new();
    let mut has_key = false;
    if let Ok(key) = env::var("SHIELDBOM_NVD_API_KEY") {
        match reqwest::header::HeaderValue::from_str(key.trim()) {
            Ok(mut val) if !key.trim().is_empty() => {
                val.set_sensitive(true);
                headers.insert("apiKey", val);
                has_key = true;
            }
            _ => eprintln!(
                "Warning: SHIELDBOM_NVD_API_KEY is empty or contains invalid characters; \
                 querying NVD without an API key."
            ),
        }
    }
    let delay = if has_key {
        DELAY_WITH_KEY
    } else {
        DELAY_WITHOUT_KEY
    };

    let client = reqwest::Client::builder()
        .default_headers(headers)
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(60))
        .build()?;

    let mut results = Vec::new();
    let mut gaps = Vec::new();
    let mut requests_sent = 0usize;
    let mut streak = super::UnreachableStreak::default();

    for component in components {
        if component.version.is_empty() {
            gaps.push(ScanGap::new(
                component,
                "NVD",
                "no version in SBOM; not queried",
            ));
            continue;
        }

        // An empty keyword matches every CVE in NVD.
        if cpes_of(component).next().is_none() && component.name.trim().is_empty() {
            gaps.push(ScanGap::new(
                component,
                "NVD",
                "no name in SBOM; not queried",
            ));
            continue;
        }

        if streak.exhausted() {
            gaps.push(ScanGap::new(
                component,
                "NVD",
                "not queried: NVD unreachable or not responding",
            ));
            continue;
        }

        // Every lookup of a component must succeed for it to count as
        // checked: a failed one is a gap even if the other found CVEs.
        let mut outcomes: Vec<LookupOutcome> = Vec::new();
        for lookup in lookups_for(component) {
            let Lookup::Query { label, param } = lookup;
            if streak.exhausted() {
                let reason = "not queried: NVD unreachable or not responding";
                outcomes.push((label, Vec::new(), Some(reason.to_string())));
                continue;
            }

            // Rate-limit: wait between requests (skip delay before the first)
            if requests_sent > 0 {
                tokio::time::sleep(delay).await;
            }
            requests_sent += 1;

            // Passed as a query parameter so reqwest percent-encodes it; SBOM
            // strings such as "libstdc++" or "a&b" must not reshape the request.
            let (vulns, failure) =
                fetch_and_convert(&client, (param.0, param.1.as_str()), component, delay).await;
            streak.record(failure.as_ref().map(|e| {
                e.downcast_ref::<reqwest::Error>()
                    .is_some_and(super::is_unreachable)
            }));
            outcomes.push((label, vulns, failure.as_ref().map(describe_error)));
        }
        let (vulns, gap) = merge_lookups(outcomes);
        results.extend(vulns.into_iter().map(|v| (*component, v)));
        let mut reasons: Vec<String> = gap.into_iter().collect();
        reasons.extend(cpe_gap_reasons(component));
        if !reasons.is_empty() {
            gaps.push(ScanGap::new(component, "NVD", reasons.join("; ")));
        }
    }

    Ok((results, gaps))
}

/// One NVD lookup for a component.
#[derive(Debug, PartialEq, Eq)]
enum Lookup {
    /// Query parameter (name, value) and a label for gap messages.
    Query {
        label: &'static str,
        param: (&'static str, String),
    },
}

/// Most CPE names looked up for one component. Without an API key each takes
/// about 6.5 seconds, so the list in an SBOM must not decide how long a scan
/// runs.
const MAX_CPE_NAMES: usize = 10;

/// What the component's CPEs leave unchecked even when every lookup succeeds.
fn cpe_gap_reasons(component: &Component) -> Vec<String> {
    let mut reasons = Vec::new();
    if cpe_version_is_na(component) {
        reasons.push(
            "the version in the CPE is \"-\" (not applicable); CVEs for the \
             component's version not looked up"
                .to_string(),
        );
    }
    if cpe_version_differs(component) {
        reasons.push(
            "the version in the CPE is not the component's version; CVEs for the \
             component's version may be missing"
                .to_string(),
        );
    }
    if cpe_lookup_names(component).1 {
        reasons.push(format!(
            "the SBOM lists more than {MAX_CPE_NAMES} CPE names; only the first \
             {MAX_CPE_NAMES} looked up"
        ));
    }
    reasons
}

/// Whether a CPE is looked up for another release than the component's. NVD
/// selects the CVEs by the version in the CPE and they are then filtered by
/// the component's version, so only CVEs that affect both are left: OpenSSL
/// 1.1.1i with a CPE for 1.1.1f lost CVE-2021-3450 (from 1.1.1h).
///
/// NVD keeps the `p1` of `8.9p1` in the update field (`8.9:p1`), so that is
/// the same release. It keeps a release letter in the version: `1.1.1:i` is
/// looked up as 1.1.1 and lost the same CVE, so that is a difference.
fn cpe_version_differs(component: &Component) -> bool {
    let Some(own) = Release::of(version_without_epoch(component)) else {
        return false;
    };
    cpe_lookup_names(component).0.iter().any(|(_, name)| {
        let fields = split_cpe_fields(name);
        let field = |i: usize| fields.get(i).map_or(String::new(), |f| f.replace('\\', ""));
        let (version, update) = (field(5), field(6));
        match Release::of(&version) {
            Some(release) if release == own => false,
            Some(_) => match (&own, Release::of(&format!("{version}{update}"))) {
                (Release::Text(own), Some(Release::Text(joined))) => joined != *own,
                _ => true,
            },
            None => false,
        }
    })
}

/// What two versions are compared by to tell whether they are one release.
/// What follows the first `-`, `+` or `~` (a pre-release or a package
/// revision) is left out.
#[derive(Debug, PartialEq)]
enum Release {
    /// The numbers and the release letter, so that `2.4` is `2.4.0`.
    Numbers([u64; 4], Option<String>),
    /// A version that [`SemVer`] cannot read (`8.9p1`), as text.
    Text(String),
}

impl Release {
    /// `None` when the version does not start with a number.
    fn of(version: &str) -> Option<Self> {
        let version = without_v(version.trim());
        let release = version.split(['-', '+', '~']).next().unwrap_or(version);
        if !release.starts_with(|c: char| c.is_ascii_digit()) {
            return None;
        }
        // Alpine writes `8.9_p1`, and `1.36.1_git20230801` for a snapshot.
        let release = release.to_ascii_lowercase().replace("_p", "p");
        let release = release.split("_git").next().unwrap_or(&release);
        Some(match SemVer::parse(release) {
            Some(v) => Self::Numbers([v.major, v.minor, v.patch, v.fourth], v.letter),
            None => Self::Text(release.to_string()),
        })
    }
}

/// `v3.0.7` as `3.0.7`; anything else as it is.
fn without_v(version: &str) -> &str {
    version
        .strip_prefix(['v', 'V'])
        .filter(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
        .unwrap_or(version)
}

/// Whether the component's CPE is looked up with `-` (not applicable) as the
/// version: NVD then does not select the CVEs by the component's version, and
/// a CVE that lists the product as `-` (usual for hardware) is not matched
/// with the component's version either.
fn cpe_version_is_na(component: &Component) -> bool {
    cpe_lookup_names(component).0.iter().any(|(_, name)| {
        split_cpe_fields(name)
            .get(5)
            .is_some_and(|version| version.trim_start_matches('\\') == "-")
    })
}

/// The component's CPEs without blank ones: an empty `cpeName` selects every
/// CVE in NVD.
fn cpes_of(component: &Component) -> impl Iterator<Item = &str> {
    component
        .cpe
        .iter()
        .chain(&component.other_cpes)
        .map(|c| c.trim())
        .filter(|c| !c.is_empty())
}

/// The CPE names to look up for the component's CPEs, each name once, and
/// whether there are more than [`MAX_CPE_NAMES`].
fn cpe_lookup_names(component: &Component) -> (Vec<(&'static str, String)>, bool) {
    let mut names: Vec<(&'static str, String)> = Vec::new();
    for cpe in cpes_of(component) {
        for (label, name) in cpe_names_for(cpe, component) {
            if names.iter().any(|(_, n)| *n == name) {
                continue;
            }
            if names.len() == MAX_CPE_NAMES {
                return (names, true);
            }
            names.push((label, name));
        }
    }
    (names, false)
}

/// The NVD lookups for a component. With CPEs, those CPEs. Without one, a
/// keyword search on the name and a CPE search for `<name>:<name>`: the
/// keyword search only finds CVEs whose description contains the name, and
/// missed e.g. CVE-2024-9143 on OpenSSL 1.1.1k. A name a CPE cannot hold
/// (non-ASCII) gets the keyword search only, as a name whose NVD vendor
/// differs from it gets no CPE results: the CPE search is a supplement.
fn lookups_for(component: &Component) -> Vec<Lookup> {
    let (names, _) = cpe_lookup_names(component);
    if !names.is_empty() {
        return names
            .into_iter()
            .map(|(label, name)| Lookup::Query {
                label,
                param: ("cpeName", name),
            })
            .collect();
    }
    let keyword = Lookup::Query {
        label: "keyword search",
        param: ("keywordSearch", component.name.clone()),
    };
    match cpe_name_part(&component.name) {
        Some(part) => vec![
            keyword,
            Lookup::Query {
                label: "CPE search",
                param: ("virtualMatchString", format!("cpe:2.3:a:{part}:{part}")),
            },
        ],
        None => vec![keyword],
    }
}

/// The CPE names to ask NVD for. NVD selects CVEs by the version in
/// `cpeName`, and it does not know epochs or package revisions:
/// `1\:3.0.7-5.el9` got no OpenSSL CVE for 3.0.7, with no error. The epoch is
/// left out, and so is a revision. When a suffix can also be a pre-release,
/// the CPE is looked up both with and without it.
fn cpe_names_for(cpe: &str, component: &Component) -> Vec<(&'static str, String)> {
    let as_given = || vec![("CPE", cpe.to_string())];
    // NVD rejects CPE 2.2 (HTTP 404).
    let converted = cpe22_to_23(cpe);
    let cpe = converted.as_deref().unwrap_or(cpe);
    if !cpe.starts_with("cpe:2.3:") {
        return as_given();
    }
    // cpe:2.3:part:vendor:product:version:update:...
    let fields = split_cpe_fields(cpe);
    let Some(&raw) = fields.get(5) else {
        return as_given();
    };
    let with_version = |version: &str| {
        let mut fields = fields.clone();
        fields[5] = version;
        fields.join(":")
    };
    // NVD rejects a CPE name without a version (HTTP 404): ask for the
    // component's, when it is one that can be compared. Not for hardware, which
    // NVD lists without a version: any version would get an empty answer.
    let own = version_without_epoch(component);
    let is_hardware = fields.get(2) == Some(&"h");
    if matches!(raw, "*" | "") && !is_hardware && SemVer::parse(own).is_some() && !is_date_like(own)
    {
        if let Some(own) = cpe_name_part(own) {
            return cpe_names_for(&with_version(&own), component);
        }
    }
    let is_epoch = |e: &str| !e.is_empty() && e.bytes().all(|b| b.is_ascii_digit());
    let version = match raw.split_once("\\:") {
        Some((epoch, rest)) if is_epoch(epoch) && !rest.is_empty() => rest,
        _ => raw,
    };
    // NVD lists `v3.0.7` for a few products and `3.0.7` for most.
    let plain = without_v(version);
    if plain != version {
        let mut names = vec![("CPE", with_version(version))];
        let plain = cpe_names_for(&with_version(plain), component);
        names.extend(
            plain
                .into_iter()
                .map(|(_, name)| ("CPE without the \"v\"", name)),
        );
        return names;
    }
    let unescaped = version.replace('\\', "");
    // `-` alone is "not applicable" in a CPE.
    let release = version
        .split_once('-')
        .map(|(release, _)| release.trim_end_matches('\\'))
        .filter(|release| !release.is_empty() && !is_date_like(&unescaped));
    let readings = suffix_readings_of(&unescaped, component.purl.as_deref());
    match release {
        Some(release) if readings.contains(&Suffix::Revision) => {
            let mut names = Vec::new();
            if readings.contains(&Suffix::PreRelease) {
                names.push(("CPE", with_version(version)));
            }
            names.push(("CPE without the package revision", with_version(release)));
            names
        }
        _ => vec![("CPE", with_version(version))],
    }
}

/// The fields of a CPE 2.3 string. An escaped `\:` does not separate fields.
fn split_cpe_fields(cpe: &str) -> Vec<&str> {
    let mut fields = Vec::new();
    let mut start = 0;
    let mut escaped = false;
    for (i, c) in cpe.char_indices() {
        if c == ':' && !escaped {
            fields.push(&cpe[start..i]);
            start = i + 1;
        }
        escaped = c == '\\' && !escaped;
    }
    fields.push(&cpe[start..]);
    fields
}

/// A component name as a CPE 2.3 vendor or product (formatted string
/// binding, NISTIR 7695 6.2): lower case, whitespace as `_`, `.` `-` `_` and
/// alphanumerics as is, other printable ASCII escaped with `\` (so `*`, `?`
/// and `:` are literal, not wildcards or separators). `None` for an empty
/// name or one with characters a CPE cannot hold (non-ASCII, control).
fn cpe_name_part(name: &str) -> Option<String> {
    let name = name.trim();
    if name.is_empty() {
        return None;
    }
    let mut out = String::with_capacity(name.len());
    for c in name.chars() {
        match c {
            c if c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-') => {
                out.push(c.to_ascii_lowercase())
            }
            ' ' | '\t' => out.push('_'),
            c if c.is_ascii_graphic() => {
                out.push('\\');
                out.push(c);
            }
            _ => return None,
        }
    }
    Some(out)
}

/// Result of one lookup: its label, the findings read, and why it failed.
type LookupOutcome = (&'static str, Vec<VulnMatch>, Option<String>);

/// Joins the lookups of one component: findings deduplicated by CVE ID (both
/// lookups judge a CVE on the same NVD record), and a gap reason when any
/// lookup failed. Findings read before a failure are kept, as with paging.
fn merge_lookups(outcomes: Vec<LookupOutcome>) -> (Vec<VulnMatch>, Option<String>) {
    let several = outcomes.len() > 1;
    let mut seen: HashSet<String> = HashSet::new();
    let mut vulns = Vec::new();
    let mut failures = Vec::new();
    for (label, found, failure) in outcomes {
        vulns.extend(found.into_iter().filter(|v| seen.insert(v.cve_id.clone())));
        if let Some(reason) = failure {
            failures.push(if several {
                format!("{label}: {reason}")
            } else {
                reason
            });
        }
    }
    let gap = (!failures.is_empty()).then(|| failures.join("; "));
    (vulns, gap)
}

/// Error text for a gap. Request URLs are left out: they add noise and would
/// echo SBOM-controlled strings back into reports.
fn describe_error(e: &anyhow::Error) -> String {
    match e.downcast_ref::<reqwest::Error>() {
        Some(r) => super::describe_request_error(r).to_string(),
        None => e.to_string(),
    }
}

/// A non-success HTTP status from NVD.
#[derive(Debug, PartialEq, Eq)]
struct StatusError(u16);

impl std::fmt::Display for StatusError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            429 => write!(
                f,
                "rate limited (HTTP 429); set SHIELDBOM_NVD_API_KEY or retry later"
            ),
            403 => write!(f, "HTTP 403; check SHIELDBOM_NVD_API_KEY or retry later"),
            code => write!(f, "HTTP {code}"),
        }
    }
}

impl std::error::Error for StatusError {}

/// Maps an NVD HTTP status to an error. A failed lookup is an error, never an
/// empty result: "no answer" must not be reported as "no vulnerabilities".
fn check_status(status: reqwest::StatusCode) -> Result<()> {
    if status.is_success() {
        Ok(())
    } else {
        Err(StatusError(status.as_u16()).into())
    }
}

/// Attempts per result page. NVD is frequently slow or briefly unavailable;
/// without a retry, ordinary scans would often end up marked incomplete.
const MAX_ATTEMPTS: usize = 3;

/// True for failures worth retrying: transport errors, rate limiting and
/// server-side errors. Client errors (bad key, bad request) are not.
fn is_retryable(e: &anyhow::Error) -> bool {
    match e.downcast_ref::<StatusError>() {
        Some(StatusError(code)) => *code == 429 || *code >= 500,
        None => e
            .downcast_ref::<reqwest::Error>()
            .is_some_and(|r| r.is_timeout() || !r.is_decode()),
    }
}

/// Fetches one result page, without retrying.
async fn fetch_page(
    client: &reqwest::Client,
    param: (&str, &str),
    start_index: usize,
) -> Result<NvdResponse> {
    let start = start_index.to_string();
    let resp = client
        .get(NVD_API_URL)
        .query(&[param, ("startIndex", start.as_str())])
        .send()
        .await?;
    check_status(resp.status())?;
    Ok(resp.json().await?)
}

/// What to do after receiving a result page.
#[derive(Debug, PartialEq, Eq)]
enum NextStep {
    Done,
    /// Fetch the next page starting at this index.
    Fetch(usize),
}

/// Decides whether more pages are needed. Errors when the result set cannot be
/// read to the end, so a partial list is never treated as complete.
fn next_step(total: usize, fetched: usize, page_len: usize, pages_done: usize) -> Result<NextStep> {
    if fetched >= total {
        return Ok(NextStep::Done);
    }
    if page_len == 0 || pages_done >= MAX_PAGES {
        anyhow::bail!(
            "results truncated ({fetched} of {total} CVEs read); \
             add a CPE to this SBOM entry to narrow the lookup"
        );
    }
    Ok(NextStep::Fetch(fetched))
}

/// Reads every result page for one component. Findings read before a failure
/// are still returned alongside the error: dropping them could hide a
/// known-exploited CVE behind a mere "incomplete".
async fn fetch_and_convert(
    client: &reqwest::Client,
    param: (&str, &str),
    component: &Component,
    delay: Duration,
) -> (Vec<VulnMatch>, Option<anyhow::Error>) {
    let mut results = Vec::new();
    let mut start_index = 0usize;
    let mut fetched = 0usize;
    let mut pages_done = 0usize;

    loop {
        let mut attempt = 1;
        let nvd_resp = loop {
            match fetch_page(client, param, start_index).await {
                Ok(page) => break page,
                Err(e) if attempt < MAX_ATTEMPTS && is_retryable(&e) => {
                    attempt += 1;
                    tokio::time::sleep(delay).await;
                }
                // Still failing after the retries: the caller records a gap.
                Err(e) => return (results, Some(e)),
            }
        };
        pages_done += 1;
        fetched += nvd_resp.vulnerabilities.len();

        results.extend(convert_page(&nvd_resp, component));

        match next_step(
            nvd_resp.total_results as usize,
            fetched,
            nvd_resp.vulnerabilities.len(),
            pages_done,
        ) {
            Ok(NextStep::Done) => return (results, None),
            Ok(NextStep::Fetch(next)) => {
                start_index = next;
                tokio::time::sleep(delay).await;
            }
            Err(e) => return (results, Some(e)),
        }
    }
}

/// Findings for one component from one result page. Rejected records are
/// skipped; the rest are filtered by NVD's product and version data.
fn convert_page(page: &NvdResponse, component: &Component) -> Vec<VulnMatch> {
    page.vulnerabilities
        .iter()
        .filter(|w| !is_rejected(&w.cve))
        .filter_map(|w| match affects_component(&w.cve, component) {
            Applicability::Confirmed => Some(convert_nvd_cve(&w.cve, component, false)),
            Applicability::Unconfirmed => Some(convert_nvd_cve(&w.cve, component, true)),
            Applicability::NotAffected => None,
        })
        .collect()
}

/// True for records NVD has rejected. They carry no affected products and
/// would otherwise be reported as unconfirmed findings.
fn is_rejected(cve: &NvdCve) -> bool {
    cve.vuln_status
        .as_deref()
        .is_some_and(|s| s.eq_ignore_ascii_case("rejected"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Applicability {
    /// NVD's CPE configuration names this product and a range containing the
    /// component's version (or, as in 0.3.1, the component version cannot be
    /// compared and the match is accepted).
    Confirmed,
    /// Could not be checked: NVD has no configuration for the CVE (common for
    /// "Awaiting Analysis" / "Deferred" records, which a keyword search returns
    /// whenever the name appears in the description), or a matching CPE entry
    /// has a version boundary that cannot be parsed. Reported, but flagged.
    Unconfirmed,
    NotAffected,
}

/// PURL types that use semver: a suffix is a pre-release. Not here: PyPI
/// (`1.0-1` is a post-release), Composer (`-p1` is a patch), CRAN (`7.3-60`
/// is a plain number) and gems (`-x86_64-linux` is a platform).
const SEMVER_PURL_TYPES: [&str; 7] = ["cargo", "cocoapods", "golang", "hex", "npm", "nuget", "pub"];

/// PURL types of distribution packages: a suffix is a package revision.
const REVISION_PURL_TYPES: [&str; 5] = ["alpm", "apk", "deb", "opkg", "rpm"];

/// The component's version without the epoch of Debian and RPM packages
/// (`1:3.0.7-5.el9`). NVD lists upstream versions, which have none.
fn version_without_epoch(component: &Component) -> &str {
    without_epoch(component.version.trim())
}

fn without_epoch(version: &str) -> &str {
    match version.split_once(':') {
        Some((epoch, rest)) if !epoch.is_empty() && epoch.bytes().all(|b| b.is_ascii_digit()) => {
            rest
        }
        _ => version,
    }
}

/// How the suffix of the component's version can be read. `1.2.3-1` is a
/// revision for a Debian package and a pre-release for an npm one; when
/// nothing tells them apart, both readings are returned. A version without a
/// suffix gets both too, for boundaries that have one (`<1.2.3-5`).
fn suffix_readings(component: &Component) -> &'static [Suffix] {
    suffix_readings_of(version_without_epoch(component), component.purl.as_deref())
}

fn suffix_readings_of(version: &str, purl: Option<&str>) -> &'static [Suffix] {
    const BOTH: &[Suffix] = &[Suffix::Revision, Suffix::PreRelease];
    let purl_type = purl
        .and_then(|p| p.strip_prefix("pkg:"))
        .and_then(|p| p.split('/').next())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    if SEMVER_PURL_TYPES.contains(&purl_type.as_str()) {
        return &[Suffix::PreRelease];
    }
    let Some((_, suffix)) = version.split_once('-') else {
        return BOTH;
    };
    if is_prerelease_suffix(suffix) {
        return &[Suffix::PreRelease];
    }
    // Alpine and Gentoo: `-r0`.
    let r_number = suffix
        .strip_prefix('r')
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
    // RPM packages of a pre-release have a release number from `0.` on
    // (`1.2.3-0.1.rc1.el8`).
    let maybe_pre =
        has_prerelease_word(version) || (purl_type == "rpm" && suffix.starts_with("0."));
    if !maybe_pre && (r_number || REVISION_PURL_TYPES.contains(&purl_type.as_str())) {
        &[Suffix::Revision]
    } else {
        BOTH
    }
}

/// Check whether a component is actually affected by this CVE
/// using NVD's CPE match configurations and version ranges.
/// Where the readings of the version's suffix disagree, it is unconfirmed.
fn affects_component(cve: &NvdCve, component: &Component) -> Applicability {
    let mut results = suffix_readings(component)
        .iter()
        .map(|&suffix| affects_component_as(cve, component, suffix));
    let first = results.next().unwrap_or(Applicability::Unconfirmed);
    if results.all(|r| r == first) {
        first
    } else {
        Applicability::Unconfirmed
    }
}

fn affects_component_as(cve: &NvdCve, component: &Component, suffix: Suffix) -> Applicability {
    // No configurations: nothing to check the match against. Keep it rather
    // than drop it (no silent misses), but do not present it as confirmed.
    if cve.configurations.is_empty() {
        return Applicability::Unconfirmed;
    }

    let component_version = match SemVer::parse_as(version_without_epoch(component), suffix) {
        Some(v) => v,
        None => {
            // Cannot parse component version - fall back to accepting the match
            // (unchanged from 0.3.1; see the v0.3.2 notes before narrowing it),
            // unless the only matching CPEs are other products' (loose).
            return if best_product_match(cve, component) == CpeMatch::Loose {
                Applicability::Unconfirmed
            } else {
                Applicability::Confirmed
            };
        }
    };

    let fourth_unread = has_unread_fourth_part(version_without_epoch(component));

    // A matching CPE entry whose version could not be compared, or whose
    // product only loosely matches the component name. If nothing else
    // confirms the match, report it as unconfirmed instead of dropping it.
    let mut not_comparable = false;

    for config in &cve.configurations {
        for node in &config.nodes {
            for cpe_match in &node.cpe_match {
                if !cpe_match.vulnerable {
                    continue;
                }

                // Check if this CPE match criterion applies to our component
                let product = cpe_matches_component(&cpe_match.criteria, component);
                if product == CpeMatch::None {
                    continue;
                }
                // A loose name match (e.g. `openssl.js` for `openssl`) may be
                // another product: never confirm on it.
                let confirmed = if product == CpeMatch::Exact {
                    Applicability::Confirmed
                } else {
                    Applicability::Unconfirmed
                };

                // Check version range
                let range = VersionRange::from_nvd_as(
                    suffix,
                    cpe_match.version_start_including.as_deref(),
                    cpe_match.version_start_excluding.as_deref(),
                    cpe_match.version_end_including.as_deref(),
                    cpe_match.version_end_excluding.as_deref(),
                );

                if range.unparsed {
                    // Do not drop the boundary: that widens the range (v0.3.2
                    // put Heartbleed, `<1.0.1g`, on OpenSSL 3.0.8).
                    not_comparable = true;
                } else if fourth_unread && range.splits_release_of(&component_version) {
                    // 5.2.4.Final and `<5.2.4.3`: the order is not known.
                    not_comparable = true;
                } else if range.numbers_builds_of(&component_version) {
                    // 7.1.1.43 and `<7.1.1-44`: may be the same numbering.
                    not_comparable = true;
                } else if range.is_unbounded() {
                    // No version range specified in the match criteria.
                    // Check if the CPE itself has a specific version.
                    if let Some(cpe_parts) = parse_cpe_parts(&cpe_match.criteria) {
                        if let Some(cpe_ver_str) = &cpe_parts.version {
                            // CPE has a specific version - only match if component version matches
                            let cpe_ver = SemVer::parse_as(cpe_ver_str, suffix)
                                .filter(|_| !is_date_like(cpe_ver_str));
                            if let Some(cpe_ver) = cpe_ver {
                                if cpe_ver.names(&component_version) {
                                    if confirmed == Applicability::Confirmed {
                                        return confirmed;
                                    }
                                    not_comparable = true;
                                } else if is_letter_release_of(
                                    &component_version,
                                    &cpe_ver,
                                    &cpe_match.criteria,
                                ) || component_version.is_fourth_part_of(&cpe_ver)
                                    || component_version.may_be_build_of(&cpe_ver)
                                    || (fourth_unread
                                        && cpe_ver.splits_release_of(&component_version))
                                {
                                    not_comparable = true;
                                }
                            } else if cpe_ver_str != "-" {
                                // "-" is "not applicable" in CPE, not a version.
                                not_comparable = true;
                            }
                        } else {
                            // CPE version is wildcard (*) - matches all versions
                            if confirmed == Applicability::Confirmed {
                                return confirmed;
                            }
                            not_comparable = true;
                        }
                    }
                } else if range.contains(&component_version) {
                    if confirmed == Applicability::Confirmed {
                        return confirmed;
                    }
                    not_comparable = true;
                } else if range.ends_at_base_of(&component_version) {
                    not_comparable = true;
                }
            }
        }
    }

    if not_comparable {
        Applicability::Unconfirmed
    } else {
        Applicability::NotAffected
    }
}

/// True when the CPE names the base release only (`openssl:1.1.1:-`, update
/// "-") and the component is a letter release of it (`1.1.1k`). NVD writes
/// some ranges this way (CVE-2023-3446: 1.1.1 through 1.1.1u), so it is not
/// "not affected", but the CPE does not say which letters are in.
fn is_letter_release_of(component: &SemVer, cpe_ver: &SemVer, criteria: &str) -> bool {
    let update_na = criteria.split(':').nth(6) == Some("-");
    update_na
        && component.letter.is_some()
        && cpe_ver.letter.is_none()
        && cpe_ver.pre.is_none()
        && (component.major, component.minor, component.patch)
            == (cpe_ver.major, cpe_ver.minor, cpe_ver.patch)
        && cpe_ver.fourth == 0
}

/// How a CPE match criterion relates to a component.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CpeMatch {
    None,
    /// Same product, or a name NVD extends with `_` (`linux` and
    /// `linux_kernel`, `confluence` and `confluence_server`), as before 0.3.4.
    Exact,
    /// A name match that points at another product: the CPE is for a
    /// language package (`openssl.js` for node.js, `openssl_encrypt` for
    /// python), or the name continues with `.` or `-` (`openssl-feedstock`).
    /// It can only yield an unconfirmed finding.
    Loose,
}

/// Target software values (CPE 2.3 field 10) of language package ecosystems.
/// A CPE for such a package is a different product from a C library of the
/// same name.
const LANGUAGE_TARGETS: [&str; 12] = [
    "node.js", "nodejs", "npm", "python", "pypi", "ruby", "rubygems", "php", "perl", "go", "rust",
    "java",
];

/// Check if a CPE match criteria string applies to a given component.
fn cpe_matches_component(cpe_criteria: &str, component: &Component) -> CpeMatch {
    let cpe_parts = match parse_cpe_parts(cpe_criteria) {
        Some(p) => p,
        None => return CpeMatch::None,
    };

    // If the component has its own CPEs, compare directly
    let (names, _) = cpe_lookup_names(component);
    let own: Vec<_> = names
        .iter()
        .filter_map(|(_, name)| parse_cpe_parts(name))
        .collect();
    if !own.is_empty() {
        // Compare vendor (fuzzy) and product (exact)
        let matches = own.iter().any(|own| {
            fuzzy_vendor_match(&cpe_parts.vendor, &own.vendor)
                && cpe_parts.product.to_lowercase() == own.product.to_lowercase()
        });
        return if matches {
            CpeMatch::Exact
        } else {
            CpeMatch::None
        };
    }

    // Fallback: match CPE product against component name. A language
    // package of the same name (the Ruby `openssl` gem for OpenSSL, CVE-2016-7798)
    // is another product unless the component is from that ecosystem.
    let language = is_language_package(cpe_criteria);
    if same_product_name(&cpe_parts.product, &component.name) {
        return if language && !in_cpe_ecosystem(cpe_criteria, component) {
            CpeMatch::Loose
        } else {
            CpeMatch::Exact
        };
    }
    if !(fuzzy_vendor_match(&cpe_parts.product, &component.name)
        || fuzzy_vendor_match(&cpe_parts.vendor, &component.name))
    {
        return CpeMatch::None;
    }
    if language || extends_with_separator(&cpe_parts.product, &component.name) {
        CpeMatch::Loose
    } else {
        CpeMatch::Exact
    }
}

/// True when the CPE's target software is a language package ecosystem.
fn is_language_package(cpe_criteria: &str) -> bool {
    // cpe:2.3:part:vendor:product:version:update:edition:language:sw_edition:target_sw:...
    cpe_criteria
        .split(':')
        .nth(10)
        .is_some_and(|t| LANGUAGE_TARGETS.contains(&t.to_lowercase().as_str()))
}

/// PURL types of the ecosystems in [`LANGUAGE_TARGETS`].
fn purl_type_of_target(target: &str) -> Option<&'static str> {
    Some(match target {
        "node.js" | "nodejs" | "npm" => "npm",
        "python" | "pypi" => "pypi",
        "ruby" | "rubygems" => "gem",
        "php" => "composer",
        "perl" => "cpan",
        "go" => "golang",
        "rust" => "cargo",
        "java" => "maven",
        _ => return None,
    })
}

/// True when the component's PURL is of the CPE's language ecosystem
/// (`pkg:npm/lodash` for a `node.js` CPE). Without a PURL it is not known.
fn in_cpe_ecosystem(cpe_criteria: &str, component: &Component) -> bool {
    let Some(want) = cpe_criteria
        .split(':')
        .nth(10)
        .and_then(|t| purl_type_of_target(&t.to_lowercase()))
    else {
        return false;
    };
    component
        .purl
        .as_deref()
        .and_then(|p| p.strip_prefix("pkg:"))
        .and_then(|p| p.split('/').next())
        .is_some_and(|t| t.eq_ignore_ascii_case(want))
}

/// True when the CPE product is the component name followed by `.` or `-`
/// (`openssl.js`, `openssl-feedstock`). NVD joins words of one product with
/// `_`, so those are left alone.
fn extends_with_separator(cpe_product: &str, component_name: &str) -> bool {
    let product = cpe_product.to_lowercase();
    let name = component_name.to_lowercase();
    product
        .strip_prefix(name.as_str())
        .is_some_and(|rest| rest.starts_with(['.', '-']))
}

/// The strongest relation between the component and any vulnerable CPE entry.
fn best_product_match(cve: &NvdCve, component: &Component) -> CpeMatch {
    let mut best = CpeMatch::None;
    for m in cve
        .configurations
        .iter()
        .flat_map(|c| &c.nodes)
        .flat_map(|n| &n.cpe_match)
        .filter(|m| m.vulnerable)
    {
        match cpe_matches_component(&m.criteria, component) {
            CpeMatch::Exact => return CpeMatch::Exact,
            CpeMatch::Loose => best = CpeMatch::Loose,
            CpeMatch::None => {}
        }
    }
    best
}

/// Product names that differ only in case, `-`/`_`/space, or a suffix NVD
/// adds such as `_project`. Unlike `fuzzy_vendor_match`, no prefix matching.
fn same_product_name(cpe_product: &str, component_name: &str) -> bool {
    let norm = |s: &str| s.to_lowercase().replace(['-', ' '], "_");
    let (a, b) = (norm(cpe_product), norm(component_name));
    a == b
        || NVD_NAME_SUFFIXES.iter().any(|suf| {
            a.strip_suffix(suf) == Some(b.as_str()) || b.strip_suffix(suf) == Some(a.as_str())
        })
}

fn convert_nvd_cve(cve: &NvdCve, component: &Component, unconfirmed: bool) -> VulnMatch {
    let (severity, cvss_score) = extract_severity(cve);
    let description = extract_description(cve);
    let (affected_versions, fixed_version) = extract_version_info(cve, component);

    VulnMatch {
        component_name: component.name.clone(),
        component_version: component.version.clone(),
        cve_id: cve.id.clone(),
        severity,
        cvss_score,
        source: VulnSource::Nvd,
        affected_versions: AffectedVersions {
            display: affected_versions.display,
            ranges: affected_versions.ranges,
        },
        fixed_version,
        description,
        in_kev: false,
        kev_due_date: None,
        unconfirmed,
    }
}

fn extract_severity(cve: &NvdCve) -> (Severity, Option<f64>) {
    // Prefer CVSS v3.1, fall back to v3.0
    if let Some(metric) = cve.metrics.cvss_v31.first() {
        let score = metric.cvss_data.base_score;
        return (Severity::from_cvss(score), Some(score));
    }
    if let Some(metric) = cve.metrics.cvss_v30.first() {
        let score = metric.cvss_data.base_score;
        return (Severity::from_cvss(score), Some(score));
    }
    (Severity::Unknown, None)
}

fn extract_description(cve: &NvdCve) -> String {
    // Prefer English description
    cve.descriptions
        .iter()
        .find(|d| d.lang == "en")
        .or_else(|| cve.descriptions.first())
        .map(|d| d.value.clone())
        .unwrap_or_default()
}

/// Extract affected version range and fixed version from NVD configuration data.
fn extract_version_info(cve: &NvdCve, component: &Component) -> (AffectedVersions, Option<String>) {
    let mut display_parts = Vec::new();
    let mut ranges = Vec::new();
    let readings = suffix_readings(component);
    // One entry for each reading of the version's suffix.
    // Fix of the range that contains the component's version. NVD lists one
    // range per release line; the first one is not necessarily ours (3.0.8 was
    // told to upgrade to 1.0.2zq).
    let mut fixed_versions: Vec<Option<String>> = vec![None; readings.len()];
    // Fixes of ranges that cannot be compared with the component's version.
    let mut maybe_ours: Vec<Vec<String>> = vec![Vec::new(); readings.len()];

    for config in &cve.configurations {
        for node in &config.nodes {
            for cpe_match in &node.cpe_match {
                if !cpe_match.vulnerable {
                    continue;
                }

                let product = cpe_matches_component(&cpe_match.criteria, component);
                if product == CpeMatch::None {
                    continue;
                }

                // Build a human-readable affected range
                let range_str = build_range_string(cpe_match);
                if !range_str.is_empty() {
                    display_parts.push(range_str);
                }

                // Build structured range info
                ranges.push(VersionRangeInfo {
                    introduced: cpe_match
                        .version_start_including
                        .clone()
                        .or_else(|| cpe_match.version_start_excluding.clone()),
                    fixed: cpe_match.version_end_excluding.clone(),
                });

                // The versionEndExcluding is often the fix version. A date is
                // not a version to upgrade to (CVE-2023-6992: `<2023-11-16`).
                let Some(ref end_excl) = cpe_match.version_end_excluding else {
                    continue;
                };
                if is_date_like(end_excl) {
                    continue;
                }
                // A loose match may be another product (the Ruby `openssl`
                // gem for OpenSSL, CVE-2016-7798): its fix is not a version
                // of this component, even when no other entry is ours. The
                // range itself is still listed above.
                if product != CpeMatch::Exact {
                    continue;
                }
                for (i, &suffix) in readings.iter().enumerate() {
                    let range = VersionRange::from_nvd_as(
                        suffix,
                        cpe_match.version_start_including.as_deref(),
                        cpe_match.version_start_excluding.as_deref(),
                        cpe_match.version_end_including.as_deref(),
                        Some(end_excl),
                    );
                    match SemVer::parse_as(version_without_epoch(component), suffix) {
                        Some(ref ver) if !range.unparsed => {
                            if range.contains(ver) && fixed_versions[i].is_none() {
                                fixed_versions[i] = Some(end_excl.clone());
                            }
                        }
                        _ => {
                            if !maybe_ours[i].contains(end_excl) {
                                maybe_ours[i].push(end_excl.clone());
                            }
                        }
                    }
                }
            }
        }
    }

    // No comparable range contains the version: name a fix only when a single
    // range might be ours, never guess between release lines. A range we know
    // the version is outside of is never a candidate.
    for (fixed, maybe) in fixed_versions.iter_mut().zip(&mut maybe_ours) {
        if fixed.is_none() && maybe.len() == 1 {
            *fixed = maybe.pop();
        }
    }
    // Likewise when the readings of the suffix lead to different fixes.
    let mut fixes: Vec<String> = fixed_versions.into_iter().flatten().collect();
    fixes.dedup();
    let fixed_version = if fixes.len() == 1 { fixes.pop() } else { None };

    let affected = AffectedVersions {
        display: display_parts.join("; "),
        ranges,
    };
    (affected, fixed_version)
}

/// Build a human-readable version range string from a CPE match criterion.
fn build_range_string(cpe_match: &NvdCpeMatch) -> String {
    let mut parts = Vec::new();

    if let Some(ref v) = cpe_match.version_start_including {
        parts.push(format!(">={}", v));
    }
    if let Some(ref v) = cpe_match.version_start_excluding {
        parts.push(format!(">{}", v));
    }
    if let Some(ref v) = cpe_match.version_end_including {
        parts.push(format!("<={}", v));
    }
    if let Some(ref v) = cpe_match.version_end_excluding {
        parts.push(format!("<{}", v));
    }

    parts.join(", ")
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::SourceFormat;

    fn make_component(name: &str, version: &str, cpe: Option<&str>) -> Component {
        Component {
            name: name.to_string(),
            version: version.to_string(),
            supplier: None,
            cpe: cpe.map(|s| s.to_string()),
            other_cpes: Vec::new(),
            purl: None,
            licenses: vec![],
            hashes: vec![],
            source_format: SourceFormat::Unknown,
        }
    }

    // Regression (v0.3.0): 429/403/5xx were turned into empty results.
    #[test]
    fn test_check_status_errors_are_not_empty_results() {
        use reqwest::StatusCode;
        assert!(check_status(StatusCode::OK).is_ok());
        for code in [429u16, 403, 404, 500, 503] {
            let status = StatusCode::from_u16(code).unwrap();
            assert!(
                check_status(status).is_err(),
                "HTTP {code} must be an error"
            );
        }
    }

    #[test]
    fn test_is_retryable() {
        for code in [429u16, 500, 502, 503] {
            assert!(is_retryable(&StatusError(code).into()), "HTTP {code}");
        }
        for code in [400u16, 403, 404] {
            assert!(!is_retryable(&StatusError(code).into()), "HTTP {code}");
        }
        assert!(!is_retryable(&anyhow::anyhow!("results truncated")));
    }

    #[test]
    fn test_status_error_messages_name_the_api_key() {
        assert!(StatusError(429)
            .to_string()
            .contains("SHIELDBOM_NVD_API_KEY"));
        assert!(StatusError(403).to_string().contains("HTTP 403"));
        assert_eq!(StatusError(503).to_string(), "HTTP 503");
    }

    #[test]
    fn test_next_step_paging() {
        assert_eq!(next_step(0, 0, 0, 1).unwrap(), NextStep::Done);
        assert_eq!(next_step(150, 150, 150, 1).unwrap(), NextStep::Done);
        assert_eq!(
            next_step(2500, 2000, 2000, 1).unwrap(),
            NextStep::Fetch(2000)
        );
        // Page cap reached with results left: must not be treated as complete.
        assert!(next_step(26535, 10000, 2000, MAX_PAGES).is_err());
        // Server claims more results but sends none: must not loop or pass.
        assert!(next_step(10, 0, 0, 1).is_err());
    }

    // A 200 response that is not an NVD result page must fail to parse.
    #[test]
    fn test_response_without_total_results_is_rejected() {
        assert!(serde_json::from_str::<NvdResponse>("{}").is_err());
        assert!(serde_json::from_str::<NvdResponse>(r#"{"message":"x"}"#).is_err());
        let ok: NvdResponse =
            serde_json::from_str(r#"{"totalResults":0,"vulnerabilities":[]}"#).unwrap();
        assert_eq!(ok.total_results, 0);
    }

    #[test]
    fn test_cpe_matches_component_exact() {
        let comp = make_component(
            "openssl",
            "1.1.1",
            Some("cpe:2.3:a:openssl_project:openssl:1.1.1:*:*:*:*:*:*:*"),
        );
        assert_eq!(
            cpe_matches_component(
                "cpe:2.3:a:openssl_project:openssl:1.1.1:*:*:*:*:*:*:*",
                &comp
            ),
            CpeMatch::Exact
        );
    }

    #[test]
    fn test_cpe_matches_component_fuzzy_vendor() {
        // Component CPE has "openssl" as vendor, NVD has "openssl_project"
        let comp = make_component(
            "openssl",
            "1.1.1",
            Some("cpe:2.3:a:openssl:openssl:1.1.1:*:*:*:*:*:*:*"),
        );
        assert_eq!(
            cpe_matches_component("cpe:2.3:a:openssl_project:openssl:*:*:*:*:*:*:*:*", &comp),
            CpeMatch::Exact
        );
    }

    #[test]
    fn test_cpe_matches_component_by_name() {
        // No CPE on component, match by name
        let comp = make_component("openssl", "1.1.1", None);
        assert_eq!(
            cpe_matches_component("cpe:2.3:a:openssl_project:openssl:*:*:*:*:*:*:*:*", &comp),
            CpeMatch::Exact
        );
    }

    #[test]
    fn test_cpe_no_match_different_product() {
        let comp = make_component("curl", "7.0.0", None);
        assert_eq!(
            cpe_matches_component("cpe:2.3:a:openssl_project:openssl:*:*:*:*:*:*:*:*", &comp),
            CpeMatch::None
        );
    }

    #[test]
    fn test_affects_component_version_range() {
        let comp = make_component(
            "openssl",
            "1.1.1k",
            Some("cpe:2.3:a:openssl:openssl:1.1.1k:*:*:*:*:*:*:*"),
        );

        // "1.1.1k" and "1.1.1t" are OpenSSL letter releases; both parse
        // since v0.3.3, and 1.1.1 <= 1.1.1k < 1.1.1t.
        let cve = NvdCve {
            id: "CVE-2024-TEST".to_string(),
            vuln_status: None,
            descriptions: vec![],
            metrics: NvdMetrics::default(),
            configurations: vec![NvdConfiguration {
                nodes: vec![NvdNode {
                    cpe_match: vec![NvdCpeMatch {
                        vulnerable: true,
                        criteria: "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*".to_string(),
                        version_start_including: Some("1.1.1".to_string()),
                        version_start_excluding: None,
                        version_end_excluding: Some("1.1.1t".to_string()),
                        version_end_including: None,
                    }],
                }],
            }],
        };

        assert_eq!(affects_component(&cve, &comp), Applicability::Confirmed);
    }

    fn openssl_cve(cpe: &str, start_incl: Option<&str>, end_excl: Option<&str>) -> NvdCve {
        NvdCve {
            id: "CVE-2014-0160".to_string(),
            vuln_status: None,
            descriptions: vec![],
            metrics: NvdMetrics::default(),
            configurations: vec![NvdConfiguration {
                nodes: vec![NvdNode {
                    cpe_match: vec![NvdCpeMatch {
                        vulnerable: true,
                        criteria: cpe.to_string(),
                        version_start_including: start_incl.map(str::to_string),
                        version_start_excluding: None,
                        version_end_excluding: end_excl.map(str::to_string),
                        version_end_including: None,
                    }],
                }],
            }],
        }
    }

    // Regression (v0.3.2): "1.0.1g" did not parse, the bound was dropped and
    // Heartbleed (KEV) was confirmed on OpenSSL 3.0.8, failing the CRA check.
    #[test]
    fn test_affects_component_letter_release_bound() {
        let cve = openssl_cve(
            "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*",
            Some("1.0.1"),
            Some("1.0.1g"),
        );
        let new = make_component("openssl", "3.0.8", None);
        assert_eq!(affects_component(&cve, &new), Applicability::NotAffected);
        // A KEV entry on an affected version must still be confirmed (Fail).
        let old = make_component("openssl", "1.0.1f", None);
        assert_eq!(affects_component(&cve, &old), Applicability::Confirmed);
    }

    #[test]
    fn test_affects_component_unparseable_bound_is_unconfirmed() {
        let cve = openssl_cve(
            "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*",
            Some("1.0.1"),
            Some("2.4.x"),
        );
        let comp = make_component("openssl", "3.0.8", None);
        assert_eq!(affects_component(&cve, &comp), Applicability::Unconfirmed);
    }

    fn two_entries(first: NvdCpeMatch, second: NvdCpeMatch) -> NvdCve {
        NvdCve {
            id: "CVE-2024-TEST".to_string(),
            vuln_status: None,
            descriptions: vec![],
            metrics: NvdMetrics::default(),
            configurations: vec![NvdConfiguration {
                nodes: vec![NvdNode {
                    cpe_match: vec![first, second],
                }],
            }],
        }
    }

    fn entry(start_incl: &str, end_excl: &str) -> NvdCpeMatch {
        NvdCpeMatch {
            vulnerable: true,
            criteria: "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*".to_string(),
            version_start_including: Some(start_incl.to_string()),
            version_start_excluding: None,
            version_end_excluding: Some(end_excl.to_string()),
            version_end_including: None,
        }
    }

    #[test]
    fn test_affects_component_unparseable_entry_mixed() {
        let comp = make_component("openssl", "3.0.8", None);
        // Another entry confirms the version: the unparseable one does not
        // downgrade it, in either order.
        let a = two_entries(entry("1.0.1", "2.4.x"), entry("3.0.0", "3.0.9"));
        let b = two_entries(entry("3.0.0", "3.0.9"), entry("1.0.1", "2.4.x"));
        assert_eq!(affects_component(&a, &comp), Applicability::Confirmed);
        assert_eq!(affects_component(&b, &comp), Applicability::Confirmed);
        // The other entry is out of range: still unconfirmed, not dropped.
        let c = two_entries(entry("1.0.1", "2.4.x"), entry("1.1.1", "1.1.1u"));
        assert_eq!(affects_component(&c, &comp), Applicability::Unconfirmed);
    }

    #[test]
    fn test_affects_component_exact_cpe_versions() {
        let comp = make_component("openssl", "1.0.1g", None);
        let same = openssl_cve("cpe:2.3:a:openssl:openssl:1.0.1g:*:*:*:*:*:*:*", None, None);
        assert_eq!(affects_component(&same, &comp), Applicability::Confirmed);
        let other = openssl_cve("cpe:2.3:a:openssl:openssl:1.0.1h:*:*:*:*:*:*:*", None, None);
        assert_eq!(affects_component(&other, &comp), Applicability::NotAffected);
        // "-" (not applicable) is not a version to compare against.
        let na = openssl_cve("cpe:2.3:a:openssl:openssl:-:*:*:*:*:*:*:*", None, None);
        assert_eq!(affects_component(&na, &comp), Applicability::NotAffected);
        let odd = openssl_cve("cpe:2.3:a:openssl:openssl:2.4.x:*:*:*:*:*:*:*", None, None);
        assert_eq!(affects_component(&odd, &comp), Applicability::Unconfirmed);
    }

    #[test]
    fn test_affects_component_semver_range() {
        let comp = make_component("mylib", "1.3.0", None);

        let cve = NvdCve {
            id: "CVE-2024-TEST".to_string(),
            vuln_status: None,
            descriptions: vec![],
            metrics: NvdMetrics::default(),
            configurations: vec![NvdConfiguration {
                nodes: vec![NvdNode {
                    cpe_match: vec![NvdCpeMatch {
                        vulnerable: true,
                        criteria: "cpe:2.3:a:mylib:mylib:*:*:*:*:*:*:*:*".to_string(),
                        version_start_including: Some("1.0.0".to_string()),
                        version_start_excluding: None,
                        version_end_excluding: Some("1.5.0".to_string()),
                        version_end_including: None,
                    }],
                }],
            }],
        };

        assert_eq!(affects_component(&cve, &comp), Applicability::Confirmed);
    }

    #[test]
    fn test_affects_component_outside_range() {
        let comp = make_component("mylib", "2.0.0", None);

        let cve = NvdCve {
            id: "CVE-2024-TEST".to_string(),
            vuln_status: None,
            descriptions: vec![],
            metrics: NvdMetrics::default(),
            configurations: vec![NvdConfiguration {
                nodes: vec![NvdNode {
                    cpe_match: vec![NvdCpeMatch {
                        vulnerable: true,
                        criteria: "cpe:2.3:a:mylib:mylib:*:*:*:*:*:*:*:*".to_string(),
                        version_start_including: Some("1.0.0".to_string()),
                        version_start_excluding: None,
                        version_end_excluding: Some("1.5.0".to_string()),
                        version_end_including: None,
                    }],
                }],
            }],
        };

        assert_eq!(affects_component(&cve, &comp), Applicability::NotAffected);
    }

    #[test]
    fn test_affects_component_no_configurations() {
        let comp = make_component("mylib", "1.0.0", None);

        let cve = NvdCve {
            id: "CVE-2024-TEST".to_string(),
            vuln_status: None,
            descriptions: vec![],
            metrics: NvdMetrics::default(),
            configurations: vec![],
        };

        // No configurations (NVD has not analysed it): kept, but flagged.
        // Regression (v0.3.1): these were reported as plain findings, e.g.
        // rethinkdb's bundled cJSON or U-Boot's lwIP wget against cjson/lwip.
        assert_eq!(affects_component(&cve, &comp), Applicability::Unconfirmed);
        assert!(convert_nvd_cve(&cve, &comp, true).unconfirmed);
        assert!(!convert_nvd_cve(&cve, &comp, false).unconfirmed);
    }

    #[test]
    fn test_build_range_string() {
        let cpe_match = NvdCpeMatch {
            vulnerable: true,
            criteria: String::new(),
            version_start_including: Some("1.0.0".to_string()),
            version_start_excluding: None,
            version_end_excluding: Some("2.0.0".to_string()),
            version_end_including: None,
        };
        assert_eq!(build_range_string(&cpe_match), ">=1.0.0, <2.0.0");
    }

    #[test]
    fn test_build_range_string_end_only() {
        let cpe_match = NvdCpeMatch {
            vulnerable: true,
            criteria: String::new(),
            version_start_including: None,
            version_start_excluding: None,
            version_end_excluding: Some("3.0.0".to_string()),
            version_end_including: None,
        };
        assert_eq!(build_range_string(&cpe_match), "<3.0.0");
    }

    // Regression (v0.3.3): `openssl.js` (an npm package) matched `openssl` by
    // prefix and, with a wildcard version, was reported as confirmed.
    #[test]
    fn test_loose_product_match_is_unconfirmed() {
        let comp = make_component("openssl", "3.0.8", None);
        let crit = "cpe:2.3:a:openssl.js_project:openssl.js:*:*:*:*:*:node.js:*:*";
        assert_eq!(cpe_matches_component(crit, &comp), CpeMatch::Loose);
        let cve = openssl_cve(crit, None, None);
        assert_eq!(affects_component(&cve, &comp), Applicability::Unconfirmed);
        // Also inside a version range: still only unconfirmed.
        let ranged = openssl_cve(
            "cpe:2.3:a:conda-forge:openssl-feedstock:*:*:*:*:*:*:*:*",
            Some("3.0.0"),
            Some("3.0.9"),
        );
        assert_eq!(
            affects_component(&ranged, &comp),
            Applicability::Unconfirmed
        );
        // Outside the range it is not reported at all.
        let outside = openssl_cve(crit, Some("4.0.0"), Some("4.0.1"));
        assert_eq!(
            affects_component(&outside, &comp),
            Applicability::NotAffected
        );
    }

    #[test]
    fn test_same_product_name() {
        assert!(same_product_name("openssl", "OpenSSL"));
        assert!(same_product_name("busybox_project", "busybox"));
        assert!(same_product_name("libxml-2", "libxml_2"));
        assert!(!same_product_name("openssl.js", "openssl"));
        assert!(!same_product_name("openssl-feedstock", "openssl"));
    }

    // An exact product match next to a loose one still confirms.
    #[test]
    fn test_exact_match_wins_over_loose() {
        let comp = make_component("openssl", "3.0.8", None);
        let mut loose = entry("3.0.0", "3.0.9");
        loose.criteria = "cpe:2.3:a:openssl.js_project:openssl.js:*:*:*:*:*:*:*:*".to_string();
        let cve = two_entries(loose, entry("3.0.0", "3.0.9"));
        assert_eq!(affects_component(&cve, &comp), Applicability::Confirmed);
    }

    // Regression (v0.3.3): the fix of the first range was reported, so 3.0.8
    // was told to upgrade to 1.0.2zq.
    #[test]
    fn test_fixed_version_is_from_the_containing_range() {
        let comp = make_component("openssl", "3.0.8", None);
        let cve = two_entries(entry("1.0.2", "1.0.2zq"), entry("3.0.0", "3.0.21"));
        let (affected, fixed) = extract_version_info(&cve, &comp);
        assert_eq!(fixed.as_deref(), Some("3.0.21"));
        assert_eq!(affected.ranges.len(), 2, "all ranges are still listed");

        let old = make_component("openssl", "1.0.2k", None);
        assert_eq!(
            extract_version_info(&cve, &old).1.as_deref(),
            Some("1.0.2zq")
        );
    }

    #[test]
    fn test_fixed_version_not_guessed_between_release_lines() {
        let cve = two_entries(entry("1.0.2", "1.0.2zq"), entry("3.0.0", "3.0.21"));
        // Version that cannot be compared: two candidates, name neither.
        let odd = make_component("openssl", "vendor-build-7", None);
        assert_eq!(extract_version_info(&cve, &odd).1, None);
        // A single range still names its fix.
        let one = openssl_cve(
            "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*",
            Some("3.0.0"),
            Some("3.0.21"),
        );
        assert_eq!(
            extract_version_info(&one, &odd).1.as_deref(),
            Some("3.0.21")
        );
    }

    #[test]
    fn test_rejected_records_are_detected() {
        let page: NvdResponse = serde_json::from_str(
            r#"{"totalResults":2,"vulnerabilities":[
                {"cve":{"id":"CVE-2006-7248","vulnStatus":"Rejected"}},
                {"cve":{"id":"CVE-2023-2650","vulnStatus":"Analyzed"}}]}"#,
        )
        .unwrap();
        let rejected: Vec<bool> = page
            .vulnerabilities
            .iter()
            .map(|w| is_rejected(&w.cve))
            .collect();
        assert_eq!(rejected, vec![true, false]);
        // Older responses without the field are kept.
        let none: NvdResponse = serde_json::from_str(
            r#"{"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-1"}}]}"#,
        )
        .unwrap();
        assert!(!is_rejected(&none.vulnerabilities[0].cve));
    }

    fn cpe_entry(
        criteria: &str,
        start_incl: Option<&str>,
        end_incl: Option<&str>,
        end_excl: Option<&str>,
    ) -> NvdCpeMatch {
        NvdCpeMatch {
            vulnerable: true,
            criteria: criteria.to_string(),
            version_start_including: start_incl.map(str::to_string),
            version_start_excluding: None,
            version_end_excluding: end_excl.map(str::to_string),
            version_end_including: end_incl.map(str::to_string),
        }
    }

    // Review of 0.3.4: names NVD extends with `_` are the same product and
    // must stay confirmed (a KEV CVE on them makes the CRA report FAIL).
    #[test]
    fn test_underscore_extended_names_stay_exact() {
        for (name, crit) in [
            (
                "confluence",
                "cpe:2.3:a:atlassian:confluence_server:*:*:*:*:*:*:*:*",
            ),
            ("linux", "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*"),
            (
                "dropbear",
                "cpe:2.3:a:dropbear_ssh_project:dropbear_ssh:*:*:*:*:*:*:*:*",
            ),
            ("nginx", "cpe:2.3:a:f5:nginx_open_source:*:*:*:*:*:*:*:*"),
        ] {
            let comp = make_component(name, "7.13.0", None);
            assert_eq!(
                cpe_matches_component(crit, &comp),
                CpeMatch::Exact,
                "{crit}"
            );
            let cve = openssl_cve(crit, Some("7.0.0"), Some("7.14.0"));
            assert_eq!(
                affects_component(&cve, &comp),
                Applicability::Confirmed,
                "{crit}"
            );
        }
    }

    #[test]
    fn test_language_package_cpe_is_loose() {
        let comp = make_component("openssl", "1.0.1f", None);
        let crit = "cpe:2.3:a:jahlives:openssl_encrypt:*:*:*:*:*:python:*:*";
        assert_eq!(cpe_matches_component(crit, &comp), CpeMatch::Loose);
        let cve = openssl_cve(crit, None, Some("1.4.9"));
        assert_eq!(affects_component(&cve, &comp), Applicability::Unconfirmed);
        // The same name as a language package is an exact match for a
        // component of that ecosystem (Issue #4: only then).
        let node = "cpe:2.3:a:openssl.js_project:openssl.js:*:*:*:*:*:node.js:*:*";
        let mut js = make_component("openssl.js", "1.0.0", None);
        assert_eq!(cpe_matches_component(node, &js), CpeMatch::Loose);
        js.purl = Some("pkg:npm/openssl.js@1.0.0".to_string());
        assert_eq!(cpe_matches_component(node, &js), CpeMatch::Exact);
    }

    // Review of 0.3.4: a range the version is known to be outside of must not
    // supply the fix (3.0.8 confirmed by `<=3.0.8`, other line `<1.0.2zq`).
    #[test]
    fn test_fixed_version_never_from_a_range_outside_the_version() {
        let comp = make_component("openssl", "3.0.8", None);
        let crit = "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*";
        let cve = two_entries(
            entry("1.0.2", "1.0.2zq"),
            cpe_entry(crit, Some("3.0.0"), Some("3.0.8"), None),
        );
        assert_eq!(affects_component(&cve, &comp), Applicability::Confirmed);
        assert_eq!(extract_version_info(&cve, &comp).1, None);
        // Confirmed by an exact CPE version, other line only.
        let pinned = two_entries(
            entry("1.0.2", "1.0.2zq"),
            cpe_entry(
                "cpe:2.3:a:openssl:openssl:3.0.8:*:*:*:*:*:*:*",
                None,
                None,
                None,
            ),
        );
        assert_eq!(affects_component(&pinned, &comp), Applicability::Confirmed);
        assert_eq!(extract_version_info(&pinned, &comp).1, None);
    }

    // Review of 0.3.4: another product's fix is not named for this product.
    #[test]
    fn test_fixed_version_not_taken_from_a_loose_match() {
        let comp = make_component("openssl", "3.0.8", None);
        let cve = two_entries(
            cpe_entry(
                "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*",
                Some("3.0.0"),
                Some("3.0.9"),
                None,
            ),
            cpe_entry(
                "cpe:2.3:a:openssl.js_project:openssl.js:*:*:*:*:*:node.js:*:*",
                None,
                None,
                Some("4.0.0"),
            ),
        );
        assert_eq!(affects_component(&cve, &comp), Applicability::Confirmed);
        assert_eq!(extract_version_info(&cve, &comp).1, None);
    }

    // A finding that only loosely matches (another product's CPE) names no
    // fix: the gem's 2.0.0 is not an OpenSSL release. The raw range stays.
    // A same-product finding that is unconfirmed for its version keeps the
    // fix of its single range.
    #[test]
    fn test_loose_only_finding_has_no_fixed_version() {
        let comp = generic("openssl", "1.0.1f");
        let gem = openssl_cve(
            "cpe:2.3:a:ruby-lang:openssl:*:*:*:*:*:ruby:*:*",
            None,
            Some("2.0.0"),
        );
        assert_eq!(affects_component(&gem, &comp), Applicability::Unconfirmed);
        let (affected, fixed) = extract_version_info(&gem, &comp);
        assert_eq!(fixed, None);
        assert_eq!(affected.ranges.len(), 1);
        assert_eq!(affected.ranges[0].fixed.as_deref(), Some("2.0.0"));
        assert!(affected.display.contains("2.0.0"));
        // `-` extension of the name (`openssl-feedstock`): also no fix.
        let feedstock = openssl_cve(
            "cpe:2.3:a:conda-forge:openssl-feedstock:*:*:*:*:*:*:*:*",
            Some("1.0.0"),
            Some("1.0.2"),
        );
        assert_eq!(
            affects_component(&feedstock, &comp),
            Applicability::Unconfirmed
        );
        assert_eq!(extract_version_info(&feedstock, &comp).1, None);
        // Same product, version not comparable: the single range's fix stays.
        let vendor_build = generic("openssl", "vendor-build-7");
        let exact = openssl_cve(
            "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*",
            Some("1.0.1"),
            Some("1.0.1g"),
        );
        assert_eq!(
            extract_version_info(&exact, &vendor_build).1.as_deref(),
            Some("1.0.1g")
        );
    }

    // Review of 0.3.4: an unparseable component version no longer confirms
    // a CVE whose only matching CPE is another product's.
    #[test]
    fn test_unparseable_version_with_only_loose_match_is_unconfirmed() {
        let comp = make_component("openssl", "vendor-build-7", None);
        let loose = openssl_cve(
            "cpe:2.3:a:openssl.js_project:openssl.js:*:*:*:*:*:node.js:*:*",
            None,
            None,
        );
        assert_eq!(affects_component(&loose, &comp), Applicability::Unconfirmed);
        let exact = openssl_cve("cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*", None, None);
        assert_eq!(affects_component(&exact, &comp), Applicability::Confirmed);
    }

    #[test]
    fn test_convert_page_skips_rejected_records() {
        let page: NvdResponse = serde_json::from_str(
            r#"{"totalResults":2,"vulnerabilities":[
                {"cve":{"id":"CVE-2006-7248","vulnStatus":"Rejected"}},
                {"cve":{"id":"CVE-2099-0001","vulnStatus":"Awaiting Analysis"}}]}"#,
        )
        .unwrap();
        let comp = make_component("openssl", "3.0.8", None);
        let ids: Vec<String> = convert_page(&page, &comp)
            .into_iter()
            .map(|v| v.cve_id)
            .collect();
        assert_eq!(ids, vec!["CVE-2099-0001".to_string()]);
    }

    // -- Issue #4 --------------------------------------------------------
    // Configurations copied from the NVD records (2026-12-19), trimmed to the
    // entries that matter; other products' entries are kept where present.

    fn nvd_page(json: &str) -> NvdResponse {
        serde_json::from_str(json).expect("fixture parses")
    }

    fn generic(name: &str, version: &str) -> Component {
        let mut c = make_component(name, version, None);
        c.purl = Some(format!("pkg:generic/{name}@{version}"));
        c
    }

    fn findings(page: &NvdResponse, comp: &Component) -> Vec<(String, bool, Option<String>)> {
        convert_page(page, comp)
            .into_iter()
            .map(|v| (v.cve_id, v.unconfirmed, v.fixed_version))
            .collect()
    }

    const RUBY_GEM_CVES: &str = r#"{"totalResults":3,"vulnerabilities":[
      {"cve":{"id":"CVE-2016-7798","vulnStatus":"Modified","configurations":[
        {"nodes":[{"operator":"OR","negate":false,"cpeMatch":[
          {"vulnerable":true,"criteria":"cpe:2.3:a:ruby-lang:openssl:*:*:*:*:*:ruby:*:*","versionEndExcluding":"2.0.0"}]}]},
        {"nodes":[{"operator":"OR","negate":false,"cpeMatch":[
          {"vulnerable":true,"criteria":"cpe:2.3:o:debian:debian_linux:8.0:*:*:*:*:*:*:*"}]}]}]}},
      {"cve":{"id":"CVE-2018-16395","vulnStatus":"Modified","configurations":[
        {"nodes":[{"operator":"OR","negate":false,"cpeMatch":[
          {"vulnerable":true,"criteria":"cpe:2.3:a:ruby-lang:openssl:*:*:*:*:*:ruby:*:*","versionEndExcluding":"2.1.2"},
          {"vulnerable":true,"criteria":"cpe:2.3:a:ruby-lang:ruby:*:*:*:*:*:*:*:*","versionStartIncluding":"2.5.0","versionEndIncluding":"2.5.1"}]}]}]}},
      {"cve":{"id":"CVE-2026-27820","vulnStatus":"Analyzed","configurations":[
        {"nodes":[{"operator":"OR","negate":false,"cpeMatch":[
          {"vulnerable":true,"criteria":"cpe:2.3:a:ruby-lang:zlib:*:*:*:*:*:ruby:*:*","versionEndExcluding":"3.0.1"},
          {"vulnerable":true,"criteria":"cpe:2.3:a:ruby-lang:zlib:*:*:*:*:*:ruby:*:*","versionStartIncluding":"3.1.0","versionEndExcluding":"3.1.2"}]}]}]}}]}"#;

    // Issue #4: Ruby gems named `openssl` / `zlib` were confirmed on the C
    // libraries because the product name was checked before the language.
    #[test]
    fn test_language_package_of_the_same_name_is_unconfirmed() {
        let page = nvd_page(RUBY_GEM_CVES);
        let openssl = generic("openssl", "1.0.1f");
        assert_eq!(
            findings(&page, &openssl),
            vec![
                ("CVE-2016-7798".to_string(), true, None),
                ("CVE-2018-16395".to_string(), true, None),
            ]
        );
        let zlib = generic("zlib", "1.2.11");
        assert_eq!(
            findings(&page, &zlib),
            vec![("CVE-2026-27820".to_string(), true, None)]
        );
        // Without a PURL the ecosystem is not known: also unconfirmed.
        let bare = make_component("openssl", "1.0.1f", None);
        assert!(findings(&page, &bare).iter().all(|f| f.1));
        // The gem itself is still confirmed.
        let mut gem = make_component("openssl", "2.1.1", None);
        gem.purl = Some("pkg:gem/openssl@2.1.1".to_string());
        assert_eq!(
            findings(&page, &gem),
            vec![(
                "CVE-2018-16395".to_string(),
                false,
                Some("2.1.2".to_string())
            )]
        );
    }

    #[test]
    fn test_in_cpe_ecosystem() {
        let mut c = make_component("lodash", "4.17.20", None);
        let node = "cpe:2.3:a:lodash:lodash:*:*:*:*:*:node.js:*:*";
        assert!(!in_cpe_ecosystem(node, &c));
        c.purl = Some("pkg:npm/lodash@4.17.20".to_string());
        assert!(in_cpe_ecosystem(node, &c));
        assert_eq!(cpe_matches_component(node, &c), CpeMatch::Exact);
        assert!(!in_cpe_ecosystem(
            "cpe:2.3:a:lodash:lodash:*:*:*:*:*:python:*:*",
            &c
        ));
        assert!(!in_cpe_ecosystem(
            "cpe:2.3:a:lodash:lodash:*:*:*:*:*:*:*:*",
            &c
        ));
    }

    const CLOUDFLARE_ZLIB: &str = r#"{"totalResults":1,"vulnerabilities":[
      {"cve":{"id":"CVE-2023-6992","vulnStatus":"Modified","configurations":[
        {"nodes":[{"operator":"OR","negate":false,"cpeMatch":[
          {"vulnerable":true,"criteria":"cpe:2.3:a:cloudflare:zlib:*:*:*:*:*:*:*:*","versionEndExcluding":"2023-11-16"}]}]}]}}]}"#;

    // Issue #4: `<2023-11-16` was read as `<2023.0.0-11-16`, confirming
    // Cloudflare's zlib fork on zlib 1.2.11 and naming a date as the fix.
    #[test]
    fn test_date_bound_is_not_comparable() {
        let page = nvd_page(CLOUDFLARE_ZLIB);
        let zlib = generic("zlib", "1.2.11");
        assert_eq!(
            findings(&page, &zlib),
            vec![("CVE-2023-6992".to_string(), true, None)]
        );
        // A date in the CPE's version field is not a version either.
        let pinned = openssl_cve(
            "cpe:2.3:a:cloudflare:zlib:2023-11-16:*:*:*:*:*:*:*",
            None,
            None,
        );
        assert_eq!(
            affects_component(&pinned, &zlib),
            Applicability::Unconfirmed
        );
    }

    // The fourth part of a version was ignored: 5.2.4.2 was read as 5.2.4, the
    // same as a 5.2.4.3 boundary, and the CVE was dropped without a warning.
    #[test]
    fn test_four_part_versions_are_compared() {
        let rails = |v: &str| {
            make_component(
                "rails",
                v,
                Some(&format!("cpe:2.3:a:rubyonrails:rails:{v}:*:*:*:*:*:*:*")),
            )
        };
        const RAILS: &str = "cpe:2.3:a:rubyonrails:rails:*:*:*:*:*:*:*:*";
        let cve = openssl_cve(RAILS, None, Some("5.2.4.3"));
        for v in ["5.2.4", "5.2.4.2"] {
            assert_eq!(
                affects_component(&cve, &rails(v)),
                Applicability::Confirmed,
                "{v}"
            );
            assert_eq!(
                extract_version_info(&cve, &rails(v)).1.as_deref(),
                Some("5.2.4.3")
            );
        }
        for v in ["5.2.4.3", "5.2.4.10", "5.2.5"] {
            assert_eq!(
                affects_component(&cve, &rails(v)),
                Applicability::NotAffected,
                "{v}"
            );
        }
    }

    // `<=5.2.4`, or 5.2.4 in the CPE itself, may stand for 5.2.4 alone or for
    // all of 5.2.4.x: unconfirmed on 5.2.4.2, not dropped.
    #[test]
    fn test_four_part_version_of_a_listed_release_is_unconfirmed() {
        let mut upto = openssl_cve(
            "cpe:2.3:a:rubyonrails:rails:*:*:*:*:*:*:*:*",
            Some("5.0.0"),
            None,
        );
        upto.configurations[0].nodes[0].cpe_match[0].version_end_including =
            Some("5.2.4".to_string());
        let pinned = openssl_cve(
            "cpe:2.3:a:rubyonrails:rails:5.2.4:*:*:*:*:*:*:*",
            None,
            None,
        );
        for cve in [upto, pinned] {
            for (v, want) in [
                ("5.2.4", Applicability::Confirmed),
                ("5.2.4.2", Applicability::Unconfirmed),
                // Alpine and Debian package revisions.
                ("5.2.4.2-r0", Applicability::Unconfirmed),
                ("5.2.4.2-1", Applicability::Unconfirmed),
                ("5.2.5.1", Applicability::NotAffected),
            ] {
                assert_eq!(
                    affects_component(&cve, &make_component("rails", v, None)),
                    want,
                    "{v}"
                );
            }
        }
    }

    // A fourth part with a suffix is compared by its number; one without a
    // number is unconfirmed where NVD names a fourth part of the same release.
    #[test]
    fn test_fourth_part_with_a_suffix() {
        const RAILS: &str = "cpe:2.3:a:rubyonrails:rails:*:*:*:*:*:*:*:*";
        let from = openssl_cve(RAILS, Some("5.2.4.1"), Some("5.3"));
        let until = openssl_cve(RAILS, None, Some("5.2.4.3"));
        let pinned = openssl_cve(
            "cpe:2.3:a:rubyonrails:rails:5.2.4.2:*:*:*:*:*:*:*",
            None,
            None,
        );
        use Applicability::{Confirmed, NotAffected, Unconfirmed};
        for (v, want) in [
            ("5.2.4.2+dfsg", [Confirmed, Confirmed, Confirmed]),
            ("5.2.4.2p1", [Confirmed, Confirmed, Confirmed]),
            ("5.2.4.3+dfsg", [Confirmed, NotAffected, NotAffected]),
            ("5.2.4.Final", [Unconfirmed, Unconfirmed, Unconfirmed]),
            // Does not fit in a u64.
            (
                "5.2.4.99999999999999999999999",
                [Unconfirmed, Unconfirmed, Unconfirmed],
            ),
            ("5.2.3.Final", [NotAffected, Confirmed, NotAffected]),
            ("5.2.5.Final", [Confirmed, NotAffected, NotAffected]),
        ] {
            let c = make_component("rails", v, None);
            let got = [&from, &until, &pinned].map(|cve| affects_component(cve, &c));
            assert_eq!(got, want, "{v}");
        }
    }

    // `1.2.3-r0` was read as a pre-release of 1.2.3, so a CVE from 1.2.3 on, or
    // for 1.2.3 only, was dropped, and one fixed in 1.2.3 was reported.
    #[test]
    fn test_package_revisions() {
        use Applicability::{Confirmed, NotAffected, Unconfirmed};
        const CPE: &str = "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*";
        let from = openssl_cve(CPE, Some("1.2.3"), Some("1.3.0"));
        let pinned = openssl_cve("cpe:2.3:a:openssl:openssl:1.2.3:*:*:*:*:*:*:*", None, None);
        let fixed = openssl_cve(CPE, None, Some("1.2.3"));
        let revision = [Confirmed, Confirmed, NotAffected];
        let pre = [NotAffected, NotAffected, Confirmed];
        for (v, purl, want) in [
            ("1.2.3-r0", None, revision),
            ("1.2.3-r0", Some("pkg:apk/alpine/openssl"), revision),
            ("1.2.3-1", Some("pkg:deb/debian/openssl"), revision),
            ("1.2.3-1+deb11u1", Some("pkg:deb/debian/openssl"), revision),
            ("1.2.3-150.el8", Some("pkg:rpm/redhat/openssl"), revision),
            // Pre-releases, by the word or by the ecosystem.
            ("1.2.3-rc1", None, pre),
            ("1.2.3-rc1-1", Some("pkg:deb/debian/openssl"), pre),
            ("1.2.3-1", Some("pkg:npm/openssl"), pre),
            // RPM packages of a pre-release, and words further back.
            (
                "1.2.3-0.1.rc1.el8",
                Some("pkg:rpm/fedora/openssl"),
                [Unconfirmed; 3],
            ),
            (
                "1.2.3-0.3.20210101",
                Some("pkg:rpm/fedora/openssl"),
                [Unconfirmed; 3],
            ),
            (
                "1.2.3.rc1-1",
                Some("pkg:deb/debian/openssl"),
                [Unconfirmed; 3],
            ),
            ("1.2.3-0.1", Some("pkg:deb/debian/openssl"), revision),
            ("1.2.3-0ubuntu1", Some("pkg:deb/ubuntu/openssl"), revision),
            // Language ecosystems where a suffix can be a later version.
            ("1.2.3-1", Some("pkg:pypi/openssl"), [Unconfirmed; 3]),
            ("1.2.3-p1", Some("pkg:composer/a/openssl"), [Unconfirmed; 3]),
            ("1.2.3-60", Some("pkg:cran/openssl"), [Unconfirmed; 3]),
            (
                "1.2.3-x86_64-linux",
                Some("pkg:gem/openssl"),
                [Unconfirmed; 3],
            ),
            // Not known which: reported either way.
            ("1.2.3-b132", None, [Unconfirmed; 3]),
            ("1.2.3-1", None, [Unconfirmed; 3]),
            ("1.2.3-1", Some("pkg:generic/openssl"), [Unconfirmed; 3]),
            (
                "1.2.3-5-gabc1234",
                Some("pkg:github/openssl/openssl"),
                [Unconfirmed; 3],
            ),
            // The readings agree away from the boundary.
            ("1.2.4-1", None, [Confirmed, NotAffected, NotAffected]),
            ("1.2.2-1", None, [NotAffected, NotAffected, Confirmed]),
        ] {
            let mut c = make_component("openssl", v, None);
            c.purl = purl.map(str::to_string);
            let got = [&from, &pinned, &fixed].map(|cve| affects_component(cve, &c));
            assert_eq!(got, want, "{v} {purl:?}");
        }
    }

    // Firmware versions with a build number on both sides.
    #[test]
    fn test_revision_on_the_boundary_is_compared() {
        let cve = openssl_cve(
            "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*",
            None,
            Some("6.2.3-25426"),
        );
        for (v, want) in [
            ("6.2.3-25420", Applicability::Confirmed),
            ("6.2.3-25426", Applicability::NotAffected),
            ("6.2.3-30000", Applicability::NotAffected),
            // The build number is missing in the SBOM.
            ("6.2.3", Applicability::Unconfirmed),
            ("6.2.4", Applicability::NotAffected),
        ] {
            let c = make_component("openssl", v, None);
            assert_eq!(affects_component(&cve, &c), want, "{v}");
        }
        let c = make_component("openssl", "6.2.3-25420", None);
        assert_eq!(
            extract_version_info(&cve, &c).1.as_deref(),
            Some("6.2.3-25426")
        );
    }

    #[test]
    fn test_epoch_is_not_part_of_the_version() {
        use Applicability::{Confirmed, NotAffected, Unconfirmed};
        const CPE: &str = "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*";
        let cve = openssl_cve(CPE, Some("3.0.0"), Some("3.0.8"));
        let four = openssl_cve(CPE, None, Some("1.2.3.4"));
        for (cve, v, purl, want) in [
            (
                &cve,
                "1:3.0.7-5.el9",
                Some("pkg:rpm/centos/openssl"),
                Confirmed,
            ),
            (
                &cve,
                "1:3.0.8-1.el9",
                Some("pkg:rpm/centos/openssl"),
                NotAffected,
            ),
            (
                &cve,
                "1:1.1.1k-9.el8",
                Some("pkg:rpm/centos/openssl"),
                NotAffected,
            ),
            (
                &cve,
                "0:3.0.8-1",
                Some("pkg:deb/debian/openssl"),
                NotAffected,
            ),
            (&cve, "12:3.0.7", None, Confirmed),
            (&cve, "1:3.0.8", None, NotAffected),
            // As without the epoch: a pre-release of the fix, not certain.
            (
                &cve,
                "1:3.0.8-0.1.rc1.el9",
                Some("pkg:rpm/centos/openssl"),
                Unconfirmed,
            ),
            (
                &four,
                "1:1.2.3.3-1",
                Some("pkg:deb/debian/openssl"),
                Confirmed,
            ),
            (
                &four,
                "1:1.2.3.4-1",
                Some("pkg:deb/debian/openssl"),
                NotAffected,
            ),
            (
                &four,
                "1:1.2.3.dfsg-1",
                Some("pkg:deb/debian/openssl"),
                Unconfirmed,
            ),
            // Not an epoch, or nothing after it: cannot be read, so it is
            // reported, as before.
            (&cve, "a:3.0.8", None, Confirmed),
            (&cve, ":3.0.8", None, Confirmed),
            (&cve, "1:", None, Confirmed),
        ] {
            let mut c = make_component("openssl", v, None);
            c.purl = purl.map(str::to_string);
            assert_eq!(affects_component(cve, &c), want, "{v}");
        }
        // The fixed version is found as well.
        let c = make_component("openssl", "1:3.0.7-5.el9", None);
        assert_eq!(extract_version_info(&cve, &c).1.as_deref(), Some("3.0.8"));
    }

    // ImageMagick 7.1.1-43 is 7.1.1.43 in Debian. CVE-2025-43965 is
    // `<7.1.1-44`: 43 must not be read as later than 7.1.1.
    #[test]
    fn test_build_number_written_as_a_fourth_part() {
        use Applicability::{Confirmed, NotAffected, Unconfirmed};
        const CPE: &str = "cpe:2.3:a:imagemagick:imagemagick:*:*:*:*:*:*:*:*";
        let before = openssl_cve(CPE, None, Some("7.1.1-44"));
        let from = openssl_cve(CPE, Some("7.1.1-44"), Some("7.1.2"));
        let rc = openssl_cve(CPE, None, Some("7.1.1-rc1"));
        let only = openssl_cve(
            "cpe:2.3:a:imagemagick:imagemagick:7.1.1-43:*:*:*:*:*:*:*",
            None,
            None,
        );
        for (cve, v, want) in [
            (&before, "8:7.1.1.43+dfsg1-1", Unconfirmed),
            (&before, "7.1.1.43+dfsg1-1", Unconfirmed),
            (&from, "8:7.1.1.43+dfsg1-1", Unconfirmed),
            (&only, "8:7.1.1.43+dfsg1-1", Unconfirmed),
            (&before, "8:7.1.0.62+dfsg1-1", Confirmed),
            (&before, "8:7.1.2.1+dfsg1-1", NotAffected),
            (&only, "8:7.1.2.1+dfsg1-1", NotAffected),
            // `-rc1` is not a build number.
            (&rc, "8:7.1.1.43+dfsg1-1", NotAffected),
        ] {
            for purl in [Some("pkg:deb/debian/imagemagick"), None] {
                let mut c = make_component("imagemagick", v, None);
                c.purl = purl.map(str::to_string);
                assert_eq!(affects_component(cve, &c), want, "{v} {purl:?}");
            }
        }
    }

    // A four-part version with the pre-release word before the `-`.
    #[test]
    fn test_prerelease_word_before_the_revision() {
        let cve = openssl_cve(
            "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*",
            None,
            Some("1.2.3.4"),
        );
        for (v, purl) in [
            ("1.2.3.4~rc1-1", "pkg:deb/debian/openssl"),
            ("1.2.3.4_rc1-r0", "pkg:apk/alpine/openssl"),
        ] {
            let mut c = make_component("openssl", v, None);
            c.purl = Some(purl.to_string());
            assert_eq!(
                affects_component(&cve, &c),
                Applicability::Unconfirmed,
                "{v}"
            );
        }
    }

    // As a pre-release 1.2.3-1 is fixed in 1.2.3, as a revision in 1.3.0: no
    // guess.
    #[test]
    fn test_no_fixed_version_when_the_readings_disagree() {
        const CPE: &str = "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*";
        let mut cve = openssl_cve(CPE, None, Some("1.2.3"));
        let next = openssl_cve(CPE, Some("1.2.3"), Some("1.3.0"));
        cve.configurations.extend(next.configurations);
        let fix = |purl: Option<&str>| {
            let mut c = make_component("openssl", "1.2.3-1", None);
            c.purl = purl.map(str::to_string);
            extract_version_info(&cve, &c).1
        };
        assert_eq!(fix(None), None);
        assert_eq!(
            fix(Some("pkg:deb/debian/openssl")).as_deref(),
            Some("1.3.0")
        );
        assert_eq!(fix(Some("pkg:npm/openssl")).as_deref(), Some("1.2.3"));
    }

    const OPENSSL_BASE_RELEASES: &str = r#"{"totalResults":1,"vulnerabilities":[
      {"cve":{"id":"CVE-2023-3446","vulnStatus":"Modified","configurations":[
        {"nodes":[{"operator":"OR","negate":false,"cpeMatch":[
          {"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:1.0.2:-:*:*:*:*:*:*"},
          {"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:1.1.1:-:*:*:*:*:*:*"},
          {"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:3.0.0:-:*:*:*:*:*:*"},
          {"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:3.1.0:-:*:*:*:*:*:*"},
          {"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:3.1.1:-:*:*:*:*:*:*"}]}]},
        {"operator":"AND","nodes":[
          {"operator":"OR","negate":false,"cpeMatch":[
            {"vulnerable":true,"criteria":"cpe:2.3:o:siemens:simatic_s7-1500_tm_mfp_firmware:*:*:*:*:*:*:*:*","versionEndExcluding":"1.1.1"}]},
          {"operator":"OR","negate":false,"cpeMatch":[
            {"vulnerable":false,"criteria":"cpe:2.3:h:siemens:simatic_s7-1500_tm_mfp:-:*:*:*:*:*:*:*"}]}]}]}}]}"#;

    // Issue #4: NVD lists CVE-2023-3446 as `1.1.1:-` (the base release),
    // which dropped it on 1.1.1k. A letter release of a listed base release is
    // reported as unconfirmed; the base release itself stays confirmed.
    #[test]
    fn test_letter_release_of_a_base_release_cpe_is_unconfirmed() {
        let page = nvd_page(OPENSSL_BASE_RELEASES);
        let k = generic("openssl", "1.1.1k");
        assert_eq!(
            findings(&page, &k),
            vec![("CVE-2023-3446".to_string(), true, None)]
        );
        let base = generic("openssl", "1.1.1");
        assert_eq!(
            findings(&page, &base),
            vec![("CVE-2023-3446".to_string(), false, None)]
        );
        // Not a listed base release: not reported. NVD lists only base
        // releases here, so other point releases it should cover (3.0.8)
        // cannot be matched (a known limit of the NVD data).
        for v in ["3.0.8", "1.1.0l", "3.2.0"] {
            assert!(findings(&page, &generic("openssl", v)).is_empty(), "{v}");
        }
        // Update "*" is not the base-release form: unchanged (not affected).
        let any_update = openssl_cve("cpe:2.3:a:openssl:openssl:1.1.1:*:*:*:*:*:*:*", None, None);
        assert_eq!(
            affects_component(&any_update, &k),
            Applicability::NotAffected
        );
    }

    // PR #3: an empty name or CPE selected every CVE in NVD.
    #[test]
    fn test_cpe_version_not_applicable() {
        for (cpe, na) in [
            ("cpe:/a:openssl:openssl:-", true),
            ("cpe:/o:v:firmware:-:sp1", true),
            ("cpe:2.3:a:openssl:openssl:-:*:*:*:*:*:*:*", true),
            ("cpe:2.3:a:openssl:openssl:\\-:*:*:*:*:*:*:*", true),
            ("cpe:2.3:a:openssl:openssl:1\\:-:*:*:*:*:*:*:*", true),
            ("cpe:2.3:h:v:device:-:*:*:*:*:*:*:*", true),
            ("cpe:/h:v:device:-", true),
            ("cpe:2.3:h:v:device:1.0:*:*:*:*:*:*:*", false),
            ("cpe:2.3:a:v:p:1.33.1-r0:*:*:*:*:*:*:*", false),
            ("cpe:/a:openssl:openssl:3.0.7", false),
            ("cpe:2.3:a:openssl:openssl:3.0.7:-:*:*:*:*:*:*", false),
            ("cpe:/a:openssl:openssl", false),
            ("", false),
        ] {
            let c = make_component("openssl", "3.0.7", Some(cpe));
            assert_eq!(cpe_version_is_na(&c), na, "{cpe}");
        }
        assert!(!cpe_version_is_na(&make_component(
            "openssl", "3.0.7", None
        )));
    }

    #[tokio::test]
    async fn test_component_without_name_is_a_gap() {
        for (name, cpe) in [("", None), ("  ", None), ("", Some("")), ("", Some(" "))] {
            let c = make_component(name, "1.0.0", cpe);
            let (vulns, gaps) = query_batch(&[&c]).await.unwrap();
            assert!(vulns.is_empty());
            assert_eq!(gaps.len(), 1);
            assert_eq!(gaps[0].reason, "no name in SBOM; not queried");
        }
        // A blank CPE is no CPE; a CPE is enough without a name.
        assert_eq!(
            lookups_for(&make_component("zlib", "1.0", Some(""))),
            lookups_for(&make_component("zlib", "1.0", None))
        );
        let cpe = "cpe:2.3:a:zlib:zlib:1.0:*:*:*:*:*:*:*";
        assert_eq!(
            lookups_for(&make_component("", "1.0", Some(cpe)))[0],
            Lookup::Query {
                label: "CPE",
                param: ("cpeName", cpe.to_string())
            }
        );
    }

    #[test]
    fn test_cpe22_component() {
        let c = make_component("libssl", "3.0.7", Some("cpe:/a:openssl:openssl:3.0.7"));
        let m = |criteria: &str| cpe_matches_component(criteria, &c);
        assert_eq!(
            m("cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*"),
            CpeMatch::Exact
        );
        assert_eq!(m("cpe:2.3:a:openssl:fips:*:*:*:*:*:*:*:*"), CpeMatch::None);
        assert_eq!(m("cpe:2.3:a:other:openssl:*:*:*:*:*:*:*:*"), CpeMatch::None);
        // Not readable: sent as it is, which NVD rejects (a scan gap), whether
        // or not the component's version has the epoch.
        for cpe in [
            "cpe:/a:openssl:openssl:1:3.0.7-5.el9",
            "cpe:/a:openssl:openssl:1\\:3.0.7",
            "cpe:/a:openssl:openssl:3.0.*",
        ] {
            for version in ["3.0.7-5.el9", "1:3.0.7-5.el9"] {
                let c = make_component("openssl", version, Some(cpe));
                assert_eq!(cpe_names_for(cpe, &c), [("CPE", cpe.to_string())]);
            }
        }
    }

    #[test]
    fn test_lookups_for_component() {
        let with_cpe = make_component(
            "openssl",
            "1.0.1f",
            Some("cpe:2.3:a:openssl:openssl:1.0.1f:*:*:*:*:*:*:*"),
        );
        assert_eq!(
            lookups_for(&with_cpe),
            vec![Lookup::Query {
                label: "CPE",
                param: (
                    "cpeName",
                    "cpe:2.3:a:openssl:openssl:1.0.1f:*:*:*:*:*:*:*".to_string()
                ),
            }]
        );
        // Without the epoch and the package revision of the CPE's version.
        let versions = |v: &str, purl: Option<&str>| -> Vec<String> {
            let mut c = make_component(
                "openssl",
                "3.0.7",
                Some(&format!("cpe:2.3:a:openssl:openssl:{v}:*:*:*:*:*:*:*")),
            );
            c.purl = purl.map(str::to_string);
            lookups_for(&c)
                .into_iter()
                .map(|l| match l {
                    Lookup::Query {
                        param: ("cpeName", name),
                        ..
                    } => name
                        .strip_prefix("cpe:2.3:a:openssl:openssl:")
                        .and_then(|n| n.strip_suffix(":*:*:*:*:*:*:*"))
                        .unwrap()
                        .to_string(),
                    other => panic!("{other:?}"),
                })
                .collect()
        };
        let rpm = Some("pkg:rpm/centos/openssl");
        let deb = Some("pkg:deb/debian/openssl");
        let cases: [(&str, Option<&str>, &[&str]); 18] = [
            ("1\\:3.0.7-5.el9", rpm, &["3.0.7"]),
            ("1\\:3.0.7\\-5.el9", rpm, &["3.0.7"]),
            ("3.0.7-5.el9", rpm, &["3.0.7"]),
            ("3.0.7-r0", None, &["3.0.7"]),
            ("1\\:3.0.7", None, &["3.0.7"]),
            ("1\\:9.2p1-2", deb, &["9.2p1"]),
            ("1\\:1.2.13\\+dfsg-1", deb, &["1.2.13\\+dfsg"]),
            // A revision or a pre-release: both.
            ("3.0.7-1", None, &["3.0.7-1", "3.0.7"]),
            ("1\\:3.0.7-1", None, &["3.0.7-1", "3.0.7"]),
            ("3.0.7-0.1.rc1.el9", rpm, &["3.0.7-0.1.rc1.el9", "3.0.7"]),
            // No version: the component's.
            ("*", rpm, &["3.0.7"]),
            // As given.
            ("3.0.7", rpm, &["3.0.7"]),
            ("3.0.7-rc1", rpm, &["3.0.7-rc1"]),
            ("3.0.7-1", Some("pkg:npm/openssl"), &["3.0.7-1"]),
            ("2023-11-16", None, &["2023-11-16"]),
            ("-", rpm, &["-"]),
            ("1\\:", rpm, &["1\\:"]),
            ("a\\:3.0.7", None, &["a\\:3.0.7"]),
        ];
        for (v, purl, want) in cases {
            assert_eq!(versions(v, purl), want, "{v} {purl:?}");
        }
        // Only the version changes. CPE 2.2 is rewritten. One that cannot be
        // read is sent as it is (NVD rejects it: a scan gap), and so is one
        // with too few fields.
        for (cpe, want) in [
            (
                "cpe:2.3:a:v\\:x:p:1\\:2.0-3:u1:*:*:*:node.js:*:*",
                "cpe:2.3:a:v\\:x:p:2.0:u1:*:*:*:node.js:*:*",
            ),
            (
                "cpe:/a:openssl:openssl:1%3a3.0.7-5.el9",
                "cpe:2.3:a:openssl:openssl:3.0.7:*:*:*:*:*:*:*",
            ),
            (
                "cpe:/o:linux:linux_kernel:6.1:rc2",
                "cpe:2.3:o:linux:linux_kernel:6.1:rc2:*:*:*:*:*:*",
            ),
            ("cpe:/a:openssl", "cpe:/a:openssl"),
            ("cpe:2.3:a:openssl", "cpe:2.3:a:openssl"),
        ] {
            let mut c = make_component("p", "2.0", Some(cpe));
            c.purl = rpm.map(str::to_string);
            let got = lookups_for(&c);
            assert_eq!(got.len(), 1, "{cpe}");
            let Lookup::Query { param, .. } = &got[0];
            assert_eq!(param, &("cpeName", want.to_string()));
        }

        let bare = make_component("OpenSSL", "1.1.1k", None);
        assert_eq!(
            lookups_for(&bare),
            vec![
                Lookup::Query {
                    label: "keyword search",
                    param: ("keywordSearch", "OpenSSL".to_string()),
                },
                Lookup::Query {
                    label: "CPE search",
                    param: (
                        "virtualMatchString",
                        "cpe:2.3:a:openssl:openssl".to_string()
                    ),
                },
            ]
        );
        // A name a CPE cannot hold gets the keyword search only.
        assert_eq!(
            lookups_for(&make_component("zlib-ü", "1.0", None)),
            vec![Lookup::Query {
                label: "keyword search",
                param: ("keywordSearch", "zlib-ü".to_string()),
            }]
        );
    }

    #[test]
    fn test_cpe_name_part_escaping() {
        assert_eq!(cpe_name_part("zlib").as_deref(), Some("zlib"));
        assert_eq!(cpe_name_part("Foo Bar").as_deref(), Some("foo_bar"));
        assert_eq!(
            cpe_name_part("libxml2-utils_x.y").as_deref(),
            Some("libxml2-utils_x.y")
        );
        assert_eq!(cpe_name_part("libstdc++").as_deref(), Some(r"libstdc\+\+"));
        // Wildcards and the field separator stay literal.
        assert_eq!(cpe_name_part("a:b*c?").as_deref(), Some(r"a\:b\*c\?"));
        assert_eq!(cpe_name_part(r"a\b/c").as_deref(), Some(r"a\\b\/c"));
        assert_eq!(cpe_name_part(""), None);
        assert_eq!(cpe_name_part("zlib-ü"), None);
        assert_eq!(cpe_name_part("a\u{7}b"), None);
    }

    // Trimmed keyword search ("openssl") and CPE search
    // (`cpe:2.3:a:openssl:openssl`) results. On 2026-12-19 the keyword search
    // returned 728 CVEs without CVE-2024-9143; the CPE search returned 330
    // with it, 19 of them not in the keyword result.
    const KEYWORD_PAGE: &str = r#"{"totalResults":2,"vulnerabilities":[
      {"cve":{"id":"CVE-2014-0160","vulnStatus":"Analyzed","configurations":[
        {"nodes":[{"operator":"OR","negate":false,"cpeMatch":[
          {"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*","versionStartIncluding":"1.0.1","versionEndExcluding":"1.0.1g"}]}]}]}},
      {"cve":{"id":"CVE-2016-7798","vulnStatus":"Modified","configurations":[
        {"nodes":[{"operator":"OR","negate":false,"cpeMatch":[
          {"vulnerable":true,"criteria":"cpe:2.3:a:ruby-lang:openssl:*:*:*:*:*:ruby:*:*","versionEndExcluding":"2.0.0"}]}]}]}}]}"#;

    const CPE_SEARCH_PAGE: &str = r#"{"totalResults":2,"vulnerabilities":[
      {"cve":{"id":"CVE-2014-0160","vulnStatus":"Analyzed","configurations":[
        {"nodes":[{"operator":"OR","negate":false,"cpeMatch":[
          {"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*","versionStartIncluding":"1.0.1","versionEndExcluding":"1.0.1g"}]}]}]}},
      {"cve":{"id":"CVE-2024-9143","vulnStatus":"Analyzed","configurations":[
        {"nodes":[{"operator":"OR","negate":false,"cpeMatch":[
          {"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*","versionStartIncluding":"1.0.2","versionEndExcluding":"1.0.2zl"},
          {"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*","versionStartIncluding":"1.1.1","versionEndExcluding":"1.1.1zb"}]}]}]}}]}"#;

    // Issue #4: both lookups go through the same version check, and their
    // findings are merged by CVE ID.
    #[test]
    fn test_merge_lookups_dedups_by_cve_id() {
        let comp = generic("openssl", "1.0.1f");
        let kw = convert_page(&nvd_page(KEYWORD_PAGE), &comp);
        let cpe = convert_page(&nvd_page(CPE_SEARCH_PAGE), &comp);
        // 1.0.1f is outside the CVE-2024-9143 ranges: dropped by the check.
        assert_eq!(cpe.len(), 1);
        let (merged, gap) = merge_lookups(vec![
            ("keyword search", kw, None),
            ("CPE search", cpe, None),
        ]);
        assert_eq!(gap, None);
        let ids: Vec<&str> = merged.iter().map(|v| v.cve_id.as_str()).collect();
        assert_eq!(ids, ["CVE-2014-0160", "CVE-2016-7798"]);

        let k = generic("openssl", "1.1.1k");
        let cpe = convert_page(&nvd_page(CPE_SEARCH_PAGE), &k);
        let (merged, _) = merge_lookups(vec![
            ("keyword search", vec![], None),
            ("CPE search", cpe, None),
        ]);
        let found: Vec<(&str, bool, Option<&str>)> = merged
            .iter()
            .map(|v| (v.cve_id.as_str(), v.unconfirmed, v.fixed_version.as_deref()))
            .collect();
        assert_eq!(found, [("CVE-2024-9143", false, Some("1.1.1zb"))]);
    }

    // Issue #4: a failed lookup is a gap even when the other one found CVEs;
    // what was found is still reported.
    #[test]
    fn test_merge_lookups_reports_any_failure() {
        let comp = generic("openssl", "1.0.1f");
        let kw = convert_page(&nvd_page(KEYWORD_PAGE), &comp);
        let (merged, gap) = merge_lookups(vec![
            ("keyword search", kw, None),
            ("CPE search", vec![], Some("could not connect".to_string())),
        ]);
        assert_eq!(merged.len(), 2);
        assert_eq!(gap.as_deref(), Some("CPE search: could not connect"));
        let (_, gap) = merge_lookups(vec![
            ("keyword search", vec![], Some("HTTP 503".to_string())),
            ("CPE search", vec![], Some("HTTP 503".to_string())),
        ]);
        assert_eq!(
            gap.as_deref(),
            Some("keyword search: HTTP 503; CPE search: HTTP 503")
        );
        // A single lookup (CPE given) keeps the old, unprefixed message.
        let (_, gap) = merge_lookups(vec![("CPE", vec![], Some("HTTP 404".to_string()))]);
        assert_eq!(gap.as_deref(), Some("HTTP 404"));
    }

    const OPENSSL_307: &str = "cpe:2.3:a:openssl:openssl:3.0.7:*:*:*:*:*:*:*";

    fn with_cpes(version: &str, cpes: &[&str]) -> Component {
        let mut c = make_component("somelib", version, cpes.first().copied());
        c.other_cpes = cpes.iter().skip(1).map(|c| c.to_string()).collect();
        c
    }

    // Only the first CPE was looked up: a wrong first guess gave 0 findings
    // and no warning.
    #[test]
    fn test_every_cpe_is_looked_up_once() {
        let guess = "cpe:2.3:a:libssl:libssl:3.0.7:*:*:*:*:*:*:*";
        let c = with_cpes(
            "3.0.7",
            &[guess, OPENSSL_307, "cpe:/a:openssl:openssl:3.0.7", " "],
        );
        let (names, more) = cpe_lookup_names(&c);
        assert!(!more);
        let names: Vec<_> = names.into_iter().map(|(_, n)| n).collect();
        assert_eq!(names, [guess, OPENSSL_307]);
        assert_eq!(lookups_for(&c).len(), 2);
        assert!(cpe_gap_reasons(&c).is_empty());
        // The filter accepts NVD entries for any of them, and no others.
        let nvd = |product: &str| format!("cpe:2.3:a:{product}:*:*:*:*:*:*:*:*");
        assert_eq!(
            cpe_matches_component(&nvd("openssl:openssl"), &c),
            CpeMatch::Exact
        );
        assert_eq!(cpe_matches_component(&nvd("zlib:zlib"), &c), CpeMatch::None);
        // A CPE that is only in `other_cpes` counts too.
        let mut c = with_cpes("3.0.7", &[" ", OPENSSL_307]);
        assert_eq!(cpes_of(&c).collect::<Vec<_>>(), [OPENSSL_307]);
        c.cpe = None;
        assert_eq!(cpes_of(&c).collect::<Vec<_>>(), [OPENSSL_307]);
    }

    #[test]
    fn test_too_many_cpes_are_a_gap() {
        let cpes = |n: usize| -> Vec<String> {
            (0..n)
                .map(|i| format!("cpe:2.3:a:v{i}:p:3.0.7:*:*:*:*:*:*:*"))
                .collect()
        };
        for (n, gap) in [(MAX_CPE_NAMES, false), (MAX_CPE_NAMES + 1, true)] {
            let cpes = cpes(n);
            let refs: Vec<&str> = cpes.iter().map(String::as_str).collect();
            let c = with_cpes("3.0.7", &refs);
            assert_eq!(lookups_for(&c).len(), MAX_CPE_NAMES);
            assert_eq!(!cpe_gap_reasons(&c).is_empty(), gap, "{n} CPEs");
        }
        // The same names as CPE 2.3 and 2.2 are looked up once, so they are
        // not over the limit.
        let mut cpes = cpes(6);
        cpes.extend((0..6).map(|i| format!("cpe:/a:v{i}:p:3.0.7")));
        let refs: Vec<&str> = cpes.iter().map(String::as_str).collect();
        let c = with_cpes("3.0.7", &refs);
        assert_eq!(lookups_for(&c).len(), 6);
        assert!(cpe_gap_reasons(&c).is_empty());
    }

    // `v3.0.7` in a CPE got no CVEs and no warning.
    #[test]
    fn test_cpe_version_with_v_is_looked_up_both_ways() {
        let names = |cpe: &str| -> Vec<String> {
            cpe_lookup_names(&with_cpes("v3.0.7", &[cpe]))
                .0
                .into_iter()
                .map(|(_, n)| n)
                .collect()
        };
        let v = "cpe:2.3:a:openssl:openssl:v3.0.7:*:*:*:*:*:*:*";
        assert_eq!(names(v), [v, OPENSSL_307]);
        assert_eq!(names(OPENSSL_307), [OPENSSL_307]);
        let word = "cpe:2.3:a:openssl:openssl:vista:*:*:*:*:*:*:*";
        assert_eq!(names(word), [word]);
        assert!(cpe_gap_reasons(&with_cpes("3.0.7", &[v])).is_empty());
    }

    // NVD selects by the CPE's version and the result is filtered by the
    // component's: with two releases almost nothing is left.
    #[test]
    fn test_cpe_for_another_version_is_a_gap() {
        let cpe = |v: &str| format!("cpe:2.3:a:openssl:openssl:{v}:*:*:*:*:*:*:*");
        for (component, cpe_version, gap) in [
            ("1.0", "3.0.7", true),
            ("3.0.8", "3.0.7", true),
            ("5.2.4.2", "5.2.4", true),
            ("3.0.7", "3.0.7", false),
            ("v3.0.7", "3.0.7", false),
            ("2.4", "2.4.0", false),
            ("1:3.0.7-5.el9", "3.0.7", false),
            ("3.0.7", "1\\:3.0.7-5.el9", false),
            // CVE-2021-3450 affects 1.1.1h to 1.1.1j, Heartbleed <1.0.1g.
            ("1.1.1i", "1.1.1f", true),
            ("1.0.1f", "1.0.1g", true),
            ("1.1.1i", "1.1.1", true),
            ("1.1.1", "1.1.1i", true),
            ("1.1.1i", "1.1.1i", false),
            ("1.1.1i", "1.1.1I", false),
            ("3.0.7", "1\\:v3.0.7-5.el9", false),
            // Not comparable, or reported in another way.
            ("custom", "3.0.7", false),
            ("3.0.7", "custom", false),
            // Versions that SemVer cannot read.
            ("8.9p1", "9.8p1", true),
            ("8.9p1", "9.8", true),
            ("9.2", "8.0p1", true),
            ("8.9p1", "8.9p1", false),
            ("1:8.9p1-3ubuntu0.1", "8.9p1", false),
            ("8.9_p1-r0", "8.9p1", false),
            ("1.36.1_git20230801-r0", "1.36.1", false),
            ("1.2_3", "1.23", true),
            ("1.2.13+dfsg-1", "1.2.11", true),
            ("1.2.13+dfsg-1", "1.2.13", false),
            ("3.0.7", "*", false),
        ] {
            let c = with_cpes(component, &[&cpe(cpe_version)]);
            assert_eq!(
                cpe_version_differs(&c),
                gap,
                "{component} with CPE version {cpe_version}"
            );
            assert_eq!(!cpe_gap_reasons(&c).is_empty(), gap);
        }
    }

    #[test]
    fn test_letter_in_the_update_field_of_a_cpe() {
        for (update, gap) in [("i", true), ("f", true), ("*", true), ("sp1", true)] {
            let c = with_cpes(
                "1.1.1i",
                &[&format!(
                    "cpe:2.3:a:openssl:openssl:1.1.1:{update}:*:*:*:*:*:*"
                )],
            );
            assert_eq!(cpe_version_differs(&c), gap, "update {update}");
        }
        // OpenSSH: CVE-2024-6387 was lost for 8.9p1 with a CPE for 9.8:p1.
        for (version, update, gap) in [("8.9", "p1", false), ("9.8", "p1", true)] {
            let c = with_cpes(
                "8.9p1",
                &[&format!(
                    "cpe:2.3:a:openbsd:openssh:{version}:{update}:*:*:*:*:*:*"
                )],
            );
            assert_eq!(cpe_version_differs(&c), gap, "{version}:{update}");
        }
        // One of several CPEs for another version is enough.
        let old = "cpe:2.3:a:openssl:openssl:3.0.1:*:*:*:*:*:*:*";
        assert!(cpe_version_differs(&with_cpes(
            "3.0.7",
            &[OPENSSL_307, old]
        )));
    }

    // NVD answers HTTP 404 for a CPE name without a version.
    #[test]
    fn test_cpe_without_a_version_gets_the_components() {
        let any = "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*";
        let names = |version: &str, cpe: &str| -> Vec<String> {
            let (names, _) = cpe_lookup_names(&with_cpes(version, &[cpe]));
            names.into_iter().map(|(_, n)| n).collect()
        };
        assert_eq!(names("3.0.7", any), [OPENSSL_307]);
        assert_eq!(names("1:3.0.7", any), [OPENSSL_307]);
        assert_eq!(names("3.0.7", "cpe:/a:openssl:openssl"), [OPENSSL_307]);
        // Hardware is listed without a version: not made up, so NVD rejects it.
        for cpe in ["cpe:2.3:h:v:dev:*:*:*:*:*:*:*:*", "cpe:/h:v:dev"] {
            assert_eq!(names("1.0", cpe), ["cpe:2.3:h:v:dev:*:*:*:*:*:*:*:*"]);
        }
        // Nothing to compare with: sent as given, which NVD rejects (a gap).
        for version in ["custom", "*", "2023-11-16"] {
            assert_eq!(names(version, any), [any], "{version}");
        }
    }
}
