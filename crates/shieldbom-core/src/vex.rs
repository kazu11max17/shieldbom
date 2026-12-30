//! OpenVEX 0.2 documents (`scan --vex`).
//!
//! Specification: <https://github.com/openvex/spec/blob/main/OPENVEX-SPEC.md>
//!
//! A statement that wrongly applies hides a real vulnerability, so every doubt
//! leaves the finding in place: a statement that sets a finding aside has to
//! name exactly its vulnerability ID and its versioned PURL, while one that
//! keeps it (`affected`, `under_investigation`) is matched loosely. A finding
//! that is set aside stays in the report with the statement behind it.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt;
use std::path::Path;
use std::str::FromStr;

use anyhow::{anyhow, bail, Context, Result};
use chrono::{DateTime, Utc};
use packageurl::PackageUrl;
use serde::{Deserialize, Serialize};

use crate::models::{Component, VulnMatch};
use crate::vuln::osv::purl_has_version;

/// Maximum allowed file size: 50 MB, as for an SBOM.
const MAX_FILE_SIZE: u64 = 50 * 1024 * 1024;

const CONTEXT: &str = "https://openvex.dev/ns/v0.2.0";

/// The impact status of a VEX statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VexStatus {
    NotAffected,
    Affected,
    Fixed,
    UnderInvestigation,
}

impl VexStatus {
    /// Whether a finding with this status is set aside.
    fn sets_aside(self) -> bool {
        matches!(self, Self::NotAffected | Self::Fixed)
    }
}

impl fmt::Display for VexStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotAffected => "not_affected",
            Self::Affected => "affected",
            Self::Fixed => "fixed",
            Self::UnderInvestigation => "under_investigation",
        })
    }
}

/// Why a `not_affected` product is not affected. The labels are fixed by VEX.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VexJustification {
    ComponentNotPresent,
    VulnerableCodeNotPresent,
    VulnerableCodeNotInExecutePath,
    VulnerableCodeCannotBeControlledByAdversary,
    InlineMitigationsAlreadyExist,
}

impl fmt::Display for VexJustification {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ComponentNotPresent => "component_not_present",
            Self::VulnerableCodeNotPresent => "vulnerable_code_not_present",
            Self::VulnerableCodeNotInExecutePath => "vulnerable_code_not_in_execute_path",
            Self::VulnerableCodeCannotBeControlledByAdversary => {
                "vulnerable_code_cannot_be_controlled_by_adversary"
            }
            Self::InlineMitigationsAlreadyExist => "inline_mitigations_already_exist",
        })
    }
}

/// A finding that a VEX statement says does not apply (`not_affected`) or no
/// longer applies (`fixed`), with that statement.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct VexFinding {
    pub vulnerability: VulnMatch,
    pub status: VexStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub justification: Option<VexJustification>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub impact_statement: Option<String>,
    /// Author of the VEX document, as the document gives it (not verified).
    pub author: String,
    /// `@id` of the VEX document.
    pub document: String,
    /// When the statement was made.
    pub timestamp: DateTime<Utc>,
}

/// A valid OpenVEX document.
#[derive(Debug, Clone)]
pub struct VexDocument {
    id: String,
    author: String,
    statements: Vec<Statement>,
}

#[derive(Debug, Clone)]
struct Statement {
    /// The name of the vulnerability and its aliases.
    ids: HashSet<String>,
    /// PURLs of the products a statement can set findings aside for.
    exact: HashSet<String>,
    /// Products a statement can keep findings for.
    loose: Vec<LooseProduct>,
    status: VexStatus,
    justification: Option<VexJustification>,
    impact_statement: Option<String>,
    timestamp: DateTime<Utc>,
    /// Later of `timestamp` and `last_updated`.
    updated: DateTime<Utc>,
}

/// The part of a PURL after `pkg:`, which may be in upper case.
fn after_scheme(purl: &str) -> Option<&str> {
    let (scheme, rest) = purl.split_once(':')?;
    scheme.eq_ignore_ascii_case("pkg").then_some(rest)
}

/// A package without qualifiers, and its version if the PURL has one (`*` is
/// not one).
#[derive(Debug, Clone, PartialEq)]
struct LooseProduct {
    package: String,
    version: Option<String>,
}

impl LooseProduct {
    fn of(purl: &str) -> Option<Self> {
        let purl = format!("pkg:{}", after_scheme(purl.trim())?);
        let purl = PackageUrl::from_str(&purl).ok()?;
        let package = format!(
            "{}/{}/{}",
            purl.ty(),
            purl.namespace().unwrap_or(""),
            purl.name()
        );
        Some(Self {
            package: package.to_lowercase().replace('_', "-"),
            version: purl
                .version()
                .filter(|v| !v.is_empty() && *v != "*")
                .map(str::to_lowercase),
        })
    }
}

/// Result of [`apply`].
#[derive(Debug, Default)]
#[non_exhaustive]
pub struct VexOutcome {
    /// Findings that stay.
    pub vulnerabilities: Vec<VulnMatch>,
    /// Findings set aside by a statement.
    pub set_aside: Vec<VexFinding>,
    /// Number of statements in all documents.
    pub statements: usize,
    /// Statements that name no finding of this scan.
    pub unmatched: usize,
    /// Statements that keep findings but give no PURL (only a CPE, for
    /// example), so they could not be compared with any finding.
    pub keeping_without_purl: usize,
}

// The fields of the JSON that are used. Others are ignored.

#[derive(Deserialize)]
struct RawDocument {
    #[serde(rename = "@id")]
    id: String,
    author: String,
    version: u64,
    timestamp: String,
    statements: Vec<RawStatement>,
}

#[derive(Deserialize)]
struct RawStatement {
    vulnerability: RawVulnerability,
    timestamp: Option<String>,
    last_updated: Option<String>,
    #[serde(default)]
    products: Vec<RawProduct>,
    status: VexStatus,
    justification: Option<VexJustification>,
    impact_statement: Option<String>,
}

#[derive(Deserialize)]
struct RawVulnerability {
    name: String,
    #[serde(default)]
    aliases: Vec<String>,
}

#[derive(Deserialize)]
struct RawProduct {
    #[serde(rename = "@id")]
    id: Option<String>,
    identifiers: Option<RawIdentifiers>,
    #[serde(default)]
    subcomponents: Vec<RawProduct>,
}

#[derive(Deserialize)]
struct RawIdentifiers {
    purl: Option<String>,
}

impl RawProduct {
    fn purls(&self) -> impl Iterator<Item = &str> {
        self.identifiers
            .iter()
            .filter_map(|i| i.purl.as_deref())
            .chain(self.id.as_deref())
            .map(str::trim)
            .filter(|p| after_scheme(p).is_some())
    }

    /// The PURL that a statement can set findings aside for. It needs a
    /// version, to say which release the statement is about. A statement
    /// limited to subcomponents says nothing about the rest of the product.
    fn exact_purl(&self) -> Option<&str> {
        self.purls()
            .next()
            .filter(|p| purl_has_version(p) && self.subcomponents.is_empty())
    }

    /// Everything a statement that keeps a finding may be about.
    fn loose_products(&self) -> impl Iterator<Item = LooseProduct> + '_ {
        std::iter::once(self)
            .chain(&self.subcomponents)
            .flat_map(Self::purls)
            .filter_map(LooseProduct::of)
    }
}

/// Reads an OpenVEX 0.2 document. A document that is not valid is an error,
/// not an empty one.
pub fn load(path: &Path) -> Result<VexDocument> {
    let shown = path.display();
    let size = std::fs::metadata(path)
        .with_context(|| format!("Failed to read VEX file {shown}"))?
        .len();
    if size > MAX_FILE_SIZE {
        bail!("VEX file {shown} is too large: {size} bytes (max 50 MB)");
    }
    let content = std::fs::read_to_string(path)
        .with_context(|| format!("Failed to read VEX file {shown}"))?;
    // The file comes from someone else: no control characters from it on the
    // terminal.
    parse(&content).map_err(|e| {
        let reason = crate::report::single_line(&format!("{e:#}"));
        anyhow!("VEX file {shown} cannot be used: {reason}")
    })
}

/// Parses an OpenVEX 0.2 document.
pub fn parse(content: &str) -> Result<VexDocument> {
    let content = content.trim_start_matches('\u{feff}');
    let json: serde_json::Value = serde_json::from_str(content).context("Not valid JSON")?;
    match json.get("@context").and_then(|c| c.as_str()) {
        Some(CONTEXT) => {}
        Some(other) => bail!("Only OpenVEX 0.2.0 is supported (\"@context\" is {other:?})"),
        None => {
            bail!("Not an OpenVEX document (no \"@context\"). CSAF and CycloneDX VEX are not supported")
        }
    }
    let raw: RawDocument = serde_json::from_value(json).context("Not a valid OpenVEX document")?;
    if raw.id.trim().is_empty() || raw.author.trim().is_empty() || raw.version == 0 {
        bail!("Not a valid OpenVEX document: \"@id\", \"author\" and \"version\" are required");
    }
    let issued = parse_timestamp(&raw.timestamp)?;
    if raw.statements.is_empty() {
        bail!("The document has no statements");
    }
    let statements = raw
        .statements
        .into_iter()
        .enumerate()
        .map(|(i, s)| {
            parse_statement(s, issued).with_context(|| format!("Statement {} is not valid", i + 1))
        })
        .collect::<Result<_>>()?;
    Ok(VexDocument {
        id: raw.id,
        author: raw.author,
        statements,
    })
}

fn parse_timestamp(timestamp: &str) -> Result<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(timestamp.trim())
        .map(|t| t.with_timezone(&Utc))
        .with_context(|| format!("Not a valid timestamp: {timestamp:?}"))
}

fn parse_statement(raw: RawStatement, issued: DateTime<Utc>) -> Result<Statement> {
    if raw.vulnerability.name.trim().is_empty() {
        bail!("the vulnerability has no name");
    }
    if raw.products.is_empty() {
        bail!("it names no products");
    }
    // Which package this is about is not known, so the statement could not keep
    // a finding that it is meant to keep.
    if let Some(purl) = raw
        .products
        .iter()
        .flat_map(|p| std::iter::once(p).chain(&p.subcomponents))
        .flat_map(RawProduct::purls)
        .find(|p| LooseProduct::of(p).is_none())
    {
        bail!("{purl:?} is not a valid PURL");
    }
    let impact_statement = raw.impact_statement.filter(|s| !s.trim().is_empty());
    if raw.status == VexStatus::NotAffected
        && raw.justification.is_none()
        && impact_statement.is_none()
    {
        bail!("not_affected needs a justification or an impact_statement");
    }
    let timestamp = match &raw.timestamp {
        Some(t) => parse_timestamp(t)?,
        None => issued,
    };
    let updated = match &raw.last_updated {
        Some(t) => parse_timestamp(t)?.max(timestamp),
        None => timestamp,
    };
    Ok(Statement {
        ids: std::iter::once(raw.vulnerability.name)
            .chain(raw.vulnerability.aliases)
            .map(|id| id.trim().to_string())
            .filter(|id| !id.is_empty())
            .collect(),
        exact: raw
            .products
            .iter()
            .filter_map(|p| p.exact_purl().map(str::to_string))
            .collect(),
        loose: raw
            .products
            .iter()
            .flat_map(RawProduct::loose_products)
            .collect(),
        status: raw.status,
        justification: raw.justification,
        impact_statement,
        timestamp,
        updated,
    })
}

/// Sets aside the findings that the documents mark `not_affected` or `fixed`.
/// The latest statement about a vulnerability and a product counts, across
/// all documents; at the same time, one that keeps the finding wins.
pub fn apply(
    documents: &[VexDocument],
    components: &[Component],
    vulnerabilities: Vec<VulnMatch>,
) -> VexOutcome {
    if documents.is_empty() {
        return VexOutcome {
            vulnerabilities,
            ..Default::default()
        };
    }
    let index = Index::new(documents);
    // A finding gives only the name and the version of its component, and two
    // components can share those.
    let mut purls_of: HashMap<(&str, &str), BTreeSet<&str>> = HashMap::new();
    for c in components {
        purls_of
            .entry((&c.name, &c.version))
            .or_default()
            .insert(c.purl.as_deref().unwrap_or("").trim());
    }

    let now = Utc::now();
    let mut matched = Matched::default();
    let mut kept = Vec::new();
    let mut set_aside = Vec::new();
    for finding in vulnerabilities {
        let key = (
            finding.component_name.as_str(),
            finding.component_version.as_str(),
        );
        // Every component the finding may be about has to be covered.
        let mut verdict = None;
        for (n, purl) in purls_of.get(&key).into_iter().flatten().enumerate() {
            let this = index.deciding_statement(&finding.cve_id, purl, now, &mut matched);
            verdict = if n == 0 { this } else { verdict.and(this) };
        }
        match verdict {
            Some(i) => {
                let (document, statement) = index.statements[i];
                set_aside.push(VexFinding {
                    vulnerability: finding,
                    status: statement.status,
                    justification: statement.justification,
                    impact_statement: statement.impact_statement.clone(),
                    author: document.author.clone(),
                    document: document.id.clone(),
                    timestamp: statement.timestamp,
                });
            }
            None => kept.push(finding),
        }
    }
    VexOutcome {
        vulnerabilities: kept,
        set_aside,
        statements: index.statements.len(),
        unmatched: index.statements.len() - matched.statements.len(),
        keeping_without_purl: index
            .statements
            .iter()
            .filter(|(_, s)| !s.status.sets_aside() && s.loose.is_empty())
            .count(),
    }
}

/// The statements by vulnerability and product. IDs that statements give as
/// names of the same vulnerability (`CVE-…` and `GHSA-…`) are one group.
struct Index<'a> {
    statements: Vec<(&'a VexDocument, &'a Statement)>,
    /// Group of each ID, in lower case.
    group_of: HashMap<String, usize>,
    /// Statements that set findings aside, by exact ID and by exact PURL.
    by_id: HashMap<&'a str, Vec<usize>>,
    by_purl: HashMap<&'a str, Vec<usize>>,
    /// Statements that keep findings, by group and package, then by version.
    /// A PURL without a version is about every version.
    keeping: HashMap<(usize, &'a str), HashMap<Option<&'a str>, Keeping>>,
}

/// The statements that keep findings of one version of a package.
struct Keeping {
    number: usize,
    latest: DateTime<Utc>,
    statements: Vec<usize>,
}

/// The statements that name a finding of the scan.
#[derive(Default)]
struct Matched {
    statements: HashSet<usize>,
    /// Numbers of the [`Keeping`] entries already added to `statements`.
    keeping: HashSet<usize>,
}

impl<'a> Index<'a> {
    fn new(documents: &'a [VexDocument]) -> Self {
        let statements: Vec<_> = documents
            .iter()
            .flat_map(|d| d.statements.iter().map(move |s| (d, s)))
            .collect();

        // Union-find: every ID starts as its own group, and each statement
        // joins the groups of its IDs.
        fn root(parents: &mut [usize], mut i: usize) -> usize {
            while parents[i] != i {
                parents[i] = parents[parents[i]];
                i = parents[i];
            }
            i
        }
        let mut parents: Vec<usize> = Vec::new();
        let mut group_of: HashMap<String, usize> = HashMap::new();
        let mut first_id = Vec::with_capacity(statements.len());
        for (_, statement) in &statements {
            let mut first = None;
            for id in &statement.ids {
                let node = *group_of.entry(id.to_lowercase()).or_insert_with(|| {
                    parents.push(parents.len());
                    parents.len() - 1
                });
                let node = root(&mut parents, node);
                let joined = root(&mut parents, *first.get_or_insert(node));
                parents[node] = joined;
            }
            first_id.push(first);
        }
        for node in group_of.values_mut() {
            *node = root(&mut parents, *node);
        }

        let mut by_id: HashMap<&str, Vec<usize>> = HashMap::new();
        let mut by_purl: HashMap<&str, Vec<usize>> = HashMap::new();
        let mut keeping: HashMap<_, HashMap<_, Keeping>> = HashMap::new();
        let mut entries = 0;
        for (i, (_, statement)) in statements.iter().enumerate() {
            if statement.status.sets_aside() {
                for id in &statement.ids {
                    by_id.entry(id).or_default().push(i);
                }
                for purl in &statement.exact {
                    by_purl.entry(purl).or_default().push(i);
                }
                continue;
            }
            let Some(first) = first_id[i] else { continue };
            let group = root(&mut parents, first);
            for product in &statement.loose {
                let entry = keeping
                    .entry((group, product.package.as_str()))
                    .or_default()
                    .entry(product.version.as_deref())
                    .or_insert_with(|| {
                        entries += 1;
                        Keeping {
                            number: entries,
                            latest: statement.updated,
                            statements: Vec::new(),
                        }
                    });
                entry.latest = entry.latest.max(statement.updated);
                entry.statements.push(i);
            }
        }
        Self {
            statements,
            group_of,
            by_id,
            by_purl,
            keeping,
        }
    }

    /// The statement that sets the finding `id` in the component `purl`
    /// aside, if one does. Adds the statements about the finding to `matched`.
    fn deciding_statement(
        &self,
        id: &str,
        purl: &str,
        now: DateTime<Utc>,
        matched: &mut Matched,
    ) -> Option<usize> {
        let component = LooseProduct::of(purl)?;
        let mut kept_at = None;
        if let Some(&group) = self.group_of.get(&id.to_lowercase()) {
            let versions = self.keeping.get(&(group, component.package.as_str()));
            // A component without a version has no exact match below, so only
            // entries that can overrule one are looked at.
            for version in [None, component.version.as_deref()] {
                let Some(entry) = versions.and_then(|v| v.get(&version)) else {
                    continue;
                };
                kept_at = kept_at.max(Some(entry.latest));
                if matched.keeping.insert(entry.number) {
                    matched.statements.extend(&entry.statements);
                }
            }
        }

        let same_id = self.by_id.get(id)?;
        let same_purl = self.by_purl.get(purl)?;
        let candidates = if same_id.len() < same_purl.len() {
            same_id
        } else {
            same_purl
        };
        let mut latest: Option<usize> = None;
        for &i in candidates {
            let statement = self.statements[i].1;
            // One dated in the future would override every correction.
            if statement.timestamp > now
                || !statement.exact.contains(purl)
                || !statement.ids.contains(id)
            {
                continue;
            }
            matched.statements.insert(i);
            if latest.is_none_or(|l| self.statements[l].1.timestamp < statement.timestamp) {
                latest = Some(i);
            }
        }
        latest.filter(|&i| Some(self.statements[i].1.timestamp) > kept_at)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::models::{AffectedVersions, Severity, SourceFormat, VulnSource};
    use serde_json::{json, Value};

    const LODASH: &str = "pkg:npm/lodash@4.17.20";
    const CVE: &str = "CVE-2021-23337";

    pub(crate) fn component(name: &str, version: &str, purl: Option<&str>) -> Component {
        Component {
            name: name.to_string(),
            version: version.to_string(),
            supplier: None,
            cpe: None,
            other_cpes: Vec::new(),
            purl: purl.map(str::to_string),
            licenses: vec!["MIT".to_string()],
            hashes: vec![],
            source_format: SourceFormat::CycloneDx15Json,
        }
    }

    pub(crate) fn finding(name: &str, version: &str, id: &str) -> VulnMatch {
        VulnMatch {
            component_name: name.to_string(),
            component_version: version.to_string(),
            cve_id: id.to_string(),
            severity: Severity::High,
            cvss_score: None,
            source: VulnSource::Osv,
            affected_versions: AffectedVersions::default(),
            fixed_version: None,
            description: String::new(),
            in_kev: false,
            kev_due_date: None,
            unconfirmed: false,
        }
    }

    pub(crate) fn document(statements: Value) -> String {
        json!({
            "@context": "https://openvex.dev/ns/v0.2.0",
            "@id": "https://openvex.dev/docs/example/vex-1",
            "author": "Example Author",
            "timestamp": "2026-01-01T00:00:00Z",
            "version": 1,
            "statements": statements,
        })
        .to_string()
    }

    fn statement(id: &str, purl: &str, status: &str) -> Value {
        json!({
            "vulnerability": {"name": id},
            "products": [{"@id": purl}],
            "status": status,
            "justification": "vulnerable_code_not_present",
        })
    }

    fn at(mut statement: Value, timestamp: &str) -> Value {
        statement["timestamp"] = json!(timestamp);
        statement
    }

    /// Whether the lodash finding is set aside by the documents.
    fn sets_aside(documents: &[Value]) -> bool {
        let documents: Vec<_> = documents
            .iter()
            .map(|d| parse(&document(d.clone())).unwrap())
            .collect();
        let out = apply(
            &documents,
            &[component("lodash", "4.17.20", Some(LODASH))],
            vec![finding("lodash", "4.17.20", CVE)],
        );
        assert_eq!(out.vulnerabilities.len() + out.set_aside.len(), 1);
        out.set_aside.len() == 1
    }

    #[test]
    fn test_only_not_affected_and_fixed_set_aside() {
        for (status, want) in [
            ("not_affected", true),
            ("fixed", true),
            ("affected", false),
            ("under_investigation", false),
        ] {
            assert_eq!(
                sets_aside(&[json!([statement(CVE, LODASH, status)])]),
                want,
                "{status}"
            );
        }
    }

    #[test]
    fn test_id_and_purl_must_be_the_same() {
        for (id, purl) in [
            ("CVE-2021-2333", LODASH),
            ("CVE-2021-233370", LODASH),
            (CVE, "pkg:npm/lodash"),
            (CVE, "pkg:npm/lodash@"),
            (CVE, "pkg:npm/lodash@4.17.2"),
            (CVE, "pkg:npm/lodash@4.17.21"),
            (CVE, "pkg:npm/lodash@4.17.20?arch=x86"),
            (CVE, "pkg:npm/lodash-es@4.17.20"),
            (CVE, "pkg:generic/lodash@4.17.20"),
            (CVE, "lodash@4.17.20"),
            (CVE, "https://example.com/lodash"),
        ] {
            assert!(
                !sets_aside(&[json!([statement(id, purl, "not_affected")])]),
                "{id} {purl}"
            );
        }
    }

    #[test]
    fn test_product_identifiers_and_aliases() {
        let with = |vulnerability: Value, product: Value| {
            sets_aside(&[json!([{
                "vulnerability": vulnerability,
                "products": [product],
                "status": "not_affected",
                "impact_statement": "not built in",
            }])])
        };
        let name = json!({"name": CVE});
        let ghsa = json!({"name": "GHSA-35jh-r3h4-6jhm", "aliases": [CVE]});
        assert!(with(ghsa, json!({"@id": LODASH})));
        let purl = json!({"@id": "https://example.com/p", "identifiers": {"purl": LODASH}});
        assert!(with(name.clone(), purl));
        // `identifiers` says what the product is; they must not disagree.
        let other = json!({"@id": LODASH, "identifiers": {"purl": "pkg:npm/other@1.0.0"}});
        assert!(!with(name.clone(), other));
        // A statement about a product is not one about its subcomponents:
        // whether the SBOM describes that product is not known.
        let sub = json!({"@id": "pkg:generic/firmware@1.0", "subcomponents": [{"@id": LODASH}]});
        assert!(!with(name.clone(), sub));
        let limited = json!({"@id": LODASH, "subcomponents": [{"@id": "pkg:npm/x@1"}]});
        assert!(!with(name.clone(), limited));
        let cpe =
            json!({"identifiers": {"cpe23": "cpe:2.3:a:lodash:lodash:4.17.20:*:*:*:*:*:*:*"}});
        assert!(!with(name, cpe));
    }

    #[test]
    fn test_latest_statement_counts() {
        let not_affected = |t| at(statement(CVE, LODASH, "not_affected"), t);
        let affected = |t| at(statement(CVE, LODASH, "affected"), t);
        let (old, new) = ("2026-02-01T00:00:00Z", "2026-03-01T00:00:00Z");
        for (first, second, want) in [
            (affected(old), not_affected(new), true),
            (not_affected(old), affected(new), false),
            // At the same time (also in another time zone): keep the finding.
            (not_affected(old), affected(old), false),
            (
                not_affected(old),
                affected("2026-02-01T09:00:00+09:00"),
                false,
            ),
        ] {
            // In one document or two, in any order.
            for documents in [
                vec![json!([first, second])],
                vec![json!([second, first])],
                vec![json!([first]), json!([second])],
                vec![json!([second]), json!([first])],
            ] {
                assert_eq!(sets_aside(&documents), want, "{documents:?}");
            }
        }
        // Without its own timestamp a statement has the document's (January).
        let inherited = statement(CVE, LODASH, "under_investigation");
        assert!(sets_aside(&[json!([inherited, not_affected(old)])]));
    }

    // "affected" under another name of the same vulnerability is newer.
    #[test]
    fn test_later_statement_by_alias_keeps_the_finding() {
        let ghsa = "GHSA-35jh-r3h4-6jhm";
        let mut old = at(
            statement(CVE, LODASH, "not_affected"),
            "2026-02-01T00:00:00Z",
        );
        old["vulnerability"]["aliases"] = json!([ghsa]);
        let new = at(statement(ghsa, LODASH, "affected"), "2026-03-01T00:00:00Z");
        assert!(sets_aside(&[json!([old])]));
        assert!(!sets_aside(&[json!([old, new])]));
        assert!(!sets_aside(&[json!([new, old])]));
        // A link through a third statement.
        let mut link = statement("OSV-1", LODASH, "under_investigation");
        link["vulnerability"]["aliases"] = json!([CVE, ghsa]);
        let old = at(
            statement(CVE, LODASH, "not_affected"),
            "2026-02-01T00:00:00Z",
        );
        assert!(sets_aside(&[json!([old, link])]));
        assert!(!sets_aside(&[json!([old, link, new])]));
    }

    // A later "affected" that is written in another way was ignored, and the
    // finding stayed hidden.
    #[test]
    fn test_statement_that_keeps_a_finding_is_matched_loosely() {
        let old = at(
            statement(CVE, LODASH, "not_affected"),
            "2026-02-01T00:00:00Z",
        );
        let later = "2026-03-01T00:00:00Z";
        let keeps = |new: Value| !sets_aside(&[json!([old, new])]);
        for (purl, want) in [
            ("pkg:npm/lodash", true),
            ("pkg:npm/lodash@", true),
            ("pkg:npm/lodash@*", true),
            ("PKG:npm/lodash@4.17.20", true),
            ("pkg:npm/lodash@4.17.20?arch=x86", true),
            ("pkg:npm/lodash@4.17.20#lib", true),
            ("pkg:npm/Lodash@4.17.20", true),
            ("pkg:npm/l%6Fdash@4.17.20", true),
            ("pkg:npm/lodash@4.17.21", false),
            ("pkg:npm/lodash-es", false),
            ("pkg:pypi/lodash", false),
        ] {
            for status in ["affected", "under_investigation"] {
                let new = at(statement(CVE, purl, status), later);
                assert_eq!(keeps(new), want, "{status} {purl}");
            }
        }
        let lower_case = at(statement(&CVE.to_lowercase(), LODASH, "affected"), later);
        assert!(keeps(lower_case));
        for product in [
            json!({"@id": LODASH, "identifiers": {"purl": "pkg:npm/other@1"}}),
            json!({"@id": "pkg:npm/other@1", "identifiers": {"purl": LODASH}}),
            json!({"@id": "pkg:generic/firmware@1", "subcomponents": [{"@id": LODASH}]}),
        ] {
            let mut new = at(statement(CVE, LODASH, "affected"), later);
            new["products"] = json!([product]);
            assert!(keeps(new), "{product}");
        }
    }

    #[test]
    fn test_last_updated_and_future_timestamps() {
        let not_affected = |t| at(statement(CVE, LODASH, "not_affected"), t);
        let updated = |mut s: Value, t: &str| {
            s["last_updated"] = json!(t);
            s
        };
        let affected = at(statement(CVE, LODASH, "affected"), "2026-01-01T00:00:00Z");
        let feb = not_affected("2026-02-01T00:00:00Z");
        assert!(sets_aside(&[json!([affected, feb])]));
        let april = updated(affected, "2026-04-01T00:00:00Z");
        assert!(!sets_aside(&[json!([april, feb])]));
        // It does not make a statement that sets a finding aside newer.
        let march = at(statement(CVE, LODASH, "affected"), "2026-03-01T00:00:00Z");
        let feb = updated(feb, "2026-05-01T00:00:00Z");
        assert!(!sets_aside(&[json!([march, feb])]));
        assert!(!sets_aside(&[json!([not_affected(
            "2999-01-01T00:00:00Z"
        )])]));
    }

    // Statements that name each other in a long chain took minutes.
    #[test]
    fn test_many_linked_statements() {
        let n = 20_000;
        let statements: Vec<Value> = (0..n)
            .map(|i| {
                let mut s = statement(&format!("CVE-1-{i}"), LODASH, "fixed");
                s["vulnerability"]["aliases"] = json!([format!("CVE-1-{}", i + 1)]);
                s
            })
            .collect();
        let findings = (0..n)
            .map(|i| finding("lodash", "4.17.20", &format!("CVE-1-{i}")))
            .collect();
        let document = parse(&document(json!(statements))).unwrap();
        let components = [component("lodash", "4.17.20", Some(LODASH))];
        let start = std::time::Instant::now();
        let out = apply(&[document], &components, findings);
        assert_eq!(out.set_aside.len(), n);
        assert!(start.elapsed().as_secs() < 20, "{:?}", start.elapsed());
    }

    #[test]
    fn test_components_with_the_same_name_and_version() {
        let npm = component("x", "1.0", Some("pkg:npm/x@1.0"));
        let pypi = component("x", "1.0", Some("pkg:pypi/x@1.0"));
        let none = component("x", "1.0", None);
        let set_aside = |components: &[Component], statements: Value| {
            let document = parse(&document(statements)).unwrap();
            let out = apply(&[document], components, vec![finding("x", "1.0", CVE)]);
            out.set_aside.len() == 1
        };
        let npm_only = json!([statement(CVE, "pkg:npm/x@1.0", "fixed")]);
        let both = json!([
            statement(CVE, "pkg:npm/x@1.0", "fixed"),
            statement(CVE, "pkg:pypi/x@1.0", "not_affected"),
        ]);
        assert!(set_aside(&[npm.clone(), npm.clone()], npm_only.clone()));
        for components in [[npm.clone(), pypi.clone()], [pypi.clone(), npm.clone()]] {
            assert!(!set_aside(&components, npm_only.clone()));
            assert!(set_aside(&components, both.clone()));
        }
        assert!(!set_aside(&[npm, none.clone()], npm_only.clone()));
        assert!(!set_aside(&[none], npm_only));
    }

    #[test]
    fn test_outcome_keeps_the_statement_and_counts_unmatched() {
        let documents = [parse(&document(json!([
            statement(CVE, LODASH, "not_affected"),
            statement("CVE-2020-8203", LODASH, "fixed"),
            statement("CVE-2020-28500", LODASH, "affected"),
            statement("CVE-2020-1", "https://example.com/lodash", "affected"),
            statement("CVE-2020-1", "https://example.com/lodash", "fixed"),
        ])))
        .unwrap()];
        let out = apply(
            &documents,
            &[component("lodash", "4.17.20", Some(LODASH))],
            vec![
                finding("lodash", "4.17.20", "CVE-2020-28500"),
                finding("lodash", "4.17.20", CVE),
                finding("other", "4.17.20", CVE),
            ],
        );
        let kept: Vec<_> = out
            .vulnerabilities
            .iter()
            .map(|v| (v.component_name.as_str(), v.cve_id.as_str()))
            .collect();
        assert_eq!(kept, [("lodash", "CVE-2020-28500"), ("other", CVE)]);
        assert_eq!((out.statements, out.unmatched), (5, 3));
        assert_eq!(out.keeping_without_purl, 1);
        let set_aside = &out.set_aside[0];
        assert_eq!(set_aside.status, VexStatus::NotAffected);
        assert_eq!(
            set_aside.justification,
            Some(VexJustification::VulnerableCodeNotPresent)
        );
        assert_eq!(set_aside.author, "Example Author");
        assert_eq!(set_aside.document, "https://openvex.dev/docs/example/vex-1");
        // No documents: nothing changes.
        let out = apply(&[], &[], vec![finding("a", "1", CVE)]);
        assert_eq!((out.vulnerabilities.len(), out.statements), (1, 0));
    }

    #[test]
    fn test_invalid_documents_are_errors() {
        let valid = statement(CVE, LODASH, "not_affected");
        assert!(parse(&document(json!([valid]))).is_ok());
        assert!(parse(&format!("\u{feff}{}", document(json!([valid])))).is_ok());
        let edit = |key: &str, value: Value| {
            let mut s = valid.clone();
            s[key] = value;
            document(json!([s]))
        };
        let no_reason = {
            let mut s = valid.clone();
            s.as_object_mut().unwrap().remove("justification");
            s
        };
        let mut blank_reason = no_reason.clone();
        blank_reason["impact_statement"] = json!(" ");
        let good = document(json!([valid]));
        for (what, text) in [
            ("not JSON", "{".to_string()),
            ("empty", String::new()),
            ("a list", "[]".to_string()),
            (
                "CSAF",
                r#"{"document":{"category":"csaf_vex"}}"#.to_string(),
            ),
            ("version 0.0.1", good.replace("v0.2.0", "v0.0.1")),
            ("no version", good.replace("/v0.2.0", "")),
            ("no statements", document(json!([]))),
            (
                "document time",
                good.replace("2026-01-01T00:00:00Z", "yesterday"),
            ),
            ("last_updated", edit("last_updated", json!("soon"))),
            ("author", good.replace("Example Author", " ")),
            ("version", good.replace("\"version\":1", "\"version\":0")),
            ("no version field", good.replace("\"version\"", "\"v\"")),
            ("statement time", edit("timestamp", json!("2026-13-01"))),
            ("status", edit("status", json!("not affected"))),
            ("justification", edit("justification", json!("because"))),
            ("no products", edit("products", json!([]))),
            (
                "unreadable PURL",
                edit("products", json!([{"@id": "pkg:lodash@1"}])),
            ),
            ("no name", edit("vulnerability", json!({"name": ""}))),
            ("no reason", document(json!([no_reason]))),
            ("blank reason", document(json!([blank_reason]))),
        ] {
            assert!(parse(&text).is_err(), "{what}");
        }
        // Nothing from the file can control the terminal.
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("v.json");
        std::fs::write(&file, edit("status", json!("\u{1b}[31mx\ny"))).unwrap();
        let error = format!("{:#}", load(&file).unwrap_err());
        assert!(error.contains("unknown variant"), "{error}");
        assert!(!error.contains(['\u{1b}', '\n']), "{error:?}");
        // The message says which statement.
        let text = document(json!([valid, no_reason]));
        let error = format!("{:#}", parse(&text).unwrap_err());
        assert!(error.contains("Statement 2"), "{error}");
    }
}
