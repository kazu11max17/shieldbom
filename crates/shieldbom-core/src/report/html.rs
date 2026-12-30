use anyhow::{Context, Result};
use serde::Serialize;
use tera::Tera;

use super::truncate_str;
use crate::models::{AnalysisReport, Severity};

const TEMPLATE: &str = include_str!("template.html");

/// Render an analysis report as an HTML string.
pub fn render_html(report: &AnalysisReport) -> Result<String> {
    let mut tera = Tera::default();
    tera.add_raw_template("report.html", TEMPLATE)
        .context("Failed to parse HTML template")?;

    let context = build_context(report)?;
    let html = tera
        .render("report.html", &context)
        .context("Failed to render HTML report")?;

    Ok(html)
}

fn build_context(report: &AnalysisReport) -> Result<tera::Context> {
    let mut ctx = tera::Context::new();

    // Drives the "scan incomplete" banner.
    ctx.insert("scan_gaps", &super::scan_gap_lines(report));
    ctx.insert("scan_gap_count", &report.scan_gaps.len());
    ctx.insert("offline", &report.offline);
    ctx.insert("unverified_count", &report.unverified.len());
    ctx.insert("unconfirmed_count", &report.stats.unconfirmed);
    ctx.insert("sbom_file", &report.sbom_file.display().to_string());
    ctx.insert("format_detected", &report.format_detected.to_string());
    ctx.insert(
        "timestamp",
        &report.timestamp.format("%Y-%m-%d %H:%M:%S UTC").to_string(),
    );
    ctx.insert("version", env!("CARGO_PKG_VERSION"));
    ctx.insert("stats", &report.stats);

    // Components
    let components: Vec<TemplateComponent> = report
        .components
        .iter()
        .map(|c| TemplateComponent {
            name: c.name.clone(),
            version: c.version.clone(),
            licenses: c.licenses.clone(),
        })
        .collect();
    ctx.insert("components", &components);

    // Vulnerabilities
    let vulns: Vec<TemplateVuln> = report
        .vulnerabilities
        .iter()
        .map(|v| {
            let severity_class = match v.severity {
                Severity::Critical => "critical",
                Severity::High => "high",
                Severity::Medium => "medium",
                Severity::Low => "low",
                Severity::None => "none",
                Severity::Unknown => "unknown",
            };
            let description_truncated = truncate_str(&v.description, 200);
            TemplateVuln {
                cve_id: v.cve_id.clone(),
                severity: v.severity.to_string(),
                severity_class: severity_class.to_string(),
                cvss_score: v.cvss_score.map(|s| format!("{:.1}", s)),
                component_name: v.component_name.clone(),
                component_version: v.component_version.clone(),
                description_truncated,
                unconfirmed: v.unconfirmed,
            }
        })
        .collect();
    ctx.insert("vulnerabilities", &vulns);
    ctx.insert("vex_findings", &super::vex_rows(report));
    ctx.insert("vex_heading", super::VEX_HEADING);
    ctx.insert("vex_note", super::VEX_NOTE);

    // License issues
    let license_issues: Vec<TemplateLicenseIssue> = report
        .license_issues
        .iter()
        .map(|i| TemplateLicenseIssue {
            issue_type: i.issue_type.to_string(),
            component_name: i.component_name.clone(),
            component_version: i.component_version.clone(),
            description: i.description.clone(),
        })
        .collect();
    ctx.insert("license_issues", &license_issues);

    Ok(ctx)
}

#[derive(Serialize)]
struct TemplateComponent {
    name: String,
    version: String,
    licenses: Vec<String>,
}

#[derive(Serialize)]
struct TemplateVuln {
    unconfirmed: bool,
    cve_id: String,
    severity: String,
    severity_class: String,
    cvss_score: Option<String>,
    component_name: String,
    component_version: String,
    description_truncated: String,
}

#[derive(Serialize)]
struct TemplateLicenseIssue {
    issue_type: String,
    component_name: String,
    component_version: String,
    description: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{
        AffectedVersions, AnalysisReport, Component, Hash, LicenseIssue, LicenseIssueType,
        Severity, SourceFormat, VulnMatch, VulnSource,
    };
    use std::path::PathBuf;

    fn sample_report() -> AnalysisReport {
        let components = vec![
            Component {
                name: "openssl".to_string(),
                version: "1.1.1k".to_string(),
                supplier: Some("OpenSSL Project".to_string()),
                cpe: None,
                other_cpes: Vec::new(),
                purl: Some("pkg:generic/openssl@1.1.1k".to_string()),
                licenses: vec!["Apache-2.0".to_string()],
                hashes: vec![Hash {
                    algorithm: "SHA-256".to_string(),
                    value: "abc123".to_string(),
                }],
                source_format: SourceFormat::Spdx23Json,
            },
            Component {
                name: "zlib".to_string(),
                version: "1.2.11".to_string(),
                supplier: None,
                cpe: None,
                other_cpes: Vec::new(),
                purl: None,
                licenses: vec![],
                hashes: vec![],
                source_format: SourceFormat::Spdx23Json,
            },
        ];

        let vulns = vec![VulnMatch {
            component_name: "openssl".to_string(),
            component_version: "1.1.1k".to_string(),
            cve_id: "CVE-2021-3711".to_string(),
            severity: Severity::High,
            cvss_score: Some(9.8),
            source: VulnSource::Osv,
            affected_versions: AffectedVersions {
                display: "<1.1.1l".to_string(),
                ranges: vec![],
            },
            fixed_version: Some("1.1.1l".to_string()),
            description: "SM2 Decryption Buffer Overflow".to_string(),
            in_kev: false,
            kev_due_date: None,
            unconfirmed: false,
        }];

        let license_issues = vec![LicenseIssue {
            component_name: "zlib".to_string(),
            component_version: "1.2.11".to_string(),
            issue_type: LicenseIssueType::MissingLicense,
            description: "No license specified for this component".to_string(),
        }];

        AnalysisReport::new(
            PathBuf::from("test-sbom.spdx.json"),
            SourceFormat::Spdx23Json,
            components,
            vulns,
            license_issues,
        )
    }

    #[test]
    fn test_render_html_produces_valid_output() {
        let report = sample_report();
        let html = render_html(&report).unwrap();

        assert!(html.contains("<!DOCTYPE html>"));
        assert!(html.contains("ShieldBOM Scan Report"));
        assert!(html.contains("test-sbom.spdx.json"));
        assert!(html.contains("SPDX 2.3 (JSON)"));
    }

    #[test]
    fn test_render_html_contains_components() {
        let report = sample_report();
        let html = render_html(&report).unwrap();

        assert!(html.contains("openssl"));
        assert!(html.contains("1.1.1k"));
        assert!(html.contains("Apache-2.0"));
        assert!(html.contains("zlib"));
        assert!(html.contains("1.2.11"));
    }

    #[test]
    fn test_render_html_contains_vulnerabilities() {
        let report = sample_report();
        let html = render_html(&report).unwrap();

        assert!(html.contains("CVE-2021-3711"));
        assert!(html.contains("severity-high"));
        assert!(html.contains("9.8"));
        assert!(html.contains("SM2 Decryption Buffer Overflow"));
    }

    #[test]
    fn test_render_html_contains_license_issues() {
        let report = sample_report();
        let html = render_html(&report).unwrap();

        assert!(html.contains("Missing License"));
        assert!(html.contains("No license specified for this component"));
    }

    #[test]
    fn test_render_html_contains_stats() {
        let report = sample_report();
        let html = render_html(&report).unwrap();

        // 2 components total
        assert!(html.contains(">2<"));
        // 1 high vuln
        assert!(html.contains("severity-badge severity-high"));
    }

    #[test]
    fn test_render_html_empty_report() {
        let report = AnalysisReport::new(
            PathBuf::from("empty.spdx.json"),
            SourceFormat::Spdx23Json,
            vec![],
            vec![],
            vec![],
        );
        let html = render_html(&report).unwrap();

        assert!(html.contains("<!DOCTYPE html>"));
        assert!(html.contains("No components found."));
        assert!(html.contains("No vulnerabilities found."));
        assert!(html.contains("No license issues found."));
    }

    #[test]
    fn test_render_html_long_description_truncated() {
        let long_desc = "A".repeat(300);
        let vulns = vec![VulnMatch {
            component_name: "test".to_string(),
            component_version: "1.0".to_string(),
            cve_id: "CVE-2024-0001".to_string(),
            severity: Severity::Critical,
            cvss_score: Some(10.0),
            source: VulnSource::Osv,
            affected_versions: AffectedVersions {
                display: "*".to_string(),
                ranges: vec![],
            },
            fixed_version: None,
            description: long_desc.clone(),
            in_kev: false,
            kev_due_date: None,
            unconfirmed: false,
        }];

        let report = AnalysisReport::new(
            PathBuf::from("test.json"),
            SourceFormat::CycloneDx14Json,
            vec![],
            vulns,
            vec![],
        );
        let html = render_html(&report).unwrap();

        // Should contain truncated version (200 chars + "...")
        let expected_truncated = format!("{}...", long_desc.chars().take(200).collect::<String>());
        assert!(html.contains(&expected_truncated));
        // Should NOT contain the full 300-char string
        assert!(!html.contains(&long_desc));
    }

    #[test]
    fn test_severity_class_mapping() {
        let severities = vec![
            (Severity::Critical, "severity-critical"),
            (Severity::High, "severity-high"),
            (Severity::Medium, "severity-medium"),
            (Severity::Low, "severity-low"),
        ];

        for (severity, expected_class) in severities {
            let vulns = vec![VulnMatch {
                component_name: "pkg".to_string(),
                component_version: "1.0".to_string(),
                cve_id: "CVE-2024-0001".to_string(),
                severity,
                cvss_score: Some(5.0),
                source: VulnSource::Osv,
                affected_versions: AffectedVersions {
                    display: "*".to_string(),
                    ranges: vec![],
                },
                fixed_version: None,
                description: "test".to_string(),
                in_kev: false,
                kev_due_date: None,
                unconfirmed: false,
            }];

            let report = AnalysisReport::new(
                PathBuf::from("test.json"),
                SourceFormat::Spdx23Json,
                vec![],
                vulns,
                vec![],
            );
            let html = render_html(&report).unwrap();
            assert!(
                html.contains(expected_class),
                "Expected class '{}' for severity {:?}",
                expected_class,
                severity
            );
        }
    }

    fn gap(name: &str) -> crate::models::ScanGap {
        crate::models::ScanGap {
            component_name: name.to_string(),
            component_version: "1.0.0".to_string(),
            source: "OSV".to_string(),
            reason: "could not connect".to_string(),
        }
    }

    fn empty_report() -> AnalysisReport {
        AnalysisReport::new(
            PathBuf::from("x.json"),
            SourceFormat::Unknown,
            vec![],
            vec![],
            vec![],
        )
    }

    #[test]
    fn test_html_incomplete_scan_banner() {
        let report = sample_report().with_scan_gaps(vec![gap("<script>x</script>")]);
        let html = render_html(&report).unwrap();
        assert!(html.contains("SCAN INCOMPLETE"));
        assert!(html.contains("[OSV]: could not connect"));
        assert!(!html.contains("<script>x</script>"));
    }

    #[test]
    fn test_html_complete_scan_has_no_banner() {
        let html = render_html(&sample_report()).unwrap();
        assert!(!html.contains("SCAN INCOMPLETE"));
    }

    #[test]
    fn test_html_unverified_has_no_clean_empty_state() {
        let report = empty_report().with_unverified(vec!["zlib1g@1".to_string()]);
        let html = render_html(&report).unwrap();
        assert!(!html.contains("No vulnerabilities found."));
        assert!(html.contains("could not be verified"));
    }

    #[test]
    fn test_html_offline_scan_has_no_clean_empty_state() {
        let html = render_html(&empty_report().with_offline(true)).unwrap();
        assert!(!html.contains("No vulnerabilities found."));
        assert!(html.contains("local database snapshot"));
    }

    // Regression: the banner sat next to "No vulnerabilities found."
    #[test]
    fn test_html_incomplete_scan_has_no_clean_empty_state() {
        let html = render_html(&empty_report().with_scan_gaps(vec![gap("openssl")])).unwrap();
        assert!(!html.contains("No vulnerabilities found."));
        let clean = render_html(&empty_report()).unwrap();
        assert!(clean.contains("No vulnerabilities found."));
    }

    #[test]
    fn test_html_marks_unconfirmed_findings() {
        let base = sample_report();
        let mut vulns = base.vulnerabilities.clone();
        vulns[0].unconfirmed = true;
        let report = AnalysisReport::new(
            base.sbom_file.clone(),
            base.format_detected,
            base.components.clone(),
            vulns,
            vec![],
        );
        let html = render_html(&report).unwrap();
        assert!(html.contains("class=\"unconfirmed\""));
        assert!(html.contains("1 finding(s) are marked Unconfirmed"));

        let html = render_html(&sample_report()).unwrap();
        assert!(!html.contains("marked Unconfirmed"));
    }

    // Issue #4: an Unknown card, so the cards add up to the total.
    #[test]
    fn test_summary_cards_include_unknown() {
        let mut report = sample_report();
        let base = report.vulnerabilities[0].clone();
        for (cve, sev) in [
            ("CVE-2099-0001", Severity::Unknown),
            ("CVE-2099-0002", Severity::Critical),
        ] {
            let mut v = base.clone();
            v.cve_id = cve.to_string();
            v.severity = sev;
            report.vulnerabilities.push(v);
        }
        let report = AnalysisReport::new(
            report.sbom_file.clone(),
            report.format_detected,
            report.components.clone(),
            report.vulnerabilities.clone(),
            report.license_issues.clone(),
        );
        let html = render_html(&report).unwrap();
        let card = &html[html.find("<div class=\"card unknown\">").unwrap()..];
        let card = &card[..card.find("Unknown</div>").unwrap()];
        assert!(card.contains("<div class=\"count\">1</div>"), "{card}");
    }
}
