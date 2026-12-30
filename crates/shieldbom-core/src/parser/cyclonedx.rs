use anyhow::Result;
use serde::Deserialize;

use crate::models::{Component, Hash, ParsedSbom, SourceFormat};

/// CycloneDX JSON document structure
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CdxDocument {
    #[allow(dead_code)]
    bom_format: Option<String>,
    spec_version: Option<String>,
    #[serde(default)]
    components: Vec<CdxComponent>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CdxComponent {
    #[serde(default)]
    name: String,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    supplier: Option<CdxSupplier>,
    #[serde(default)]
    purl: Option<String>,
    #[serde(default)]
    cpe: Option<String>,
    #[serde(default)]
    licenses: Vec<CdxLicenseChoice>,
    #[serde(default)]
    hashes: Vec<CdxHash>,
}

#[derive(Debug, Deserialize)]
struct CdxSupplier {
    name: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CdxLicenseChoice {
    license: Option<CdxLicense>,
    expression: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CdxLicense {
    id: Option<String>,
    name: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CdxHash {
    alg: Option<String>,
    content: Option<String>,
}

/// Map a CycloneDX JSON `specVersion` to the format shown in reports.
/// Versions other than 1.5-1.7 (including a missing one) are shown as 1.4,
/// which is the oldest version the parser targets.
fn json_format(spec_version: Option<&str>) -> SourceFormat {
    match spec_version.map(str::trim) {
        Some("1.5") => SourceFormat::CycloneDx15Json,
        Some("1.6") => SourceFormat::CycloneDx16Json,
        Some("1.7") => SourceFormat::CycloneDx17Json,
        _ => SourceFormat::CycloneDx14Json,
    }
}

/// Map a CycloneDX XML `specVersion` attribute to the format shown in reports.
/// Same fallback as [`json_format`].
fn xml_format(spec_version: Option<&str>) -> SourceFormat {
    match spec_version.map(str::trim) {
        Some("1.5") => SourceFormat::CycloneDx15Xml,
        Some("1.6") => SourceFormat::CycloneDx16Xml,
        Some("1.7") => SourceFormat::CycloneDx17Xml,
        _ => SourceFormat::CycloneDx14Xml,
    }
}

/// Take the version from a CycloneDX XML namespace URI
/// (`http://cyclonedx.org/schema/bom/1.6` -> `1.6`).
fn xml_namespace_version(ns: &str) -> Option<&str> {
    ns.trim()
        .trim_end_matches('/')
        .strip_prefix("http://cyclonedx.org/schema/bom/")
}

const MAX_SBOM_SIZE: usize = 50 * 1024 * 1024; // 50MB

pub fn parse_json(content: &str) -> Result<ParsedSbom> {
    if content.len() > MAX_SBOM_SIZE {
        return Err(crate::errors::ShieldBomError::ParseError(
            "SBOM file exceeds maximum size of 50MB".to_string(),
        )
        .into());
    }

    let doc: CdxDocument = serde_json::from_str(content)
        .map_err(|e| crate::errors::ShieldBomError::ParseError(format!("CycloneDX JSON: {e}")))?;

    let format = json_format(doc.spec_version.as_deref());

    let components = doc
        .components
        .into_iter()
        .map(|c| convert_cdx_component(c, format))
        .collect();

    Ok(ParsedSbom {
        format_detected: format,
        components,
    })
}

pub fn parse_xml(content: &str) -> Result<ParsedSbom> {
    // Security: quick-xml does not support DTD processing or external entity
    // expansion, making it inherently safe against XXE and Billion Laughs attacks.
    // As defense-in-depth we also reject documents containing DOCTYPE declarations
    // and enforce a maximum input size.

    if content.len() > MAX_SBOM_SIZE {
        return Err(crate::errors::ShieldBomError::ParseError(
            "SBOM file exceeds maximum size of 50MB".to_string(),
        )
        .into());
    }

    // Defense-in-depth: reject any input that contains a DOCTYPE or ENTITY declaration.
    // Even though quick-xml ignores DTDs, blocking them outright prevents future
    // regressions or parser-swap surprises.
    fn contains_ci(haystack: &[u8], needle: &[u8]) -> bool {
        haystack
            .windows(needle.len())
            .any(|w| w.eq_ignore_ascii_case(needle))
    }
    if contains_ci(content.as_bytes(), b"<!DOCTYPE") || contains_ci(content.as_bytes(), b"<!ENTITY")
    {
        return Err(crate::errors::ShieldBomError::ParseError(
            "XML DOCTYPE/ENTITY declarations are not allowed for security reasons".to_string(),
        )
        .into());
    }

    let doc: CdxXmlDocument = quick_xml::de::from_str(content).map_err(|e| {
        crate::errors::ShieldBomError::ParseError(format!(
            "CycloneDX XML: {}",
            xml_error_message(&e)
        ))
    })?;

    let format = xml_format(
        doc.spec_version
            .as_deref()
            .or_else(|| doc.xmlns.as_deref().and_then(xml_namespace_version)),
    );

    let components = doc
        .components
        .map(|c| c.component)
        .unwrap_or_default()
        .into_iter()
        .map(|c| {
            let licenses = c
                .licenses
                .map(|l| l.license)
                .unwrap_or_default()
                .into_iter()
                .filter_map(|l| xml_text(l.id).or(xml_text(l.name)))
                .collect();

            Component {
                name: super::sanitize_component_name(c.name.trim()),
                version: xml_text(c.version).unwrap_or_default(),
                supplier: c.supplier.and_then(|s| xml_text(s.name)),
                cpe: xml_text(c.cpe),
                other_cpes: Vec::new(),
                purl: xml_text(c.purl),
                licenses,
                hashes: Vec::new(),
                source_format: format,
            }
        })
        .collect();

    Ok(ParsedSbom {
        format_detected: format,
        components,
    })
}

/// The parse error to show to the user. quick-xml's own message for too many
/// namespace bindings suggests a library call, which a CLI user cannot make.
fn xml_error_message(e: &quick_xml::DeError) -> String {
    use quick_xml::name::NamespaceError;
    if let quick_xml::DeError::InvalidXml(quick_xml::Error::Namespace(
        NamespaceError::TooManyBindings(limit),
    )) = e
    {
        return format!("too many namespace declarations (more than {limit} in scope)");
    }
    e.to_string()
}

/// Text content as written in the XML, without the surrounding whitespace.
///
/// quick-xml 0.36 trimmed text content; 0.38 and later keep it, so a pretty-printed
/// `<name>\n  openssl\n</name>` would otherwise not match any vulnerability.
fn xml_text(s: Option<String>) -> Option<String> {
    s.map(|v| v.trim().to_string())
}

fn convert_cdx_component(c: CdxComponent, format: SourceFormat) -> Component {
    let licenses: Vec<String> = c
        .licenses
        .into_iter()
        .filter_map(|lc| {
            if let Some(expr) = lc.expression {
                Some(expr)
            } else if let Some(lic) = lc.license {
                lic.id.or(lic.name)
            } else {
                None
            }
        })
        .collect();

    let hashes = c
        .hashes
        .into_iter()
        .filter_map(|h| {
            Some(Hash {
                algorithm: h.alg?,
                value: h.content?,
            })
        })
        .collect();

    Component {
        name: super::sanitize_component_name(&c.name),
        version: c.version.unwrap_or_default(),
        supplier: c.supplier.and_then(|s| s.name),
        cpe: c.cpe,
        other_cpes: Vec::new(),
        purl: c.purl,
        licenses,
        hashes,
        source_format: format,
    }
}

// XML deserialization structs (quick-xml)
#[derive(Debug, Deserialize)]
#[serde(rename = "bom")]
struct CdxXmlDocument {
    /// Not part of the CycloneDX XML schema, but accepted if a tool writes it.
    #[serde(rename = "@specVersion")]
    spec_version: Option<String>,
    /// CycloneDX XML states its version in the namespace,
    /// e.g. `http://cyclonedx.org/schema/bom/1.6`.
    #[serde(rename = "@xmlns")]
    xmlns: Option<String>,
    components: Option<CdxXmlComponents>,
}

#[derive(Debug, Deserialize)]
struct CdxXmlComponents {
    #[serde(default)]
    component: Vec<CdxXmlComponent>,
}

#[derive(Debug, Deserialize)]
struct CdxXmlComponent {
    #[serde(default)]
    name: String,
    version: Option<String>,
    supplier: Option<CdxXmlSupplier>,
    purl: Option<String>,
    cpe: Option<String>,
    licenses: Option<CdxXmlLicenses>,
}

#[derive(Debug, Deserialize)]
struct CdxXmlSupplier {
    name: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CdxXmlLicenses {
    #[serde(default)]
    license: Vec<CdxXmlLicense>,
}

#[derive(Debug, Deserialize)]
struct CdxXmlLicense {
    id: Option<String>,
    name: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_xml_rejects_doctype() {
        let xml = r#"<?xml version="1.0"?>
<!DOCTYPE bom [<!ENTITY xxe "test">]>
<bom xmlns="http://cyclonedx.org/schema/bom/1.4">
  <components/>
</bom>"#;
        let err = parse_xml(xml).unwrap_err();
        assert!(err.to_string().contains("DOCTYPE/ENTITY"));
    }

    #[test]
    fn parse_xml_rejects_entity() {
        let xml = r#"<?xml version="1.0"?>
<!ENTITY xxe SYSTEM "file:///etc/passwd">
<bom xmlns="http://cyclonedx.org/schema/bom/1.4">
  <components/>
</bom>"#;
        let err = parse_xml(xml).unwrap_err();
        assert!(err.to_string().contains("DOCTYPE/ENTITY"));
    }

    #[test]
    fn parse_xml_rejects_doctype_mixed_case() {
        let xml = "<!DocType foo><bom></bom>";
        let err = parse_xml(xml).unwrap_err();
        assert!(err.to_string().contains("DOCTYPE/ENTITY"));
    }

    #[test]
    fn parse_xml_rejects_oversized_input() {
        let big = "x".repeat(51 * 1024 * 1024);
        let err = parse_xml(&big).unwrap_err();
        assert!(err.to_string().contains("50MB"));
    }

    #[test]
    fn parse_json_rejects_oversized_input() {
        let big = "x".repeat(51 * 1024 * 1024);
        let err = parse_json(&big).unwrap_err();
        assert!(err.to_string().contains("50MB"));
    }

    fn cdx_json(spec: &str) -> String {
        format!(
            r#"{{"bomFormat":"CycloneDX","specVersion":"{spec}","version":1,
               "components":[{{"type":"library","name":"zlib","version":"1.2.13",
               "purl":"pkg:generic/zlib@1.2.13"}}]}}"#
        )
    }

    fn cdx_xml(spec: &str) -> String {
        format!(
            r#"<?xml version="1.0"?>
<bom xmlns="http://cyclonedx.org/schema/bom/{spec}" serialNumber="urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79" version="1">
  <components>
    <component type="library"><name>zlib</name><version>1.2.13</version></component>
  </components>
</bom>"#
        )
    }

    #[test]
    fn parse_json_reports_each_spec_version() {
        for (spec, expected) in [
            ("1.4", SourceFormat::CycloneDx14Json),
            ("1.5", SourceFormat::CycloneDx15Json),
            ("1.6", SourceFormat::CycloneDx16Json),
            ("1.7", SourceFormat::CycloneDx17Json),
        ] {
            let sbom = parse_json(&cdx_json(spec)).unwrap();
            assert_eq!(sbom.format_detected, expected, "specVersion {spec}");
            assert_eq!(sbom.components.len(), 1, "specVersion {spec}");
            assert_eq!(sbom.components[0].source_format, expected);
        }
    }

    #[test]
    fn parse_xml_reports_each_spec_version() {
        for (spec, expected) in [
            ("1.4", SourceFormat::CycloneDx14Xml),
            ("1.5", SourceFormat::CycloneDx15Xml),
            ("1.6", SourceFormat::CycloneDx16Xml),
            ("1.7", SourceFormat::CycloneDx17Xml),
        ] {
            let sbom = parse_xml(&cdx_xml(spec)).unwrap();
            assert_eq!(sbom.format_detected, expected, "specVersion {spec}");
            assert_eq!(sbom.components.len(), 1, "specVersion {spec}");
            assert_eq!(sbom.components[0].source_format, expected);
        }
    }

    #[test]
    fn parse_xml_trims_text_content() {
        // Pretty-printed values: the whitespace around the text is not part of it.
        let xml = r#"<?xml version="1.0"?>
<bom xmlns="http://cyclonedx.org/schema/bom/1.5" version="1">
  <components>
    <component type="library">
      <supplier><name>
        OpenSSL Project
      </name></supplier>
      <name>
        openssl
      </name>
      <version>  1.0.1f  </version>
      <purl> pkg:generic/openssl@1.0.1f </purl>
      <cpe>
        cpe:2.3:a:openssl:openssl:1.0.1f:*:*:*:*:*:*:*
      </cpe>
      <licenses>
        <license><id> OpenSSL </id></license>
        <license><name>
          Custom License
        </name></license>
      </licenses>
    </component>
  </components>
</bom>"#;
        let sbom = parse_xml(xml).unwrap();
        let c = &sbom.components[0];
        assert_eq!(c.name, "openssl");
        assert_eq!(c.version, "1.0.1f");
        assert_eq!(c.supplier.as_deref(), Some("OpenSSL Project"));
        assert_eq!(c.purl.as_deref(), Some("pkg:generic/openssl@1.0.1f"));
        assert_eq!(
            c.cpe.as_deref(),
            Some("cpe:2.3:a:openssl:openssl:1.0.1f:*:*:*:*:*:*:*")
        );
        assert_eq!(c.licenses, vec!["OpenSSL", "Custom License"]);
    }

    #[test]
    fn parse_xml_trims_cdata_and_character_references() {
        let xml = r#"<bom xmlns="http://cyclonedx.org/schema/bom/1.5"><components>
<component type="library"><name><![CDATA[  openssl  ]]></name>
<version>&#x20;1.0.1f&#x0A;</version>
<purl>pkg:generic/openssl@1.0.1f?download_url=https://example.com/a&amp;b</purl>
</component></components></bom>"#;
        let sbom = parse_xml(xml).unwrap();
        let c = &sbom.components[0];
        assert_eq!(c.name, "openssl");
        assert_eq!(c.version, "1.0.1f");
        assert_eq!(
            c.purl.as_deref(),
            Some("pkg:generic/openssl@1.0.1f?download_url=https://example.com/a&b")
        );
    }

    #[test]
    fn parse_xml_too_many_namespaces_is_a_plain_error() {
        let decls: String = (0..200)
            .map(|i| format!(r#" xmlns:p{i}="urn:x{i}""#))
            .collect();
        let xml = format!(
            r#"<bom xmlns="http://cyclonedx.org/schema/bom/1.5"{decls}><components/></bom>"#
        );
        let msg = parse_xml(&xml).unwrap_err().to_string();
        assert!(msg.contains("too many namespace declarations"), "{msg}");
        assert!(!msg.contains("NamespaceResolver"), "{msg}");
    }

    #[test]
    fn parse_xml_whitespace_only_version_is_empty() {
        let xml = r#"<bom xmlns="http://cyclonedx.org/schema/bom/1.5"><components>
<component type="library"><name>zlib</name><version>
</version></component></components></bom>"#;
        let sbom = parse_xml(xml).unwrap();
        assert_eq!(sbom.components[0].version, "");
    }

    #[test]
    fn parse_xml_accepts_spec_version_attribute() {
        let xml = r#"<bom specVersion="1.6" version="1"><components>
<component type="library"><name>zlib</name></component></components></bom>"#;
        let sbom = parse_xml(xml).unwrap();
        assert_eq!(sbom.format_detected, SourceFormat::CycloneDx16Xml);
    }

    #[test]
    fn xml_namespace_version_parses_cyclonedx_uri() {
        assert_eq!(
            xml_namespace_version("http://cyclonedx.org/schema/bom/1.7"),
            Some("1.7")
        );
        assert_eq!(
            xml_namespace_version("http://cyclonedx.org/schema/bom/1.6/"),
            Some("1.6")
        );
        assert_eq!(xml_namespace_version("http://example.com/bom/1.6"), None);
    }

    #[test]
    fn spec_version_with_surrounding_spaces_is_recognized() {
        assert_eq!(json_format(Some("1.6 ")), SourceFormat::CycloneDx16Json);
        assert_eq!(xml_format(Some(" 1.7")), SourceFormat::CycloneDx17Xml);
    }

    #[test]
    fn display_names_match_spec_version() {
        assert_eq!(
            SourceFormat::CycloneDx16Json.to_string(),
            "CycloneDX 1.6 (JSON)"
        );
        assert_eq!(
            SourceFormat::CycloneDx16Xml.to_string(),
            "CycloneDX 1.6 (XML)"
        );
        assert_eq!(
            SourceFormat::CycloneDx17Json.to_string(),
            "CycloneDX 1.7 (JSON)"
        );
        assert_eq!(
            SourceFormat::CycloneDx17Xml.to_string(),
            "CycloneDX 1.7 (XML)"
        );
    }

    #[test]
    fn unknown_or_missing_spec_version_falls_back_to_1_4() {
        assert_eq!(json_format(Some("9.9")), SourceFormat::CycloneDx14Json);
        assert_eq!(json_format(None), SourceFormat::CycloneDx14Json);
        assert_eq!(xml_format(Some("1.8")), SourceFormat::CycloneDx14Xml);
        assert_eq!(xml_format(None), SourceFormat::CycloneDx14Xml);
    }
}
