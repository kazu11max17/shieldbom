# ShieldBOM

**SBOM vulnerability scanner and license checker for embedded/IoT software.**

[![CI](https://github.com/kazu11max17/shieldbom/actions/workflows/ci.yml/badge.svg)](https://github.com/kazu11max17/shieldbom/actions)
[![Crates.io](https://img.shields.io/crates/v/shieldbom.svg)](https://crates.io/crates/shieldbom)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

---

<p align="center">
  <img src="assets/demo.gif" alt="ShieldBOM demo" width="800" />
</p>

ShieldBOM parses SBOM files (SPDX, CycloneDX), matches components against known vulnerabilities, and detects license conflicts -- all from a single binary. Built for embedded and IoT teams who deal with C/C++ supply chains, cross-compiled dependencies, and restricted build environments. An optional offline mode scans against a local snapshot with limited coverage (see Quick Start).

## Features

- **SBOM parsing** -- SPDX 2.3 (JSON, Tag-Value) and CycloneDX 1.4-1.7 (JSON, XML)
- **Vulnerability matching** -- OSV.dev by PURL, NVD by CPE (or, without one, by keyword and by product name), with CVSS severity and the CISA KEV catalogue. In online scans, a lookup that fails or cannot be made is reported as an incomplete scan, not as "no vulnerabilities". A lookup that succeeds can still miss vulnerabilities, and offline scans cover less (see Quick Start)
- **License conflict detection** -- Flags known-incompatible combinations (e.g., GPL-3.0 + proprietary)
- **Multiple output formats** -- Human-readable table, JSON, SARIF 2.1.0, HTML, and an EU CRA readiness report
- **OpenVEX** -- `--vex` reads OpenVEX 0.2.0 files. Findings they mark `not_affected` or `fixed` are listed separately, never dropped
- **Offline mode** -- Download a vulnerability DB snapshot with `shieldbom db update`, then scan without network access. The snapshot covers only a fixed set of packages (no C/C++ components today); components outside it are listed as not in the snapshot (see Quick Start)
- **Single binary** -- No runtime dependencies; works on Linux, macOS, and Windows
- **Non-zero exit codes** -- Fails the build when policy violations are found (severity threshold configurable)

## Supported Formats

| Standard | Versions | File Types |
|----------|----------|------------|
| SPDX | 2.3 | `.spdx.json`, `.spdx` (Tag-Value) |
| CycloneDX | 1.4, 1.5, 1.6, 1.7 | `.cdx.json`, `.cdx.xml` |

From each top-level CycloneDX component (nested components and `metadata.component` are not read yet), ShieldBOM reads the name, version, purl, CPE, supplier, licenses and (JSON only) hashes. Other fields, including those added in CycloneDX 1.6 and 1.7, are ignored. In CycloneDX XML, license expressions (`<expression>`, and `<expression-detailed>` added in 1.7) are not read yet, so licenses written that way are reported as missing and not checked for conflicts. A CycloneDX file whose version is missing or not in the table is parsed the same way and shown as "CycloneDX 1.4".

## Quick Start

### Installation

```bash
cargo install shieldbom
```

Or build from source:

```bash
git clone https://github.com/kazu11max17/shieldbom.git
cd shieldbom
cargo build --release
# Binary is at ./target/release/shieldbom
```

### First scan

```bash
# Scan any SPDX or CycloneDX file you already have
shieldbom scan your-product.spdx.json

# Or try the included examples (if you cloned the repo)
git clone https://github.com/kazu11max17/shieldbom.git
shieldbom scan shieldbom/examples/smart-gateway-firmware.spdx.json
```

Example output (scanning a sample IoT gateway firmware SBOM):

```
$ shieldbom scan examples/smart-gateway-firmware.spdx.json

ShieldBOM Scan Results
File: examples/smart-gateway-firmware.spdx.json
Format: SPDX 2.3 (JSON)
Components: 9

  15 Critical  43 High  44 Medium  7 Low
  21 of the 114 findings are unconfirmed (the vulnerability data could not confirm whether this version is affected); check whether they apply.

Vulnerabilities
--------------------------------------------------------------------------------
  [LOW] CVE-2025-46394 busybox @ 1.36.0
    In tar in BusyBox through 1.37.0, a TAR archive can have filenames hidden from a listing through the...
  [MEDIUM] CVE-2025-60876 busybox @ 1.36.0
    BusyBox wget thru 1.3.7 accepted raw CR (0x0D)/LF (0x0A) and other C0 control bytes in the HTTP requ...
  ...

License Issues
--------------------------------------------------------------------------------
  [Copyleft] busybox @ 1.36.0 - Copyleft license 'GPL-2.0-only' detected
             - may conflict with proprietary distribution
```

Output abridged. The scan reported 114 findings in November 2026: the 109 counted above plus 5 with no severity score. Counts change as the databases are updated. Three of the nine components (`freertos`, `lwip`, `cjson`) have no CPE in this SBOM, so their 32 findings come from keyword search. For 21 of them NVD has not analysed which products and versions are affected (awaiting analysis or deferred), so they are marked unconfirmed. When we checked these 21 by hand in November 2026, 6 applied, 12 were about other products (for example software that bundles its own copy of cJSON or lwIP) or other versions, and 3 could not be decided from the description.

Where each component is looked up:

- **PURL that [OSV.dev](https://osv.dev/) has data for** -- OSV.dev. This covers language ecosystems (`pkg:cargo`, `pkg:npm`, `pkg:pypi`, `pkg:maven`, `pkg:golang`, `pkg:nuget`, `pkg:gem`, `pkg:composer`, `pkg:hex`, `pkg:pub`, `pkg:cran`, `pkg:swift`, `pkg:hackage`, `pkg:bitnami`) and the distributions `pkg:deb/debian`, `pkg:deb/ubuntu`, `pkg:rpm/redhat`, `pkg:rpm/rocky-linux`, `pkg:rpm/suse`. OSV.dev indexes Debian and Ubuntu by *source* package (`openssl`, `zlib`), not by binary package (`libssl3`, `zlib1g`). When a `pkg:deb` PURL has an `upstream` qualifier (as Syft emits), OSV.dev is asked for that source package. Without one the source package is unknown, so the component is also looked up in NVD; findings for binary packages may still be missed. When such a component has no findings, it is reported as unverified and the CRA report does not issue `PASS` for the vulnerability item (the exit code is not affected). SBOMs from tools that omit the qualifier can list many such components. The `distro` qualifier is not sent to OSV.dev, so results cover every release of the distribution and some may already be fixed in the release you ship.
- **Everything else** -- [NVD](https://nvd.nist.gov/), by CPE when the SBOM has one (an epoch or a package revision in the CPE's version, `1\:3.0.7-5.el9`, is left out). When the CPE names another version than the component (what follows the first `-`, `+` or `~` is not compared, and neither is a version that does not start with a number), the component is reported as not fully checked. Without a CPE, by keyword and by a CPE search with the component name as vendor and product (`cpe:2.3:a:openssl:openssl`), with the results combined; if either lookup fails, the component is reported as not fully checked. The CPE search finds CVEs whose description does not contain the name, but only when NVD's vendor is the same as the product name (it is for `openssl` and `zlib`, not for every project). This includes `pkg:deb` PURLs without an `upstream` qualifier (in addition to OSV.dev), components with no PURL, `pkg:generic` (common in embedded SBOMs), `pkg:github`, `pkg:conan`, `pkg:apk`, and other distributions such as OpenWrt, Raspbian, CentOS or Fedora. Keyword matches are imprecise: they can include false positives and can miss vulnerabilities. A keyword match is marked unconfirmed when NVD has no product/version data for the CVE (common for recent CVEs that are awaiting analysis or deferred), or when NVD lists it only for a similarly named product, such as a language package (`openssl.js` for node.js, or the Ruby `openssl` gem when the component's PURL is not `pkg:gem`) or a name continued with `.` or `-` (`openssl-feedstock`). It is also marked unconfirmed when NVD's version boundary is a date (`<2023-11-16`), or when NVD lists only the base release (`1.1.1`) and the component is a letter release of it (`1.1.1k`) or has a fourth number (`5.2.4` and `5.2.4.2`), or when it is not clear whether a suffix is a package revision or a pre-release (such as `1.2.3-1` with a `pkg:generic` PURL or none, or `<6.2.3-25426` as NVD's boundary for `6.2.3`) and the result depends on it; such findings still count toward the exit code. A finding that NVD lists only for a similarly named product has no fixed version, since that product's releases are not the component's. Add CPEs to your SBOM for better results.
- `--nvd` queries NVD for every component in addition to OSV.

NVD is rate-limited: about 6.5 seconds per request without an API key. A component with a CPE takes one or more requests for each CPE (up to 10 in total; more are reported as not checked), one without a CPE takes two (more for very long result lists). Set `SHIELDBOM_NVD_API_KEY` ([request a key](https://nvd.nist.gov/developers/request-an-api-key)) to make it roughly ten times faster.

**In online scans, a lookup failure that ShieldBOM detects is reported as an incomplete scan, not as "no vulnerabilities".** If any lookup fails (network error, rate limit, API error, result set too large to read completely) or a component cannot be queried, the scan is marked `SCAN INCOMPLETE` in every output format, the affected components are listed (the first 50 in reports, the first 10 on stderr, with a count of the rest), the exit code is 2, and the CRA report does not issue `PASS` for the vulnerability item. In SARIF this is reported as `invocations[].executionSuccessful: false` with a notification for each listed failed lookup. This only covers lookups that fail: a lookup that succeeds can still miss vulnerabilities, for example by keyword or CPE matching as described above.

This does not apply to `--offline`. An offline scan only knows what is in the local database snapshot and does not consult the CISA KEV catalogue or NVD. The snapshot holds the OSV.dev records of the packages `shieldbom db update` queries: 16 general-purpose packages from crates.io, PyPI, npm, Maven and Go (for example `pkg:cargo/openssl`, `pkg:npm/lodash`, `pkg:maven/org.apache.logging.log4j/log4j-core`). It has no C/C++ components: `pkg:generic`, `pkg:conan`, distribution packages and components without a PURL are not in it. A component is matched only when its PURL names exactly the same package as the record (the `openssl` crate is not the `pkg:generic/openssl` library), and only when its version is in the affected range; when the version cannot be compared with the record's data, the finding is marked unconfirmed. Components that are not in the snapshot are not checked; they are listed on stderr and in the JSON output (`not_in_snapshot`), and the SARIF output marks the scan as not complete (`scanComplete: false`, `executionSuccessful: false`, with a notification listing them; the exit code is not affected). Offline HTML and CRA reports and the badge do not show a clean result. Treat a clean offline result as "nothing found in the snapshot", not as a complete scan. The CRA report never issues `PASS` for the vulnerability item from an offline scan.

For offline/air-gapped environments:

```bash
shieldbom db update           # Download the snapshot (refresh it regularly)
shieldbom scan --offline product.spdx.json
```

`scan --offline` warns when the snapshot is 7 or more days old and stops at 30 days unless `--allow-stale` is given. A database created by ShieldBOM 0.3.7 or earlier cannot be used for offline scans; run `shieldbom db update` once after upgrading. To move a snapshot to another machine, use `shieldbom db export` and `shieldbom db import`; only import a database you exported yourself, because its contents decide what an offline scan reports. `scan --offline --db <FILE>` uses that database file instead of `~/.shieldbom/vuln.db` (the same checks apply, and a missing or unreadable file is an error).

## Usage

### `scan` -- Analyze an SBOM for vulnerabilities and license issues

```bash
# Basic scan (table output, severity >= medium)
shieldbom scan product.spdx.json

# JSON output for CI pipelines
shieldbom scan product.spdx.json --format json

# SARIF output for GitHub Code Scanning / IDE integration
shieldbom scan product.cdx.xml --format sarif > results.sarif

# Only fail on critical/high severity
shieldbom scan product.cdx.json --severity high

# Apply OpenVEX statements (repeat --vex for more files)
shieldbom scan product.cdx.json --vex product.openvex.json
```

#### OpenVEX (`--vex`)

A statement with the status `not_affected` or `fixed` sets a finding aside only when both are exactly the same as in the finding:

- the vulnerability ID (the statement's `name` or one of its `aliases`). ShieldBOM shows the CVE ID when a vulnerability has one, so name the CVE. The same goes for `affected`: ShieldBOM does not know that a GHSA ID and a CVE ID belong together unless a statement lists both
- the PURL of the component in the SBOM, including its version and qualifiers. The product's `identifiers.purl` is used, or its `@id` when that is a PURL. CPEs and hashes are not compared, and statements limited to `subcomponents` do not set anything aside

Such findings move to a separate section with the status, the reason and the author. They are no longer in the severity counts and do not affect the exit code.

A statement with the status `affected` or `under_investigation` keeps the finding, and is matched more loosely: PURL qualifiers and letter case are ignored, a PURL without a version is about every version, and `subcomponents` count too. Without any PURL it cannot be applied; stderr then shows a warning. The latest statement about a finding decides, across all files (`timestamp`; for a statement that keeps the finding, its own `last_updated` if that is later). When a statement that keeps the finding has the same time as one that sets it aside, the finding stays. `not_affected` and `fixed` statements dated in the future are not used. Pass only the latest version of each VEX document: a statement that was removed in a newer version still counts if you also pass the old one.

A file that ShieldBOM cannot use (not OpenVEX 0.2.0, or a field that ShieldBOM needs is missing or invalid) stops the scan with exit code 2. stderr shows how many statements named no finding.

**ShieldBOM does not check whether a statement is true, who wrote it, or a signature.** Only use VEX files you trust. The CRA report never issues `PASS` for the vulnerability item when a finding was set aside this way, and the badge is not green. In SARIF such findings are results with `suppressions`; whether a viewer hides them depends on the viewer.

CSAF and CycloneDX VEX are not supported.

### `validate` -- Check SBOM format and completeness

```bash
shieldbom validate vendor-sbom.cdx.json
```

### `db` -- Manage the local vulnerability database

```bash
# Download or update the vulnerability database
shieldbom db update

# Show database status
shieldbom db info
```

### Exit codes

| Code | Meaning |
|------|---------|
| 0 | No issues found above the severity threshold (findings set aside with `--vex` do not count) |
| 1 | Vulnerabilities or license conflicts detected |
| 2 | Input error (malformed SBOM or VEX file, missing file), or scan incomplete (one or more vulnerability lookups failed) -- takes precedence over 1 |

## Output Formats

**Table** (default) -- Human-readable summary in the terminal with severity counts and affected components.

**JSON** (`--format json`) -- Structured report for downstream tooling and dashboards.

**SARIF** (`--format sarif`) -- SARIF 2.1.0 for integration with GitHub Code Scanning, VS Code, and other SARIF-compatible tools.

**HTML** (`--format html`) -- A standalone report you can share.

**CRA** (`--format cra`) -- An HTML report mapped to EU CRA Annex I (see below).

## Why ShieldBOM?

Most SCA tools are built for web applications and container ecosystems. If you work with embedded software, you already know the gaps:

- **C/C++ supply chains are invisible.** Package managers like Conan and vcpkg have limited SBOM support. Vendor-provided binaries ship with no metadata. Most tools assume npm/pip/Maven dependency trees exist.
- **Air-gapped environments are common.** Factory build servers, automotive CI systems, and classified environments cannot phone home to a cloud API on every build.
- **Cost is a barrier.** Commercial tools with real embedded coverage are priced for large enterprises. ShieldBOM's core functionality is free and open source.

ShieldBOM is built for this reality: a single binary with no runtime dependencies, focused on the formats and workflows embedded teams actually use. For restricted networks it offers an offline mode, but its local snapshot currently covers only a small set of general-purpose packages and no C/C++ components, so offline results are partial (see Quick Start).

### EU Cyber Resilience Act (CRA)

The [EU Cyber Resilience Act (Regulation 2024/2847)](https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng) entered into force on 10 December 2024. The Article 14 obligation to report actively exploited vulnerabilities and severe incidents applies from **11 September 2026**, and the main manufacturer obligations apply from **11 December 2027**.

The regulation requires manufacturers to identify and document vulnerabilities and components of products with digital elements, including by drawing up an SBOM (Annex I, Part II). ShieldBOM assists with part of this work — specifically, the SBOM-based vulnerability identification and component documentation requirements. Full CRA compliance involves additional obligations beyond what any single tool can address.

`--format cra` renders an HTML report that maps your SBOM analysis onto CRA Annex I references, including a checklist with the evidence behind each Pass/Fail:

```bash
shieldbom scan sbom.spdx.json --format cra \
  --product-name "Smart Gateway" \
  --product-version "2.4.1" \
  --manufacturer "Acme Industrial GmbH" \
  --support-period "5 years from 2026-01-01" \
  --update-mechanism "Signed OTA updates over HTTPS" \
  > cra-report.html
```

The CRA options are optional, but if any of `--product-name`, `--product-version` or `--manufacturer` is missing, the CLI warns you and the report itself carries a **DRAFT — NOT FOR COMPLIANCE USE** banner. A report without product identification cannot serve as technical documentation under Annex VII.

**This report is an input to your compliance work, not a conformity assessment.** Conformity assessment is a legal procedure under Article 32 and Annex VIII, carried out by the manufacturer or a notified body — not by a tool. The report states this on its face, not just here.

Statuses are deliberately conservative:

| Status | Meaning |
|--------|---------|
| `PASS` | Determinable from the SBOM and satisfied |
| `FAIL` | Determinable from the SBOM and not satisfied |
| `REVIEW` | Findings exist that this tool cannot adjudicate — you decide |
| `N/A` | Not determinable from an SBOM; requires manufacturer attestation |

Two consequences worth knowing:

- **Severity is not exploitability.** Annex I, Part I, point (2)(a) concerns *known exploitable* vulnerabilities, so in an online scan a `PASS` is only issued when no known vulnerabilities were found, every lookup succeeded and no finding was set aside with `--vex`. A confirmed match listed in the [CISA KEV catalogue](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) is a `FAIL` unless a VEX statement sets it aside (the report still names it); other findings, findings set aside with `--vex`, and any incomplete scan, are `REVIEW`. With `--offline` the KEV catalogue is not consulted and lookup completeness is not tracked, so this item is always `REVIEW`; do not rely on an offline CRA report for it. A `PASS` means that the lookups found no known vulnerability, not that the product has none: lookups can miss vulnerabilities (see Quick Start).
- **Running a scan is not a process.** "Vulnerability handling process in place" is always `N/A`. Annex I, Part II requires remediation without delay and regular testing, which no single scan demonstrates.

## Roadmap

The CLI described above is what exists today. Work now goes into the accuracy of the lookups (fewer false positives and misses, and making it visible when a lookup was not possible).

Ideas that are **not scheduled**, and will only be picked up if users ask for them: Yocto/Buildroot integration, binary-to-SBOM generation, CI/CD integrations, a web dashboard. If one of these matters to you, please open an issue.

### Current limitations

- No binary/firmware SBOM generation
- Versions are compared as semver, with OpenSSL-style letter suffixes (`1.0.1g`) handled. NVD lookups also compare a fourth number (`1.2.3.4`); offline scans compare it for ecosystems such as Maven, and mark the finding unconfirmed where the record uses semver ranges. In NVD lookups, a fourth part that is not a number (`1.2.3.Final`, `1.2.3.rc1`) is read as the plain release (`1.2.3`), and the match is unconfirmed when NVD names a fourth number of that release. In NVD lookups, a package revision (`1.2.3-r0`, or `1.2.3-1` with a `pkg:deb` PURL) is read as that release and an epoch (`1:1.2.3-1`) is left out; fixes backported by a distribution are not known, so a CVE the distribution has already fixed can still be reported. A version that cannot be read (`9.2p1`, `1.2.3+dfsg-1`) is reported against every CVE that NVD returns for the component. With a CPE in the SBOM, NVD selects the CVEs by the CPE's version, so a CVE with a boundary such as `<7.1.1-44` can be missing for `7.1.1.43`. Date-based versions are not compared correctly
- License conflict rules are a built-in set; custom policies are not supported
- CRA report metadata is passed per invocation; there is no stored product profile
- No web UI or team features

## Check your own scanner

A scan that says "0 vulnerabilities" may simply not have been able to look anything up. The SBOMs in [`crates/shieldbom-cli/tests/fixtures/known-answer/`](crates/shieldbom-cli/tests/fixtures/known-answer/) contain components with known vulnerabilities (for example `pkg:generic/openssl@3.0.8`, which is affected by CVE-2023-2650). Run them through any scanner you use; if a known CVE does not appear and there is no warning, the scanner cannot see that kind of component.

## Contributing

Contributions are welcome. Here is how to get started:

```bash
git clone https://github.com/kazu11max17/shieldbom.git
cd shieldbom
cargo build
cargo test
```

Before submitting a PR:

1. Run `cargo fmt` and `cargo clippy`
2. Add tests for new functionality
3. Keep commits focused -- one logical change per commit

If you are unsure whether a change fits the project direction, open an issue first to discuss.

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE) for details.

### Vulnerability data

ShieldBOM looks up vulnerability data from [OSV.dev](https://osv.dev/), the [NVD](https://nvd.nist.gov/) and the [CISA Known Exploited Vulnerabilities catalogue](https://www.cisa.gov/known-exploited-vulnerabilities-catalog). This data is not part of this repository and is subject to the terms of its sources. OSV.dev records carry the license of the database they come from (many are CC-BY 4.0).

This product uses the NVD API but is not endorsed or certified by the NVD.

### Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this project by you, as defined in the Apache-2.0 license, shall be licensed under the same terms, without any additional terms or conditions.
