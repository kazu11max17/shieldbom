# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.4.0] - 2026-12-31

### Added
- `scan --vex <FILE>` reads OpenVEX 0.2.0 files (repeatable). Findings that a statement marks
  `not_affected` or `fixed`, with exactly the same vulnerability ID and versioned PURL, are listed in
  a separate section in every format, with the status, the reason and the author, and no longer
  count for the exit code. A later `affected` or `under_investigation` statement brings them back.
  The statements are not verified: the CRA report never shows `PASS` for the vulnerability item when
  a finding was set aside, and a CISA KEV entry that is set aside no longer makes it `FAIL` (its ID is
  still listed). CSAF is not supported. (#2)

### Fixed
- An SPDX package with several CPEs is now looked up in NVD under each of them (up to 10 names; more
  are reported as not checked). Only one was used, so a wrong guess gave 0 findings with no
  warning. Without an API key, each further name adds about 6.5 seconds to the scan. Some tools
  list guessed CPEs, so findings for another product can also appear.
- SPDX references of type `cpe22Type`, and reference types written as a URI
  (`http://spdx.org/rdf/references/cpe23Type`), are now read.
- SPDX tag-value: an `ExternalRef` with more than one space or a tab between its parts is now
  read. The CPE or PURL was dropped with no warning, and a CRA report could show `PASS` for the
  vulnerability check.
- A CPE whose version starts with `v` (`v3.0.7`) is now also looked up without it. NVD returned
  only a few of the CVEs for it.
- A CPE without a version (`*`) is now looked up with the component's version when ShieldBOM can
  read that version. NVD does not accept `*`, so the component was reported as not checked.
  Hardware CPEs are still reported as not checked.
- When a CPE names another version than the component itself (component `1.1.1i`, CPE `1.1.1f`),
  the component is now reported as not fully checked (exit code 2). CVEs could be missing with
  no warning (CVE-2021-3450 in this example). `1.1.1:i`, with the letter in the CPE's update
  field, counts as another version, because NVD looks it up as `1.1.1`. What follows the first
  `-`, `+` or `~` is not compared, and neither is a version that does not start with a number.

If your SBOM has such components, re-run the scan with this release and regenerate any CRA report.

### Changed
- JSON output: a component with several CPEs has the further ones in `other_cpes`, and findings set
  aside with `--vex` are in `vex_findings`.
- `shieldbom-core`: `Component` has a new public field, `other_cpes`, and `AnalysisReport` has
  `vex_findings`. Code that builds these structs directly has to set them.

## [0.3.12] - 2026-12-25

### Fixed
- A component without a name and without a CPE is no longer looked up in NVD, and is reported as
  not checked (exit code 2). The empty name matched unrelated products: one such component
  showed 3,835 findings (December 2026). An empty `cpe` field had a similar effect, since NVD
  returns all CVEs for it; it is now read as no CPE. If your SBOM has such components, re-run
  the scan and regenerate any CRA report.
- A CPE 2.2 URI in a CycloneDX SBOM (`cpe:/a:openssl:openssl:3.0.7`) is now looked up in NVD, as
  the CPE 2.3 name for the same product. NVD does not accept CPE 2.2, so the component was
  reported as not checked. A CPE 2.2 URI that cannot be read is still reported as not checked.
- A component looked up in NVD whose CPE has `-` ("not applicable") as the version, such as
  `cpe:2.3:a:openssl:openssl:-:*:*:*:*:*:*:*`, is now reported as not checked (exit code 2),
  with any findings that the lookup gives. The CVEs of the component's version are not found
  with such a CPE: OpenSSL 3.0.7 showed no findings and no warning (December 2026). `-` is the
  usual form for hardware (`cpe:2.3:h:...`), so an SBOM with hardware components can now end
  with exit code 2. If your SBOM has such CPEs, set the version in the CPE (for hardware, add a
  component with the CPE of the firmware and its version; the hardware component itself is still
  reported as not checked), re-run the scan and regenerate any CRA report: it could have marked
  the vulnerability check as passed.
- The scan list of the server (not published on crates.io) rejects a negative `limit` or
  `offset`. A negative `limit` returned all scans of the account instead of at most 100.

Thanks to @Pierre-Gronau-ndaal for reporting the empty name, the CPE 2.2 lookup and the scan
list in [#3](https://github.com/kazu11max17/shieldbom/pull/3); the fixes were written here from
the bug descriptions.

## [0.3.11] - 2026-12-24

### Fixed
- A CPE in the SBOM whose version has an epoch or a package revision (`1\:3.0.7-5.el9`) is now
  looked up in NVD without them (`3.0.7`). NVD does not know epochs and revisions. With
  `cpe:2.3:a:openssl:openssl:1\:3.0.7-5.el9` none of the 67 CVEs that NVD lists for OpenSSL
  3.0.7 were reported, and with `3.0.7-5.el9` 4 of them were missing (December 2026), with no
  warning in the scan result. When it is not clear whether the suffix is a revision or a
  pre-release, the CPE is looked up both with and without it, so the lookup takes longer. If
  your SBOM has such CPEs, re-run the scan with this release and regenerate any CRA report: it
  could show `PASS` or `REVIEW` with CVEs missing.
- The epoch of a Debian or RPM version (`1:3.0.7-5.el9`) is now left out when the version is
  compared with NVD's. A version with an epoch could not be read, so every CVE that NVD lists
  for the product was reported, most of them as confirmed. OpenSSL `1:3.0.7-5.el9` with a
  `pkg:rpm/centos` PURL showed 750 findings; it now shows 199 (67 confirmed, December 2026). A
  CRA report could show `FAIL` because of CVEs that do not apply to the version; if your SBOM
  has such versions, re-run the scan and regenerate the report. A version that cannot be read
  for another reason (such as `1.2.13+dfsg-1` or `9.2p1`) is still reported against every CVE
  that NVD returns for the component. Offline scans are not changed.
- A version that writes NVD's build number as a fourth part (ImageMagick `7.1.1-43` is
  `7.1.1.43` in Debian) is now reported as unconfirmed against a boundary such as `<7.1.1-44`.
  `7.1.1.43` was read as later than `7.1.1-44`, so CVE-2025-43965 was not reported, with no
  warning in the scan result. Against a boundary like `>=7.1.1-44` it was confirmed before. If
  your SBOM has such versions, re-run the scan and regenerate any CRA report. With a CPE in the
  SBOM, such a CVE can still be missing, since NVD selects the CVEs by the version in the CPE.

## [0.3.10] - 2026-12-24

If you ran an online scan with 0.3.9 or earlier, re-run it with this release or later and
regenerate any CRA report. The changes mostly concern components with a four-part version
(such as Rails `5.2.4.2`) or a suffix after a `-` (such as the package revisions `1.36.1-r0`
and `1.2.3-1`), but a component with a plain version is also affected when NVD's version
boundary has a fourth number or a suffix. This applies to every component looked up in NVD:
all of them with `--nvd`, and without it those that have no PURL, a PURL that OSV.dev does not
cover (`pkg:generic`, `pkg:github`, `pkg:apk` and others), or a `pkg:deb` PURL without an
`upstream` qualifier.

### Fixed
- NVD lookups now compare the fourth number of a version (`1.2.3.4`). It was ignored, so
  `5.2.4`, `5.2.4.2` and `5.2.4.3` were treated as the same version. A CVE fixed in Rails
  5.2.4.3 was not reported on 5.2.4 or 5.2.4.2, with no warning in the scan result, and a CVE
  that ends at `1.2.3.5` was reported on `1.2.3.9`. Thanks to @Pierre-Gronau-ndaal for
  reporting this in [#3](https://github.com/kazu11max17/shieldbom/pull/3); the fix itself was
  written here from the bug description.
- NVD lookups now read a package revision (Alpine `1.2.3-r0`, Debian `1.2.3-1`, RPM
  `1.2.3-150.el8`) as a build of that release. It was read as a pre-release, which comes before
  `1.2.3`: a CVE that starts at 1.2.3, or that NVD lists for 1.2.3 only, was not reported, with
  no warning in the scan result, and a CVE fixed in 1.2.3 was reported. OpenSSL `3.0.0-1` with a
  `pkg:generic` PURL and a CPE showed no findings at all, and the CRA report issued `PASS` for
  "Delivered without known exploitable vulnerabilities"; it now shows 80 unconfirmed findings
  (December 2026) and `REVIEW`. A suffix is read as a revision when it is `-r` and a number, or
  when the PURL is a distribution package (`pkg:apk`, `pkg:deb`, `pkg:rpm` and others). Suffixes
  that start with a word such as `rc` or `beta` are still pre-releases, and so is every suffix
  in ecosystems that use semver (`pkg:npm`, `pkg:cargo`, `pkg:golang`, `pkg:nuget` and others).
  Fixes backported by a distribution are not known to ShieldBOM, so a CVE the distribution has
  already fixed can still be reported.

### Changed
- When NVD names only the three-part release (`5.2.4`, or "up to and including 5.2.4"), a
  component at `5.2.4.2` is now reported as unconfirmed, since NVD does not say whether
  5.2.4.x is included. Both were confirmed before, so for a CVE in the CISA KEV catalogue
  the CRA report now issues `REVIEW` instead of `FAIL`.
- A component at `1.2.3` no longer matches a CVE that NVD lists only for `1.2.3.4`, or only
  from a later fourth number on (`>=1.2.3.1`). If your SBOM leaves out the fourth number, add
  it.
- A fourth part that is not a number (`5.2.4.Final`) cannot be ordered against `5.2.4.3`, so
  such a match is now unconfirmed.
- When it is not clear whether a suffix is a revision or a pre-release (such as `1.2.3-1` with
  `pkg:generic`, `pkg:pypi` or no PURL, or an RPM release like `1.2.3-0.1.rc1`), both are tried.
  A CVE that applies in only one of the two is reported as unconfirmed, and no fixed version is
  given when the two lead to different ones. Some of these were confirmed before, so for a CVE
  in the CISA KEV catalogue the CRA report now issues `REVIEW` instead of `FAIL`.
- When only NVD's boundary has a suffix that may be a revision (`<6.2.3-25426`), a component at
  `6.2.3` is now reported as unconfirmed, except in the semver ecosystems above. It was not
  reported, or, for a boundary like `>=6.2.3-1`, confirmed (`REVIEW` instead of `FAIL` in the
  CRA report, as above).

Offline scans are not changed by any of the above.

## [0.3.9] - 2026-12-21

### Changed
- `scan --db <FILE>` now requires `--offline`. It was accepted on online scans, which do not
  read a local database, and had no effect there.
- README: a "Vulnerability data" section with the sources, the NVD notice and the OSV.dev
  license note, and clearer wording on what a clean result and a CRA `PASS` mean.
- NVD lookups for components without a CPE now also search by CPE (`virtualMatchString`
  `cpe:2.3:a:<name>:<name>`, the name escaped as CPE 2.3 requires) in addition to the keyword
  search, and combine the results by CVE ID (#4). The keyword search only finds CVEs whose
  description contains the name: on OpenSSL 1.1.1k it missed CVE-2024-9143 and others. Both
  results go through the same product and version checks. If either lookup fails, the
  component is reported as a scan gap with the lookup named; the findings of the other lookup
  are still shown. Such components now take two NVD requests instead of one, so NVD scans of
  SBOMs without CPEs take about twice as long (about 6.5 seconds more per component without an
  API key). Components with a CPE are looked up as before. A name that cannot be written as
  a CPE (non-ASCII) gets the keyword search only.

### Fixed
- `scan --offline --db <FILE>` now uses that database file. The option was ignored and
  `~/.shieldbom/vuln.db` was always read. The file goes through the same checks as the default
  database (not found, unreadable, older format, no complete update, age) and names the file
  in its errors; a file that fails them stops the scan with exit code 2 (no complete update
  and age over 30 days: unless `--allow-stale`), with no fallback to the default database.
  Scans without `--db` are unchanged.
- SARIF output of an offline scan that could not check some components (not in the local
  database snapshot) no longer reports a complete scan. It now has `scanComplete: false` and
  `invocations[].executionSuccessful: false`, as for failed online lookups, an error
  notification listing those components (the first 50, with a count of the rest), and the
  full list in the run property `notInSnapshot`. The exit code is unchanged.
- An unconfirmed NVD finding that NVD lists only for a similarly named product (a language
  package such as the Ruby `openssl` gem, or a name continued with `.` or `-`) no longer
  gives that product's fix as the fixed version: OpenSSL 1.0.1f was told to upgrade to 2.0.0
  for CVE-2016-7798. The fixed version is now empty; NVD's range is still listed under
  `affected_versions`. Unconfirmed findings for the component's own product (a version range
  that cannot be compared, a letter release) keep the fixed version as before.
- The CRA report says "No fixed version known" instead of "No fix available" when a finding
  has no fixed version: an empty fixed version does not mean that no fix exists.
- NVD findings for a language package of the same name are no longer confirmed on a C/C++
  component (#4). The Ruby `openssl` gem's CVE-2016-7798 and CVE-2018-16395 were confirmed on
  OpenSSL, and the Ruby `zlib` gem's CVE-2026-27820 on zlib, because the product name was
  checked before the CPE's target software. They are now unconfirmed unless the component's
  PURL is of that ecosystem (`pkg:gem` for `ruby`, `pkg:npm` for `node.js`, ...). A component
  without a PURL that has the same name as such a package is also unconfirmed now.
- NVD version boundaries written as dates (`2023-11-16`) are no longer compared as versions
  (#4). `<2023-11-16` was read as an upper bound of 2023.0.0, so CVE-2023-6992 (Cloudflare's
  zlib fork) was confirmed on zlib 1.2.11 with "2023-11-16" as the fixed version. Such findings
  are now unconfirmed, and a date is not given as the fixed version (the NVD range itself is
  still listed under `affected_versions`).
- A letter release (OpenSSL `1.1.1k`) is no longer dropped when NVD lists only its base
  release with no update (`cpe:2.3:a:openssl:openssl:1.1.1:-`), as for CVE-2023-3446 (#4). It
  is now reported as unconfirmed, since the CPE does not say which letter releases are
  affected.
- The severity counts now include findings with no severity score or a CVSS score of 0.0
  (NONE), so they add up to the total number of findings (#4). The table summary line, the HTML and CRA report cards and the
  CRA evidence text show these as Unknown, and the JSON `stats` has a new `unknown` field.

## [0.3.8] - 2026-12-17

### Fixed
- Online scans no longer drop findings when an SBOM lists the same package name more than
  once. Findings were merged by component name and CVE only, so a second version of a package
  (for example `lodash` 4.17.15 and 4.17.21), or a package of the same name from another
  ecosystem (`pkg:npm/foo` and `pkg:pypi/foo`), lost its findings to the first one. Findings
  are now merged only within one component (same name, version and PURL), so OSV.dev and NVD
  results for the same component are still combined. `stats.components_with_vulns` now counts
  different versions of the same name separately (components that differ only in PURL are
  still counted once).
- The fixed version of an online OSV.dev finding is now taken only from the record's entries
  for the component's own package, and from the affected range that contains the component's
  version. Earlier versions took the first fix listed anywhere in the record, which could be
  another package's fix (Go `stdlib` instead of `golang.org/x/net`), another release branch
  (Django 2.2.21 for Django 3.2.0), another distribution release (a Debian 13 fix for a
  Debian 12 package) or a git commit hash. For distribution packages, whose versions ShieldBOM
  does not order, the fix is taken when the record has a single affected range for the
  release named by the PURL's `distro` qualifier (`debian-12`, `bookworm` or `12`); without a
  `distro` qualifier no fixed version is shown. When the fix cannot be determined, no fixed
  version is shown.
- `scan --offline` no longer matches components across ecosystems or by name prefix. In 0.3.7
  and earlier, a component was matched to every record whose package had the same name, so
  `pkg:generic/openssl` received the advisories for the Rust `openssl` crate, and
  `pkg:npm/lodash` also received those for `lodash.merge`. A component is now matched only to
  records for exactly the same package (PURL type, namespace and name).
- `scan --offline` now checks the component version against the affected version ranges of
  each record. In 0.3.7 and earlier, records without an explicit version list were reported
  for every version. When a version cannot be compared with the record's data (for example
  an unusual version string, or only commit ranges), the finding is marked unconfirmed.
- Offline findings now carry the severity, CVSS score and ID from the OSV.dev record, and the
  fixed version of the affected range that contains the component's version (none when the
  version was matched only by the record's version list, and never a commit hash). In 0.3.7
  and earlier, they were always of unknown severity and without a fixed version.

### Changed
- The local database has a new format. **After upgrading, run `shieldbom db update`**; until
  then `scan --offline` exits with status 2 and asks for it. `db update` converts an old
  database automatically by downloading its data again. `db import` still accepts an export
  from an older version, but an offline scan then asks for `db update` as well.
- `scan --offline` lists the components that are not in the local snapshot (no PURL, or a
  package `db update` does not download) on stderr and in the JSON output (`not_in_snapshot`).
  Such components were not checked. The exit code is not affected.
- `db info` shows the number of packages the snapshot covers instead of "Unique packages".
- If the local database file is not a readable SQLite file, `scan --offline` exits with status
  2 and `db update` stops, both saying to remove or replace the file. `db update` does not
  overwrite such a file.
- If reading the local database fails during an offline scan, the scan exits with status 2
  instead of 1.
- The "unconfirmed" note in all report formats no longer says the finding comes from NVD's
  data: unconfirmed findings can now also come from the offline database.

## [0.3.7] - 2026-12-17

### Security
- quick-xml 0.36 → 0.42, which fixes RUSTSEC-2026-0194 (quadratic time on tags with many
  attributes) and RUSTSEC-2026-0195 (unbounded memory for namespace declarations). CycloneDX
  XML files with more than 128 namespace bindings in scope are now rejected as a parse error
  (a limit set by quick-xml).
- rusqlite 0.31 → 0.44, which bundles SQLite 3.55.0 and fixes RUSTSEC-2026-0459
  (CVE-2026-119375 in the bundled SQLite). A local database created by 0.3.6 worked unchanged
  in our tests.

### Fixed
- CycloneDX XML: whitespace around a value is now removed also when it comes from a CDATA
  section or a character reference (for example `<name><![CDATA[ openssl ]]></name>` or
  `&#x20;`). In 0.3.6 and earlier, such values matched no vulnerabilities.
- `shieldbom db update` no longer reports success when lookups fail. If any OSV.dev lookup
  fails (for example, no network), it lists the failures and exits with status 2, and the
  database keeps the date of its last complete update. In 0.3.6 and earlier, a failed update
  printed "Database updated successfully." and marked the database as fresh, so
  `scan --offline` could run on old or empty data without a warning. A database that a
  failed update in 0.3.6 or earlier marked as fresh keeps that date until the next complete
  update, so run `shieldbom db update` once after upgrading.
- `shieldbom scan --offline` now exits with status 2 when the local database does not exist
  (it exited with 1, the same status as "vulnerabilities found"), or when the database has no
  record of a complete update (pass `--allow-stale` to use it anyway).
- `shieldbom db update` no longer sends ecosystem-wide queries, which OSV.dev rejects
  (`HTTP 400`) on every run.
- `shieldbom db update` now reads every page of an OSV.dev result. Earlier versions read
  only the first page; the packages it fetches did not return more than one page in our
  tests.

## [0.3.6] - 2026-12-16

### Security
- Updated dependencies to their latest semver-compatible versions, including rustls 0.23.49,
  rustls-webpki 0.103.17, hyper 1.13, tokio 1.54 and serde_json 1.0.157. `cargo audit` now
  reports 3 vulnerabilities instead of 26. The remaining ones are in quick-xml 0.36
  (RUSTSEC-2026-0194, RUSTSEC-2026-0195) and libsqlite3-sys 0.28 (RUSTSEC-2026-0459); fixing
  them needs major upgrades, which will come in a later release. Thanks to
  @Pierre-Gronau-ndaal for pointing out the advisories in
  [#3](https://github.com/kazu11max17/shieldbom/pull/3); the update itself was done here
  with `cargo update`.

## [0.3.5] - 2026-12-10

### Fixed
- **CycloneDX 1.5, 1.6 and 1.7 SBOMs are now shown with their own version.** They were
  already parsed, but the detected format was wrong in every output: JSON 1.6 was shown as
  "CycloneDX 1.5" and JSON 1.7 as "CycloneDX 1.4". XML files of every version were shown as
  "CycloneDX 1.4", because the version was read from a `specVersion` attribute that the
  CycloneDX XML schema does not have; it is now read from the namespace
  (`http://cyclonedx.org/schema/bom/1.x`). The JSON report's `format_detected` value changes
  accordingly (for example `CycloneDx17Json`, `CycloneDx16Xml`).
  ([#1](https://github.com/kazu11max17/shieldbom/issues/1))

### Changed
- README lists CycloneDX 1.6 and 1.7 as supported input formats, and says which fields are
  read.

## [0.3.4] - 2026-11-25

### Added
- Known-answer regression tests against the live OSV.dev, NVD and CISA KEV data (ignored by default).

### Fixed
- **The suggested fix version now comes from the affected range that contains the
  component's version.** When NVD lists one range per release line, earlier versions
  reported the fix of the first range, so OpenSSL 3.0.8 was told to "upgrade to 1.0.2zq"
  instead of 3.0.21. When no range is known to contain the version (for example, the
  range ends with "up to and including"), no fix version from another range is suggested.
  Findings themselves are unchanged.
- **A CVE that NVD lists only for a similarly named product is no longer confirmed.**
  Without a CPE in the SBOM, the product is matched by name. A CPE for a language package
  (`openssl.js` for node.js, `openssl_encrypt` for Python) or a name continued with `.` or
  `-` (`openssl-feedstock`) matched a component named `openssl` and was reported as
  confirmed. Such findings are now kept as unconfirmed. Names NVD extends with `_` (`linux`
  and `linux_kernel`, `confluence` and `confluence_server`) are still matched as before.
  The same applies when the component's version cannot be compared.
- **CVE records that NVD has rejected are no longer reported.** Withdrawn or duplicate
  records ("DO NOT USE THIS CANDIDATE NUMBER") showed up as unconfirmed findings.

## [0.3.3] - 2026-11-24

If you scanned components with OpenSSL-style versions, or whose NVD data uses them (such
as OpenSSL 1.0.x or 1.1.x), with 0.3.2 or earlier, re-run the scan and regenerate any CRA report.
Those versions could report findings outside the affected range, including a `FAIL` for
"Delivered without known exploitable vulnerabilities". This concerns the NVD lookup only.

### Fixed
- **OpenSSL-style versions with a letter (`1.0.1g`, `1.0.2zh`) are now compared
  correctly.** Earlier versions could not parse them and silently dropped such a boundary
  from NVD's version range, which widened the range. In November 2026, scanning OpenSSL
  3.0.8 reported 259 findings, among them CVEs fixed in 0.9.x and 1.0.x and Heartbleed
  (CVE-2014-0160, affecting 1.0.1 through 1.0.1f and 1.0.2-beta1), so the CRA report
  issued `FAIL` for "Delivered without known exploitable vulnerabilities". The same scan
  now reports 152 findings. Heartbleed is still reported on 1.0.1f.
- **Components whose own version has a letter (such as `1.0.1f`) are now checked against
  NVD's product and version data.** Earlier versions could not parse the version and
  reported every NVD match as confirmed, including CVEs for other products and other
  versions. In November 2026, a keyword scan of OpenSSL 1.0.1f went from 705 to 240
  findings.
- A version boundary that still cannot be parsed is no longer dropped: the finding is
  kept and marked unconfirmed instead of being reported as confirmed or not reported.
  If such a finding is listed in the CISA KEV catalogue, the CRA report issues `REVIEW`
  and names the CVE instead of `FAIL`. The unconfirmed label in every output format now
  covers both reasons (NVD has not analysed the CVE, or its version range could not be
  compared).

### Known limitations
- A letter after the last number is read as a later release, as OpenSSL uses it. For a
  project that writes a pre-release as a bare letter (`2.0b` for a beta of 2.0), a CVE
  fixed in 2.0 can be missed on `2.0b`.

## [0.3.2] - 2026-11-17

### Changed
- **NVD findings that could not be checked against product and version data are now
  marked unconfirmed.** A keyword search (components without a CPE) returns any CVE whose
  description mentions the name. When NVD has not analysed a CVE (awaiting analysis or
  deferred), it has no product or version data, and such CVEs were reported as plain
  findings. In the bundled sample in November 2026, 12 of 21 such findings concerned other
  products (for example software that bundles its own copy of cJSON or lwIP) or other
  versions. They are still reported and still count toward the exit code, but are now
  labelled in the table, HTML and CRA reports, SARIF (`"may affect"`,
  `properties.unconfirmed`) and JSON (`unconfirmed`, `stats.unconfirmed`).
- The CRA report no longer issues `FAIL` for "Delivered without known exploitable
  vulnerabilities" on the basis of an unconfirmed finding listed in the CISA KEV
  catalogue. It issues `REVIEW` and names the CVE. Other findings listed in the CISA KEV
  catalogue still produce `FAIL`.

## [0.3.1] - 2026-11-16

Everyone on 0.3.0 or earlier should upgrade. Those versions can report
"0 vulnerabilities" for components that have known vulnerabilities, and the CRA report
could issue `PASS` for "Delivered without known exploitable vulnerabilities" on that
basis. Re-run any scan and regenerate any CRA report produced with those versions.

### Fixed
- **OSV.dev lookups always failed for PURLs that carry a version.** The request sent
  the version both inside the PURL and as a separate field, which OSV.dev rejects with
  HTTP 400. The error was swallowed, so such components always showed 0 vulnerabilities.
  The version is now sent once.
- **Failed lookups are no longer reported as "no vulnerabilities" in online scans.**
  Network errors, rate limits (HTTP 429), HTTP 403 and other API errors from OSV.dev
  and NVD were only logged at a level hidden by default. With the network down, a scan
  printed "Found 0 vulnerabilities" and the CRA report issued `PASS` for "Delivered
  without known exploitable vulnerabilities". Failed and impossible lookups are now
  recorded: the scan is marked `SCAN INCOMPLETE` on stderr and in the table, JSON
  (`scan_gaps`), SARIF (`invocations[].executionSuccessful`, plus `scanComplete` and
  `scanGaps` properties), HTML and CRA outputs; the CRA item becomes `REVIEW`; the
  badge shows "scan incomplete"; and the exit code is 2.
- **Components OSV.dev has no data for were never matched by default.** `pkg:generic`
  components were sent only to OSV.dev, so the bundled firmware example showed
  0 vulnerabilities unless `--nvd` was passed. PURLs are now sent to OSV.dev only for
  ecosystems and distributions confirmed to be answered; everything else goes to NVD by
  default, including `pkg:generic`, `pkg:github`, `pkg:conan`, `pkg:apk` and
  distributions such as OpenWrt, Raspbian, CentOS and Fedora. The `distro` qualifier is
  no longer sent to OSV.dev, which returned nothing for spellings such as
  `distro=debian-12`. Results now cover all releases of the distribution, so some
  findings may already be fixed in the release you ship.
- **Debian and Ubuntu binary packages were never matched.** OSV.dev indexes these
  distributions by source package, so `libssl3`, `zlib1g`, `libc6` and similar returned
  0 vulnerabilities. A `pkg:deb` PURL with an `upstream` qualifier is now looked up by
  that source package; one without is also looked up in NVD, and if it still has no
  findings it is reported as unverified and the CRA report does not issue `PASS`.
- **Large result sets were silently cut off.** OSV.dev and NVD results are now read
  page by page. A result set too large to read completely marks the scan incomplete.
- **CISA KEV data was never applied.** The catalogue field `cveID` was read as `cveId`,
  so the catalogue failed to parse and no finding was ever flagged as known-exploited
  (and the CRA report never issued `FAIL` on that basis). The client now also sends a
  `User-Agent`, and keeps entries whose due date cannot be read. A KEV fetch failure
  with findings present marks the scan incomplete.
- **Offline scans could issue a CRA `PASS` and state that no finding is in the CISA KEV
  catalogue**, although `--offline` never consults it. The item is now always `REVIEW`
  for offline scans and the evidence says what was and was not checked. Offline HTML
  and CRA reports and the badge no longer show a clean result.
- HTML and CRA reports no longer show "No vulnerabilities found" for an incomplete scan.
- The badge showed a green "0 vulns" when all findings were medium, low or unscored.
  It now shows the number of findings in yellow.
- An unusable `SHIELDBOM_NVD_API_KEY` is reported instead of silently ignored.
- The CRA report footer printed "DISCLAIMER: DISCLAIMER:".

### Security
- **NVD query values were not URL-encoded.** Characters such as `+`, `#` and `&` in a
  component name or CPE changed the request (for example `libstdc++`), and a crafted
  SBOM could narrow the query to hide findings.
- Control characters in SBOM strings can no longer forge or overwrite lines in the
  list of failed lookups.

### Changed
- Exit code 2 now also means "scan incomplete" and takes precedence over 1.
- Scans of SBOMs with PURLs that OSV.dev does not cover are slower by default because
  they now query NVD (about 6.5 s per component without `SHIELDBOM_NVD_API_KEY`).
- Transient NVD failures (timeouts, HTTP 429, server errors) are retried up to twice,
  so a scan without network access takes longer to fail than before. After three
  consecutive failures to connect or to get a response in time, a data source is given
  up on and its remaining components are reported as not queried. A data source that is
  only very slow can therefore be given up on as well.
- `shieldbom-core`: `vuln::match_vulnerabilities` now returns `MatchOutcome`, and
  `AnalysisReport` has new public fields `scan_gaps` and `offline`.
- README example output replaced with real output.

### Known limitations
- `--offline` scans do not track lookup completeness and do not consult the CISA KEV
  catalogue. A clean offline result means nothing was found in the local snapshot.
  The snapshot generally has no data for `pkg:generic` components.
- NVD keyword search (used for components without a CPE) can return false positives
  and can miss vulnerabilities.
- `pkg:deb` PURLs without an `upstream` qualifier name a binary package, which OSV.dev
  does not index; NVD is queried as well, but vulnerabilities can still be missed.

## [0.3.0] - 2026-08-03

### Fixed
- **Corrected six wrong CRA references in the compliance report.** Annex I, Part I
  points (2)(a) and (2)(b) were swapped, so the "known exploitable vulnerabilities"
  and "secure by default" rows cited each other's requirement. Annex I, Part II has
  eight points, but the report referenced a "point 9" that does not exist. Annex VII
  points 3 and 4 were mismapped. Third-party component due diligence is Article 13(5),
  not 13(4).
- **"Vulnerability handling process in place" no longer reports Pass.** It was
  hardcoded, so a single scan certified an ongoing process that the tool cannot
  observe — Annex I, Part II requires remediation without delay and regular testing.
  It is now `N/A` with evidence stating that manufacturer attestation is required.
- **Severity is no longer used as a proxy for exploitability.** Annex I, Part I,
  point (2)(a) concerns *known exploitable* vulnerabilities, but the check passed
  whenever no critical or high findings existed, so medium and low findings passed
  silently. CISA KEV membership — already collected elsewhere in the codebase — now
  drives this verdict.
- **Third-party due diligence no longer uses license completeness as a proxy.**
  Article 13(5) is about components not compromising cybersecurity; a component with
  a missing license field is not evidence of that either way.
- **The report no longer calls itself a "Conformity Assessment".** That is a legal
  term under Article 32 and Annex VIII, performed by the manufacturer or a notified
  body. The section is now "CRA Essential Requirements — SBOM-derived Indicators".

### Added
- CRA report product identification: `--product-name`, `--product-version`,
  `--manufacturer`, `--support-period`, `--update-mechanism`. Previously these were
  hardcoded placeholders, which meant the report could not identify the product it
  described and so could not serve as technical documentation.
- A `REVIEW` status for findings the tool can report but must not adjudicate.
- A `DRAFT — NOT FOR COMPLIANCE USE` banner, shown whenever product identification
  is incomplete. It survives printing, because reports get circulated as PDFs.
- A scope note on the report itself stating that it is not a conformity assessment.
  The README is not distributed with the HTML, so the disclaimer has to travel with
  the document.
- `ProductMetadata` and `report::render_with_product()` in `shieldbom-core`.
  `render()` is unchanged.
- CISA KEV integration: `in_kev` on vulnerability matches, surfaced in table output.
- Local database staleness warning, with `--allow-stale` to override.
- `init` command for generating CI configuration.
- SARIF output metadata and an SVG badge (`--badge`).
- `aarch64-apple-darwin` release target.

### Changed
- The report footer disclaimer is now rendered from the shared `DISCLAIMER` constant
  instead of a copy in the template, so a revision cannot leave distributed HTML stale.
- `Product ID` in the report header is now `Report ID`; it was always a scan
  identifier, not a product identifier in the sense of Annex VII.
- Structured `AffectedVersions` in place of free-form strings.

### Security
- Input validation and ANSI escape sanitisation for values taken from SBOM files.

## [0.2.0] - 2026-04-04

### Changed
- Swapped crate names for crates.io: the CLI is now `shieldbom` and the library is
  `shieldbom-core`. `shieldbom-cli` 0.1.2 was yanked.
- `shieldbom-server` is marked `publish = false`.

## [0.1.2] - 2026-04-03

### Added
- Publish metadata for crates.io.
- A disclaimer on all report output.

### Security
- XXE protection in the CycloneDX XML parser.

## [0.1.1] - 2026-03-20

### Changed
- Removed the competitor comparison table from the README and revised the roadmap.
- Corrected `SECURITY.md` and `CONTRIBUTING.md`.

## [0.1.0] - 2026-03-19

### Added
- SBOM parsing: SPDX 2.3 (JSON, Tag-Value) and CycloneDX 1.4/1.5 (JSON, XML)
- Vulnerability matching via OSV.dev and NVD API 2.0
- CPE-based vulnerability lookup with CVSS severity scoring
- License conflict detection (copyleft detection, missing license warnings)
- SQLite-based offline vulnerability database (`db update` / `db info`)
- Multiple output formats: table (default), JSON, SARIF 2.1.0
- CLI commands: `scan`, `validate`, `db update`, `db info`
- Configurable severity threshold (`--severity`)
- Offline mode (`--offline`)
- Non-zero exit codes for CI/CD integration
- Example SBOM files for an IoT gateway firmware project
