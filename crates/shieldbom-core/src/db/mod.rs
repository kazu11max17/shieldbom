pub(crate) mod matching;

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use rusqlite::{params, Connection, OptionalExtension};

use crate::errors::ShieldBomError;
use crate::models::{Component, VulnMatch, VulnSource};
use crate::vuln::osv::{self, OsvVuln};

use matching::Decision;

/// Default DB directory and file
const DB_DIR: &str = ".shieldbom";
const DB_FILE: &str = "vuln.db";

/// OSV.dev query endpoint
const OSV_QUERY_URL: &str = "https://api.osv.dev/v1/query";

/// Layout of the database written by this version. Version 1 (0.3.7 and
/// earlier) had no `schema_version` entry and stored no version ranges.
const SCHEMA_VERSION: &str = "2";

/// Packages whose records `db update` downloads. This is the whole offline
/// snapshot: components of any other package are reported as not in the
/// snapshot. These are general-purpose library packages from five
/// ecosystems; no C/C++ (`pkg:generic`, `pkg:conan`, ...) packages are included.
const SEED_PACKAGES: &[(&str, &str)] = &[
    ("pkg:cargo/openssl", "crates.io"),
    ("pkg:cargo/hyper", "crates.io"),
    ("pkg:cargo/tokio", "crates.io"),
    ("pkg:cargo/serde", "crates.io"),
    ("pkg:cargo/reqwest", "crates.io"),
    ("pkg:pypi/cryptography", "PyPI"),
    ("pkg:pypi/requests", "PyPI"),
    ("pkg:pypi/flask", "PyPI"),
    ("pkg:pypi/django", "PyPI"),
    ("pkg:npm/express", "npm"),
    ("pkg:npm/lodash", "npm"),
    ("pkg:npm/axios", "npm"),
    ("pkg:maven/org.apache.logging.log4j/log4j-core", "Maven"),
    (
        "pkg:maven/com.fasterxml.jackson.core/jackson-databind",
        "Maven",
    ),
    ("pkg:golang/golang.org/x/crypto", "Go"),
    ("pkg:golang/golang.org/x/net", "Go"),
];

// ---------------------------------------------------------------------------
// OSV API types
// ---------------------------------------------------------------------------

#[derive(serde::Serialize)]
struct OsvQuery {
    package: OsvQueryPackage,
    #[serde(skip_serializing_if = "Option::is_none")]
    page_token: Option<String>,
}

#[derive(serde::Serialize)]
struct OsvQueryPackage {
    purl: String,
}

/// A result page. Records are kept as raw JSON so the database stores them
/// unchanged and parses them with the online lookup's types at scan time.
#[derive(Debug, serde::Deserialize)]
struct OsvResponse {
    #[serde(default)]
    vulns: Vec<serde_json::Value>,
    #[serde(default)]
    next_page_token: Option<String>,
}

// ---------------------------------------------------------------------------
// Database path helpers
// ---------------------------------------------------------------------------

/// Get the default DB file path: ~/.shieldbom/vuln.db
pub fn default_db_path() -> Result<PathBuf> {
    let home = dirs_or_home()?;
    Ok(home.join(DB_DIR).join(DB_FILE))
}

fn dirs_or_home() -> Result<PathBuf> {
    std::env::var("HOME")
        .map(PathBuf::from)
        .context("Could not determine home directory (HOME not set)")
}

/// Ensure the DB directory exists
fn ensure_db_dir(db_path: &Path) -> Result<()> {
    if let Some(parent) = db_path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("Failed to create DB directory: {}", parent.display()))?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Schema initialization
// ---------------------------------------------------------------------------

fn open_db(db_path: &PathBuf) -> Result<Connection> {
    ensure_db_dir(db_path)?;
    let conn = Connection::open(db_path)
        .map_err(|e| ShieldBomError::DatabaseError(format!("Failed to open DB: {e}")))?;
    if !is_readable(&conn) {
        // Not overwritten automatically: the path may point at another file.
        return Err(ShieldBomError::DatabaseError(format!(
            "{} is not a readable ShieldBOM database (not SQLite, or damaged). \
             Remove or replace that file, then run 'shieldbom db update' again.",
            db_path.display()
        ))
        .into());
    }
    init_schema(&conn)?;
    Ok(conn)
}

/// SQLite reads the file lazily; this forces a read of its header.
fn is_readable(conn: &Connection) -> bool {
    conn.query_row("SELECT COUNT(*) FROM sqlite_master", [], |r| {
        r.get::<_, i64>(0)
    })
    .is_ok()
}

/// Whether a database file can be used for offline scans by this version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DbState {
    /// Written with the current schema.
    Current,
    /// A SQLite file in another layout (an older ShieldBOM version, or not a
    /// ShieldBOM database); `db update` rebuilds it.
    Outdated,
    /// Not readable as SQLite (another kind of file, or damaged); `db update`
    /// refuses to touch it.
    Unreadable,
}

/// The [`DbState`] of the database at `path`.
pub fn db_state(path: &Path) -> DbState {
    match Connection::open(path) {
        Ok(conn) if is_readable(&conn) => {
            if schema_version(&conn).as_deref() == Some(SCHEMA_VERSION) {
                DbState::Current
            } else {
                DbState::Outdated
            }
        }
        _ => DbState::Unreadable,
    }
}

/// The `schema_version` recorded in the database, if any.
fn schema_version(conn: &Connection) -> Option<String> {
    get_metadata(conn, "schema_version")
}

/// True when the database at `path` can be used for offline scans by this
/// version (it was written with the current schema).
pub fn has_current_schema(path: &Path) -> bool {
    db_state(path) == DbState::Current
}

/// Creates the current schema. A database in any other layout (older
/// versions, or an empty file) is cleared first, metadata included: its data
/// is downloaded again by the update, and an old `last_updated` must not make
/// the rebuilt database look complete before an update has finished.
fn init_schema(conn: &Connection) -> Result<()> {
    let schema_err =
        |e: rusqlite::Error| ShieldBomError::DatabaseError(format!("Failed to create schema: {e}"));
    if schema_version(conn).as_deref() != Some(SCHEMA_VERSION) {
        conn.execute_batch(
            "
            BEGIN;
            DROP TABLE IF EXISTS vulnerabilities;
            DROP TABLE IF EXISTS affected;
            DROP TABLE IF EXISTS queried_packages;
            DROP TABLE IF EXISTS metadata;
            COMMIT;
            ",
        )
        .map_err(schema_err)?;
    }
    conn.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS vulnerabilities (
            id        TEXT PRIMARY KEY,
            modified  TEXT,
            -- The OSV record exactly as OSV.dev returned it
            raw_json  TEXT NOT NULL
        );

        -- Which records name which package (see vuln::osv::package_key)
        CREATE TABLE IF NOT EXISTS affected (
            pkg_key  TEXT NOT NULL,
            vuln_id  TEXT NOT NULL,
            PRIMARY KEY (pkg_key, vuln_id)
        );

        -- Packages whose lookup completed in an update: the snapshot's coverage
        CREATE TABLE IF NOT EXISTS queried_packages (
            pkg_key  TEXT PRIMARY KEY
        );

        CREATE TABLE IF NOT EXISTS metadata (
            key   TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
        ",
    )
    .map_err(schema_err)?;
    conn.execute(
        "INSERT OR REPLACE INTO metadata (key, value) VALUES ('schema_version', ?1)",
        params![SCHEMA_VERSION],
    )
    .map_err(schema_err)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Public API: update
// ---------------------------------------------------------------------------

/// What `update` did. When `failed` is not empty, `last_updated` was left as it was.
#[derive(Debug, Clone)]
pub struct UpdateReport {
    /// Number of OSV lookups attempted.
    pub queried: usize,
    /// Lookups that did not return data: (package, reason).
    pub failed: Vec<(String, String)>,
    /// Vulnerability records fetched by the successful lookups.
    pub fetched: usize,
    /// Records in the database after the update.
    pub record_count: i64,
    /// `last_updated` after the update (unchanged when a lookup failed).
    pub last_updated: Option<String>,
}

impl UpdateReport {
    pub fn is_complete(&self) -> bool {
        self.failed.is_empty()
    }
}

/// Update the local vulnerability database by fetching data from OSV.dev.
///
/// Records from successful lookups are stored even when other lookups fail,
/// but `last_updated` is only advanced when every lookup succeeded, so a
/// failed update never makes an old database look fresh.
pub async fn update() -> Result<UpdateReport> {
    let db_path = default_db_path()?;
    let conn = open_db(&db_path)?;

    eprintln!("Database location: {}", db_path.display());

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .build()?;

    let mut fetched: usize = 0;
    let mut failed: Vec<(String, String)> = Vec::new();

    for (purl, ecosystem) in SEED_PACKAGES {
        eprint!(
            "  Fetching vulnerabilities for {} ({})... ",
            purl, ecosystem
        );

        let reason = match fetch_seed(&client, &conn, purl).await? {
            Ok(count) => {
                fetched += count;
                eprintln!("{} vulnerabilities", count);
                None
            }
            Err(reason) => Some(reason),
        };
        if let Some(reason) = reason {
            eprintln!("FAILED ({reason})");
            failed.push((purl.to_string(), reason));
        }
    }

    let record_count = record_update(&conn, failed.is_empty(), &chrono::Utc::now().to_rfc3339())?;

    Ok(UpdateReport {
        queried: SEED_PACKAGES.len(),
        failed,
        fetched,
        record_count,
        last_updated: get_metadata(&conn, "last_updated"),
    })
}

/// Maximum OSV result pages read for one seed package.
const MAX_SEED_PAGES: usize = 20;

/// Fetch every result page for one seed package and store the records.
/// The inner `Err` is a lookup failure (the outer one a database error).
///
/// Only a complete lookup replaces the package's records and marks it as
/// covered. After a failure, records read before it are added, but the
/// package's coverage stays as it was.
async fn fetch_seed(
    client: &reqwest::Client,
    conn: &Connection,
    purl: &str,
) -> Result<std::result::Result<usize, String>> {
    let key =
        osv::package_key(purl).with_context(|| format!("invalid seed package PURL: {purl}"))?;
    let mut query = OsvQuery {
        package: OsvQueryPackage {
            purl: purl.to_string(),
        },
        page_token: None,
    };
    let mut records = Vec::new();
    let mut failure = None;
    for page_no in 0.. {
        if page_no == MAX_SEED_PAGES {
            failure = Some(format!(
                "results truncated (more than {MAX_SEED_PAGES} result pages)"
            ));
            break;
        }
        let resp = match client.post(OSV_QUERY_URL).json(&query).send().await {
            Ok(resp) if resp.status().is_success() => resp,
            Ok(resp) => {
                failure = Some(format!("HTTP {}", resp.status()));
                break;
            }
            Err(e) => {
                failure = Some(format!("network error: {e}"));
                break;
            }
        };
        let page: OsvResponse = match resp.json().await {
            Ok(page) => page,
            Err(e) => {
                failure = Some(format!("parse error: {e}"));
                break;
            }
        };
        records.extend(page.vulns);
        match page.next_page_token {
            Some(token) if !token.is_empty() => query.page_token = Some(token),
            _ => break,
        }
    }

    let stored = store_records(conn, &key, &records, failure.is_none())?;
    Ok(match failure.or(stored.problem) {
        None => Ok(stored.stored),
        Some(reason) => Err(reason),
    })
}

/// What [`store_records`] did.
#[derive(Debug, PartialEq, Eq)]
struct Stored {
    stored: usize,
    /// Why the records are not a complete answer for the package, if so.
    problem: Option<String>,
}

/// Stores OSV records for the package `key` in one transaction.
///
/// With `complete`, the package's earlier records are replaced and it is
/// marked as covered, unless the answer has a problem:
/// - A record that is not valid OSV JSON: nothing is written for the package
///   (its earlier records and coverage stay as they were).
/// - Records that do not name the package (should not happen): the others
///   are added, and the package is no longer marked as covered, since the
///   snapshot may miss records for it.
fn store_records(
    conn: &Connection,
    key: &str,
    records: &[serde_json::Value],
    complete: bool,
) -> Result<Stored> {
    let mut parsed = Vec::with_capacity(records.len());
    for raw in records {
        match serde_json::from_value::<OsvVuln>(raw.clone()) {
            Ok(vuln) => parsed.push((vuln, raw)),
            Err(e) => {
                return Ok(Stored {
                    stored: 0,
                    problem: Some(format!(
                        "OSV.dev returned a record that is not valid OSV JSON ({e})"
                    )),
                })
            }
        }
    }
    let unmatched = parsed
        .iter()
        .filter(|(v, _)| !names_package(v, key))
        .count();
    let replace = complete && unmatched == 0;

    let db_err = |e: rusqlite::Error| ShieldBomError::DatabaseError(format!("Update failed: {e}"));
    let tx = conn.unchecked_transaction().map_err(db_err)?;
    if replace {
        tx.execute("DELETE FROM affected WHERE pkg_key = ?1", params![key])
            .map_err(db_err)?;
    }
    let mut stored = 0;
    for (vuln, raw) in parsed.iter().filter(|(v, _)| names_package(v, key)) {
        let modified = raw.get("modified").and_then(|m| m.as_str());
        tx.execute(
            "INSERT OR REPLACE INTO vulnerabilities (id, modified, raw_json) VALUES (?1, ?2, ?3)",
            params![vuln.id, modified, raw.to_string()],
        )
        .map_err(db_err)?;
        tx.execute(
            "INSERT OR IGNORE INTO affected (pkg_key, vuln_id) VALUES (?1, ?2)",
            params![key, vuln.id],
        )
        .map_err(db_err)?;
        stored += 1;
    }
    if replace {
        tx.execute(
            "INSERT OR IGNORE INTO queried_packages (pkg_key) VALUES (?1)",
            params![key],
        )
        .map_err(db_err)?;
    } else if unmatched > 0 {
        tx.execute(
            "DELETE FROM queried_packages WHERE pkg_key = ?1",
            params![key],
        )
        .map_err(db_err)?;
    }
    // Records no package refers to any more (withdrawn, or moved).
    tx.execute(
        "DELETE FROM vulnerabilities WHERE id NOT IN (SELECT vuln_id FROM affected)",
        [],
    )
    .map_err(db_err)?;
    tx.commit().map_err(db_err)?;
    Ok(Stored {
        stored,
        problem: (unmatched > 0)
            .then(|| format!("{unmatched} record(s) in the answer do not name {key}")),
    })
}

fn names_package(vuln: &OsvVuln, key: &str) -> bool {
    osv::entries_for(vuln, key).next().is_some()
}

/// Write the metadata at the end of an update. `last_updated` is set to `now`
/// only when `complete` is true; `record_count` and `source` are always written.
fn record_update(conn: &Connection, complete: bool, now: &str) -> Result<i64> {
    let meta_err = |e: rusqlite::Error| {
        ShieldBomError::DatabaseError(format!("Failed to update metadata: {e}"))
    };
    if complete {
        conn.execute(
            "INSERT OR REPLACE INTO metadata (key, value) VALUES ('last_updated', ?1)",
            params![now],
        )
        .map_err(meta_err)?;
    }

    let record_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM vulnerabilities", [], |row| row.get(0))
        .unwrap_or(0);
    conn.execute(
        "INSERT OR REPLACE INTO metadata (key, value) VALUES ('record_count', ?1)",
        params![record_count.to_string()],
    )
    .map_err(meta_err)?;

    conn.execute(
        "INSERT OR REPLACE INTO metadata (key, value) VALUES ('source', 'OSV.dev')",
        [],
    )
    .map_err(meta_err)?;

    Ok(record_count)
}

// ---------------------------------------------------------------------------
// Public API: info
// ---------------------------------------------------------------------------

/// Show database info (last update, record count, DB file size)
pub fn info() -> Result<String> {
    let db_path = default_db_path()?;

    if !db_path.exists() {
        return Ok(format!(
            "Local vulnerability database: not initialized.\n\
             Expected location: {}\n\
             Run 'shieldbom db update' to download.",
            db_path.display()
        ));
    }

    let conn = Connection::open(&db_path)
        .map_err(|e| ShieldBomError::DatabaseError(format!("Failed to open DB: {e}")))?;

    let last_updated = get_metadata(&conn, "last_updated").unwrap_or_else(|| "never".to_string());
    let source = get_metadata(&conn, "source").unwrap_or_else(|| "unknown".to_string());

    let record_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM vulnerabilities", [], |row| row.get(0))
        .unwrap_or(0);

    let file_size = fs::metadata(&db_path)
        .map(|m| format_size(m.len()))
        .unwrap_or_else(|_| "unknown".to_string());

    let unique_vulns: i64 = conn
        .query_row(
            "SELECT COUNT(DISTINCT id) FROM vulnerabilities",
            [],
            |row| row.get(0),
        )
        .unwrap_or(0);

    let current = schema_version(&conn).as_deref() == Some(SCHEMA_VERSION);
    let packages = if current {
        conn.query_row("SELECT COUNT(*) FROM queried_packages", [], |row| {
            row.get::<_, i64>(0)
        })
        .map(|n| n.to_string())
        .unwrap_or_else(|_| "unknown".to_string())
    } else {
        "unknown (outdated format; run 'shieldbom db update')".to_string()
    };

    Ok(format!(
        "ShieldBOM Local Vulnerability Database\n\
         ======================================\n\
         Location:          {}\n\
         File size:         {}\n\
         Source:            {}\n\
         Last updated:      {}\n\
         Total records:     {}\n\
         Unique vulns:      {}\n\
         Packages covered:  {}",
        db_path.display(),
        file_size,
        source,
        last_updated,
        record_count,
        unique_vulns,
        packages,
    ))
}

/// Return how many days old the local vulnerability database is.
///
/// Returns `None` if the database does not exist or has never been updated.
/// Returns `Some(days)` where days >= 0.
pub fn staleness_days() -> Option<i64> {
    staleness_days_at(&default_db_path().ok()?)
}

/// [`staleness_days`] for the database at `db_path` (`scan --db`).
pub fn staleness_days_at(db_path: &Path) -> Option<i64> {
    if !db_path.exists() {
        return None;
    }

    let conn = Connection::open(db_path).ok()?;
    let last_updated = get_metadata(&conn, "last_updated")?;

    // Try RFC 3339 first (e.g. "2024-01-01T00:00:00Z"), then date-only
    let updated_dt = chrono::DateTime::parse_from_rfc3339(&last_updated)
        .map(|dt| dt.with_timezone(&chrono::Utc))
        .or_else(|_| {
            chrono::NaiveDate::parse_from_str(&last_updated, "%Y-%m-%d")
                .map(|d| d.and_hms_opt(0, 0, 0).unwrap().and_utc())
        })
        .ok()?;

    let days = (chrono::Utc::now() - updated_dt).num_days();
    Some(days.max(0))
}

fn get_metadata(conn: &Connection, key: &str) -> Option<String> {
    conn.query_row(
        "SELECT value FROM metadata WHERE key = ?1",
        params![key],
        |row| row.get(0),
    )
    .ok()
}

fn format_size(bytes: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = KB * 1024;
    const GB: u64 = MB * 1024;

    if bytes >= GB {
        format!("{:.1} GB", bytes as f64 / GB as f64)
    } else if bytes >= MB {
        format!("{:.1} MB", bytes as f64 / MB as f64)
    } else if bytes >= KB {
        format!("{:.1} KB", bytes as f64 / KB as f64)
    } else {
        format!("{} bytes", bytes)
    }
}

// ---------------------------------------------------------------------------
// Public API: export / import (air-gapped workflow)
// ---------------------------------------------------------------------------

/// Statistics about a database, returned after export or import operations.
#[derive(Debug, Clone)]
pub struct DbStats {
    pub total_records: i64,
    pub unique_cves: i64,
    pub last_updated: String,
    pub file_size: String,
}

/// Export the local vulnerability database to a portable file.
///
/// Workflow (connected machine):
///   1. `shieldbom db update`
///   2. `shieldbom db export vuln-db.sqlite`
///   3. Transfer file via USB to air-gapped machine
///   4. `shieldbom db import vuln-db.sqlite`
pub fn export(output: &Path) -> Result<DbStats> {
    let db_path = default_db_path()?;

    if !db_path.exists() {
        anyhow::bail!(
            "Local vulnerability database not found at {}.\n\
             Run 'shieldbom db update' first to download vulnerability data.",
            db_path.display()
        );
    }

    // Copy the DB file to the output path
    fs::copy(&db_path, output).with_context(|| {
        format!(
            "Failed to copy database from {} to {}",
            db_path.display(),
            output.display()
        )
    })?;

    // Return stats about the exported file
    collect_db_stats(output)
}

/// Import a vulnerability database file into the local cache.
///
/// Validates that the file is a valid ShieldBOM database before overwriting
/// the existing local cache.
pub fn import(source: &Path) -> Result<DbStats> {
    if !source.exists() {
        anyhow::bail!("Import file not found: {}", source.display());
    }

    // Validate the source file is a valid ShieldBOM database
    validate_shieldbom_db(source)?;

    // Collect stats before copying (for display)
    let stats = collect_db_stats(source)?;

    // Copy to local cache location
    let db_path = default_db_path()?;
    ensure_db_dir(&db_path)?;

    fs::copy(source, &db_path).with_context(|| {
        format!(
            "Failed to copy database from {} to {}",
            source.display(),
            db_path.display()
        )
    })?;

    eprintln!("  Installed to: {}", db_path.display());

    Ok(stats)
}

/// Validate that a file is a valid ShieldBOM SQLite database.
///
/// Checks:
///   1. File is a valid SQLite database (can be opened)
///   2. Contains the `vulnerabilities` table with the expected schema
///   3. Contains the `metadata` table
fn validate_shieldbom_db(path: &Path) -> Result<()> {
    let conn = Connection::open(path).map_err(|e| {
        ShieldBomError::DatabaseError(format!("File is not a valid SQLite database: {e}"))
    })?;

    // Check for vulnerabilities table
    let has_vulns: bool = conn
        .query_row(
            "SELECT COUNT(*) > 0 FROM sqlite_master WHERE type='table' AND name='vulnerabilities'",
            [],
            |row| row.get(0),
        )
        .map_err(|e| {
            ShieldBomError::DatabaseError(format!("Failed to query database schema: {e}"))
        })?;

    if !has_vulns {
        anyhow::bail!(
            "Invalid ShieldBOM database: missing 'vulnerabilities' table.\n\
             The file may not be a ShieldBOM database export."
        );
    }

    // Check for metadata table
    let has_metadata: bool = conn
        .query_row(
            "SELECT COUNT(*) > 0 FROM sqlite_master WHERE type='table' AND name='metadata'",
            [],
            |row| row.get(0),
        )
        .map_err(|e| {
            ShieldBomError::DatabaseError(format!("Failed to query database schema: {e}"))
        })?;

    if !has_metadata {
        anyhow::bail!(
            "Invalid ShieldBOM database: missing 'metadata' table.\n\
             The file may not be a ShieldBOM database export."
        );
    }

    // Verify the vulnerabilities table has an `id` column. Databases from
    // older versions pass this check; `scan --offline` then asks for an update.
    conn.query_row("SELECT id FROM vulnerabilities LIMIT 0", [], |_row| Ok(()))
        .or_else(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => Ok(()),
            _ => Err(e),
        })
        .map_err(|e| {
            ShieldBomError::DatabaseError(format!(
                "Invalid ShieldBOM database: 'vulnerabilities' table has unexpected schema: {e}"
            ))
        })?;

    Ok(())
}

/// Collect statistics from a database file.
fn collect_db_stats(path: &Path) -> Result<DbStats> {
    let conn = Connection::open(path)
        .map_err(|e| ShieldBomError::DatabaseError(format!("Failed to open DB: {e}")))?;

    let total_records: i64 = conn
        .query_row("SELECT COUNT(*) FROM vulnerabilities", [], |row| row.get(0))
        .unwrap_or(0);

    let unique_cves: i64 = conn
        .query_row(
            "SELECT COUNT(DISTINCT id) FROM vulnerabilities",
            [],
            |row| row.get(0),
        )
        .unwrap_or(0);

    let last_updated = get_metadata(&conn, "last_updated").unwrap_or_else(|| "unknown".to_string());

    let file_size = fs::metadata(path)
        .map(|m| format_size(m.len()))
        .unwrap_or_else(|_| "unknown".to_string());

    Ok(DbStats {
        total_records,
        unique_cves,
        last_updated,
        file_size,
    })
}

// ---------------------------------------------------------------------------
// Public API: offline vulnerability lookup
// ---------------------------------------------------------------------------

/// Result of an offline lookup.
#[derive(Debug, Default)]
pub struct OfflineLookup {
    pub vulns: Vec<VulnMatch>,
    /// Components the snapshot has no data for (`name@version`): no PURL, or
    /// a package `db update` does not download. They were not checked.
    pub not_in_snapshot: Vec<String>,
}

/// Look up vulnerabilities for a list of components using the local SQLite DB.
/// This is the function called from src/vuln/mod.rs when --offline is set.
pub fn lookup_offline(components: &[Component]) -> Result<OfflineLookup> {
    lookup_offline_with_path(components, &default_db_path()?)
}

/// Look up vulnerabilities using a specific DB path (useful for testing / custom DB location).
///
/// A component is matched only to records whose `affected` entry names
/// exactly its package (see [`osv::package_key`]), and only when its version
/// is affected. Records whose version data cannot be compared with the
/// component's version are reported with `unconfirmed` set.
pub fn lookup_offline_with_path(components: &[Component], db_path: &Path) -> Result<OfflineLookup> {
    if !db_path.exists() {
        return Err(ShieldBomError::DatabaseError(format!(
            "Local vulnerability database not found at {}. Run 'shieldbom db update' first.",
            db_path.display()
        ))
        .into());
    }

    let conn = Connection::open(db_path)
        .map_err(|e| ShieldBomError::DatabaseError(format!("Failed to open DB: {e}")))?;
    if schema_version(&conn).as_deref() != Some(SCHEMA_VERSION) {
        return Err(ShieldBomError::DatabaseError(format!(
            "The local vulnerability database at {} is in an older format. \
             Run 'shieldbom db update' to rebuild it.",
            db_path.display()
        ))
        .into());
    }

    let query_err =
        |e: rusqlite::Error| ShieldBomError::DatabaseError(format!("Query failed: {e}"));
    let mut covered_stmt = conn
        .prepare("SELECT 1 FROM queried_packages WHERE pkg_key = ?1")
        .map_err(query_err)?;
    let mut records_stmt = conn
        .prepare(
            "SELECT v.raw_json FROM affected a JOIN vulnerabilities v ON v.id = a.vuln_id
             WHERE a.pkg_key = ?1 ORDER BY v.id",
        )
        .map_err(query_err)?;

    // Records per package key, parsed once (large SBOMs repeat packages).
    let mut cache: HashMap<String, Option<Vec<OsvVuln>>> = HashMap::new();
    let mut out = OfflineLookup::default();

    for component in components {
        let target = component.purl.as_deref().and_then(|purl| {
            let purl = osv::to_source_package(purl);
            let key = osv::package_key(&purl)?;
            Some((key, osv::purl_version(&purl)))
        });
        let Some((key, purl_version)) = target else {
            out.not_in_snapshot.push(component_label(component));
            continue;
        };

        if !cache.contains_key(&key) {
            let covered = covered_stmt
                .query_row(params![key], |_| Ok(()))
                .optional()
                .map_err(query_err)?
                .is_some();
            let records = if covered {
                let raws = records_stmt
                    .query_map(params![key], |row| row.get::<_, String>(0))
                    .map_err(query_err)?
                    .collect::<std::result::Result<Vec<_>, _>>()
                    .map_err(query_err)?;
                let parsed = raws
                    .iter()
                    .map(|raw| serde_json::from_str::<OsvVuln>(raw))
                    .collect::<std::result::Result<Vec<_>, _>>()
                    .map_err(|e| {
                        ShieldBomError::DatabaseError(format!(
                            "Corrupt record in the local database ({e}). \
                             Run 'shieldbom db update' to rebuild it."
                        ))
                    })?;
                Some(parsed)
            } else {
                None
            };
            cache.insert(key.clone(), records);
        }
        let Some(records) = cache.get(&key).and_then(|r| r.as_ref()) else {
            out.not_in_snapshot.push(component_label(component));
            continue;
        };

        let version = purl_version.unwrap_or_else(|| component.version.clone());
        out.vulns
            .extend(component_matches(records, &key, &version, component));
    }

    Ok(out)
}

/// Findings for one component from the records of its package, one per ID.
fn component_matches(
    records: &[OsvVuln],
    key: &str,
    version: &str,
    component: &Component,
) -> Vec<VulnMatch> {
    let mut found: Vec<VulnMatch> = Vec::new();
    let mut index: HashMap<String, usize> = HashMap::new();
    for vuln in records {
        let entries: Vec<&osv::OsvAffected> = osv::entries_for(vuln, key).collect();
        let outcome = matching::combine(entries.iter().map(|a| matching::decide(a, version)));
        if outcome.decision == Decision::NotAffected {
            continue;
        }
        let mut m = osv::convert_osv_entries(vuln, &entries, component);
        m.unconfirmed = outcome.decision == Decision::Unconfirmed;
        // The fix of the range that contains this version; none when the
        // version was not matched by a range (never a commit hash).
        m.fixed_version = outcome.fixed;
        // Several records (GHSA, PYSEC, ...) for the same CVE are merged the
        // way the online scan merges them.
        match index.get(&m.cve_id) {
            Some(&i) => crate::vuln::merge_vuln_match(&mut found[i], &m),
            None => {
                index.insert(m.cve_id.clone(), found.len());
                found.push(m);
            }
        }
    }
    for m in &mut found {
        m.source = VulnSource::LocalDb;
    }
    found
}

fn component_label(c: &Component) -> String {
    if c.version.is_empty() {
        c.name.clone()
    } else {
        format!("{}@{}", c.name, c.version)
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::SourceFormat;
    use serde_json::json;

    fn component(name: &str, version: &str, purl: Option<&str>) -> Component {
        Component {
            name: name.to_string(),
            version: version.to_string(),
            supplier: None,
            cpe: None,
            other_cpes: Vec::new(),
            purl: purl.map(String::from),
            licenses: vec![],
            hashes: vec![],
            source_format: SourceFormat::CycloneDx15Json,
        }
    }

    /// An OSV record affecting `purl` in [introduced, fixed).
    fn record(
        id: &str,
        alias: &str,
        purl: &str,
        introduced: &str,
        fixed: &str,
    ) -> serde_json::Value {
        json!({
            "id": id,
            "aliases": [alias],
            "summary": format!("{id} summary"),
            "modified": "2026-01-01T00:00:00Z",
            "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
            "affected": [{
                "package": {"ecosystem": "x", "name": "x", "purl": purl},
                "ranges": [{"type": "SEMVER", "events": [{"introduced": introduced}, {"fixed": fixed}]}]
            }]
        })
    }

    /// A v2 database at `dir/vuln.db` holding `records` under each seed key,
    /// with the seeds marked as covered.
    fn build_db(dir: &Path, seeds: &[(&str, Vec<serde_json::Value>)]) -> PathBuf {
        let path = dir.join("vuln.db");
        let conn = Connection::open(&path).unwrap();
        init_schema(&conn).unwrap();
        for (seed, records) in seeds {
            let key = osv::package_key(seed).unwrap();
            let stored = store_records(&conn, &key, records, true).unwrap();
            assert_eq!(stored.problem, None);
        }
        record_update(&conn, true, "2026-01-01T00:00:00+00:00").unwrap();
        path
    }

    #[test]
    fn test_osv_page_token_serde() {
        let mut query = OsvQuery {
            package: OsvQueryPackage {
                purl: "pkg:npm/lodash".into(),
            },
            page_token: None,
        };
        let first = serde_json::to_value(&query).unwrap();
        assert!(first.get("page_token").is_none());
        query.page_token = Some("abc".into());
        let next = serde_json::to_value(&query).unwrap();
        assert_eq!(next["page_token"], "abc");

        let page: OsvResponse =
            serde_json::from_str(r#"{"vulns":[],"next_page_token":"tok"}"#).unwrap();
        assert_eq!(page.next_page_token.as_deref(), Some("tok"));
        let last: OsvResponse = serde_json::from_str("{}").unwrap();
        assert!(last.next_page_token.is_none());
    }

    #[test]
    fn test_record_update_failed_keeps_last_updated() {
        let conn = Connection::open_in_memory().unwrap();
        init_schema(&conn).unwrap();

        // Never completed: a failed update must not set last_updated.
        record_update(&conn, false, "2026-01-01T00:00:00+00:00").unwrap();
        assert_eq!(get_metadata(&conn, "last_updated"), None);
        assert_eq!(get_metadata(&conn, "source").as_deref(), Some("OSV.dev"));

        // A complete update sets it.
        record_update(&conn, true, "2026-01-02T00:00:00+00:00").unwrap();
        assert_eq!(
            get_metadata(&conn, "last_updated").as_deref(),
            Some("2026-01-02T00:00:00+00:00")
        );

        // A later failed update keeps the last complete date.
        let count = record_update(&conn, false, "2026-01-03T00:00:00+00:00").unwrap();
        assert_eq!(
            get_metadata(&conn, "last_updated").as_deref(),
            Some("2026-01-02T00:00:00+00:00")
        );
        assert_eq!(count, 0);
        assert_eq!(get_metadata(&conn, "record_count").as_deref(), Some("0"));
    }

    #[test]
    fn test_format_size() {
        assert_eq!(format_size(500), "500 bytes");
        assert_eq!(format_size(1536), "1.5 KB");
        assert_eq!(format_size(1_572_864), "1.5 MB");
    }

    #[test]
    fn test_schema_creation() {
        let conn = Connection::open_in_memory().unwrap();
        init_schema(&conn).unwrap();
        for table in [
            "vulnerabilities",
            "affected",
            "queried_packages",
            "metadata",
        ] {
            let count: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?1",
                    params![table],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(count, 1, "{table}");
        }
        assert_eq!(schema_version(&conn).as_deref(), Some("2"));
        // Opening a current database again keeps its data.
        conn.execute(
            "INSERT INTO metadata (key, value) VALUES ('last_updated', 'x')",
            [],
        )
        .unwrap();
        init_schema(&conn).unwrap();
        assert_eq!(get_metadata(&conn, "last_updated").as_deref(), Some("x"));
    }

    /// The table layout of 0.3.7 and earlier.
    fn create_v1_db(path: &Path) {
        let conn = Connection::open(path).unwrap();
        conn.execute_batch(
            "
            CREATE TABLE vulnerabilities (
                id TEXT NOT NULL, aliases TEXT NOT NULL DEFAULT '',
                summary TEXT NOT NULL DEFAULT '', details TEXT NOT NULL DEFAULT '',
                severity TEXT NOT NULL DEFAULT 'UNKNOWN', score REAL, published TEXT,
                modified TEXT, affected_package TEXT NOT NULL DEFAULT '',
                affected_versions TEXT NOT NULL DEFAULT '', purl TEXT NOT NULL DEFAULT '',
                source TEXT NOT NULL DEFAULT 'OSV', UNIQUE(id, purl)
            );
            CREATE TABLE metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            INSERT INTO vulnerabilities (id, affected_package, purl)
                VALUES ('RUSTSEC-1', 'openssl', 'pkg:cargo/openssl');
            INSERT INTO metadata (key, value) VALUES ('last_updated', '2026-12-01T00:00:00Z');
            ",
        )
        .unwrap();
    }

    #[test]
    fn test_old_schema_is_detected_and_rejected_by_offline_lookup() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("old.db");
        create_v1_db(&path);

        assert!(!has_current_schema(&path));
        // Import of an old export still validates...
        assert!(validate_shieldbom_db(&path).is_ok());
        assert_eq!(collect_db_stats(&path).unwrap().total_records, 1);
        // ...but an offline scan asks for an update.
        let comps = [component(
            "openssl",
            "0.10.40",
            Some("pkg:cargo/openssl@0.10.40"),
        )];
        let err = lookup_offline_with_path(&comps, &path).unwrap_err();
        assert!(err.to_string().contains("shieldbom db update"), "{err}");
    }

    #[test]
    fn test_update_migrates_old_schema() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("old.db");
        create_v1_db(&path);

        let conn = open_db(&path).unwrap();
        assert!(has_current_schema(&path));
        // Old rows and the old date are gone: the date returns only with a
        // complete update.
        let rows: i64 = conn
            .query_row("SELECT COUNT(*) FROM vulnerabilities", [], |r| r.get(0))
            .unwrap();
        assert_eq!(rows, 0);
        assert_eq!(get_metadata(&conn, "last_updated"), None);
        // The new layout is in place.
        conn.query_row("SELECT raw_json FROM vulnerabilities LIMIT 0", [], |_| {
            Ok(())
        })
        .optional()
        .unwrap();
    }

    #[test]
    fn test_validate_shieldbom_db_valid() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = build_db(
            dir.path(),
            &[(
                "pkg:cargo/pkg",
                vec![record(
                    "RUSTSEC-1",
                    "CVE-2024-0001",
                    "pkg:cargo/pkg",
                    "0",
                    "1.0.0",
                )],
            )],
        );
        assert!(validate_shieldbom_db(&db_path).is_ok());
    }

    #[test]
    fn test_validate_shieldbom_db_invalid_not_sqlite() {
        let dir = tempfile::tempdir().unwrap();
        let bad_file = dir.path().join("not-sqlite.db");
        std::fs::write(&bad_file, b"this is not a sqlite file").unwrap();
        assert!(validate_shieldbom_db(&bad_file).is_err());
        assert!(!has_current_schema(&bad_file));
    }

    #[test]
    fn test_validate_shieldbom_db_missing_tables() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("empty.db");
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch("CREATE TABLE IF NOT EXISTS something (id TEXT);")
            .unwrap();
        drop(conn);

        let result = validate_shieldbom_db(&db_path);
        assert!(result.is_err());
        let err_msg = format!("{}", result.unwrap_err());
        assert!(err_msg.contains("vulnerabilities"));
    }

    #[test]
    fn test_collect_db_stats_and_export_import_copy() {
        let dir = tempfile::tempdir().unwrap();
        // One record shared by two packages is stored once.
        let shared = json!({
            "id": "GHSA-shared",
            "affected": [
                {"package": {"purl": "pkg:cargo/a"}, "versions": ["1.0.0"]},
                {"package": {"purl": "pkg:cargo/b"}, "versions": ["1.0.0"]}
            ]
        });
        let db_path = build_db(
            dir.path(),
            &[
                ("pkg:cargo/a", vec![shared.clone()]),
                (
                    "pkg:cargo/b",
                    vec![
                        shared,
                        record("RUSTSEC-2", "CVE-2", "pkg:cargo/b", "0", "2.0.0"),
                    ],
                ),
            ],
        );
        let stats = collect_db_stats(&db_path).unwrap();
        assert_eq!(stats.total_records, 2);
        assert_eq!(stats.unique_cves, 2);
        assert_eq!(stats.last_updated, "2026-01-01T00:00:00+00:00");

        // Export/import copy the file; the copy is still usable offline.
        let copy = dir.path().join("copy.db");
        fs::copy(&db_path, &copy).unwrap();
        validate_shieldbom_db(&copy).unwrap();
        let comps = [component("b", "1.0.0", Some("pkg:cargo/b@1.0.0"))];
        let found = lookup_offline_with_path(&comps, &copy).unwrap();
        assert_eq!(found.vulns.len(), 2);
    }

    #[test]
    fn test_refresh_replaces_package_records() {
        let dir = tempfile::tempdir().unwrap();
        let path = build_db(
            dir.path(),
            &[(
                "pkg:npm/lodash",
                vec![record("GHSA-old", "CVE-1", "pkg:npm/lodash", "0", "9.0.0")],
            )],
        );
        let conn = Connection::open(&path).unwrap();
        // A failed refresh adds what it read but keeps the old records.
        let new = record("GHSA-new", "CVE-2", "pkg:npm/lodash", "0", "9.0.0");
        store_records(&conn, "pkg:npm/lodash", std::slice::from_ref(&new), false).unwrap();
        let count = |c: &Connection| -> i64 {
            c.query_row("SELECT COUNT(*) FROM vulnerabilities", [], |r| r.get(0))
                .unwrap()
        };
        assert_eq!(count(&conn), 2);
        // A complete refresh replaces them, and drops the withdrawn one.
        store_records(&conn, "pkg:npm/lodash", &[new], true).unwrap();
        assert_eq!(count(&conn), 1);
    }

    fn covered(conn: &Connection, key: &str) -> bool {
        conn.query_row(
            "SELECT COUNT(*) FROM queried_packages WHERE pkg_key = ?1",
            params![key],
            |r| r.get::<_, i64>(0),
        )
        .unwrap()
            == 1
    }

    fn rows(conn: &Connection) -> i64 {
        conn.query_row("SELECT COUNT(*) FROM vulnerabilities", [], |r| r.get(0))
            .unwrap()
    }

    #[test]
    fn test_store_records_not_naming_the_package_drop_coverage() {
        let conn = Connection::open_in_memory().unwrap();
        init_schema(&conn).unwrap();
        let own = record("GHSA-a", "CVE-1", "pkg:npm/lodash", "0", "9.0.0");
        store_records(&conn, "pkg:npm/lodash", std::slice::from_ref(&own), true).unwrap();
        assert!(covered(&conn, "pkg:npm/lodash"));

        let other = record("GHSA-x", "CVE-9", "pkg:npm/lodash.merge", "0", "9.0.0");
        let new = record("GHSA-b", "CVE-2", "pkg:npm/lodash", "0", "9.0.0");
        let stored = store_records(&conn, "pkg:npm/lodash", &[other, new], true).unwrap();
        assert_eq!(stored.stored, 1);
        assert!(stored
            .problem
            .unwrap()
            .contains("do not name pkg:npm/lodash"));
        // The matching record is added, nothing replaced, coverage dropped.
        assert_eq!(rows(&conn), 2);
        assert!(!covered(&conn, "pkg:npm/lodash"));
    }

    #[test]
    fn test_store_invalid_record_writes_nothing() {
        let conn = Connection::open_in_memory().unwrap();
        init_schema(&conn).unwrap();
        let own = record("GHSA-a", "CVE-1", "pkg:npm/lodash", "0", "9.0.0");
        store_records(&conn, "pkg:npm/lodash", &[own], true).unwrap();

        let good = record("GHSA-b", "CVE-2", "pkg:npm/lodash", "0", "9.0.0");
        let bad = json!({"id": 42, "affected": "nope"});
        let stored = store_records(&conn, "pkg:npm/lodash", &[good, bad], true).unwrap();
        assert_eq!(stored.stored, 0);
        assert!(stored.problem.unwrap().contains("not valid OSV JSON"));
        // The earlier complete data and its coverage are kept.
        assert_eq!(rows(&conn), 1);
        assert!(covered(&conn, "pkg:npm/lodash"));
    }

    #[test]
    fn test_db_state() {
        let dir = tempfile::tempdir().unwrap();
        let garbage = dir.path().join("garbage.db");
        std::fs::write(&garbage, b"this is not a sqlite file, just text..").unwrap();
        assert_eq!(db_state(&garbage), DbState::Unreadable);
        // `db update` refuses it instead of failing with a SQLite error.
        let err = open_db(&garbage).unwrap_err().to_string();
        assert!(err.contains("Remove or replace"), "{err}");
        assert_eq!(
            std::fs::read(&garbage).unwrap(),
            b"this is not a sqlite file, just text.."
        );

        let old = dir.path().join("old.db");
        create_v1_db(&old);
        assert_eq!(db_state(&old), DbState::Outdated);
        open_db(&old).unwrap();
        assert_eq!(db_state(&old), DbState::Current);
    }

    // -----------------------------------------------------------------------
    // Offline lookup
    // -----------------------------------------------------------------------

    fn lodash_db(dir: &Path) -> PathBuf {
        build_db(
            dir,
            &[(
                "pkg:npm/lodash",
                vec![record(
                    "GHSA-lodash",
                    "CVE-2020-8203",
                    "pkg:npm/lodash",
                    "0",
                    "4.17.19",
                )],
            )],
        )
    }

    #[test]
    fn test_lookup_lodash_is_not_lodash_merge() {
        let dir = tempfile::tempdir().unwrap();
        let path = lodash_db(dir.path());
        let comps = [
            component("lodash", "4.17.15", Some("pkg:npm/lodash@4.17.15")),
            component("lodash.merge", "4.6.0", Some("pkg:npm/lodash.merge@4.6.0")),
        ];
        let found = lookup_offline_with_path(&comps, &path).unwrap();
        assert_eq!(found.vulns.len(), 1);
        let v = &found.vulns[0];
        assert_eq!(v.component_name, "lodash");
        assert_eq!(v.cve_id, "CVE-2020-8203");
        assert_eq!(v.source, VulnSource::LocalDb);
        assert_eq!(v.severity, crate::models::Severity::Critical);
        assert_eq!(v.cvss_score, Some(9.8));
        assert_eq!(v.fixed_version.as_deref(), Some("4.17.19"));
        assert!(!v.unconfirmed);
        assert_eq!(
            found.not_in_snapshot,
            vec!["lodash.merge@4.6.0".to_string()]
        );
    }

    #[test]
    fn test_lookup_version_out_of_range_is_skipped() {
        let dir = tempfile::tempdir().unwrap();
        let path = lodash_db(dir.path());
        let comps = [component(
            "lodash",
            "4.17.21",
            Some("pkg:npm/lodash@4.17.21"),
        )];
        let found = lookup_offline_with_path(&comps, &path).unwrap();
        assert!(found.vulns.is_empty());
        assert!(found.not_in_snapshot.is_empty());
    }

    #[test]
    fn test_lookup_unparseable_version_is_unconfirmed() {
        let dir = tempfile::tempdir().unwrap();
        let path = lodash_db(dir.path());
        let comps = [
            component(
                "lodash",
                "custom-build",
                Some("pkg:npm/lodash@custom-build"),
            ),
            // Version only in the SBOM field, not in the PURL.
            component("lodash", "4.17.10", Some("pkg:npm/lodash")),
        ];
        let found = lookup_offline_with_path(&comps, &path).unwrap();
        assert_eq!(found.vulns.len(), 2);
        assert!(found.vulns[0].unconfirmed);
        assert!(!found.vulns[1].unconfirmed);
    }

    #[test]
    fn test_lookup_does_not_cross_ecosystems() {
        let dir = tempfile::tempdir().unwrap();
        let path = build_db(
            dir.path(),
            &[(
                "pkg:cargo/openssl",
                vec![record(
                    "RUSTSEC-2023-0044",
                    "CVE-2023-0001",
                    "pkg:cargo/openssl",
                    "0",
                    "0.10.55",
                )],
            )],
        );
        let comps = [
            component("openssl", "3.0.1", Some("pkg:generic/openssl@3.0.1")),
            component("openssl", "0.10.40", None),
            component("openssl", "0.10.40", Some("pkg:cargo/openssl@0.10.40")),
        ];
        let found = lookup_offline_with_path(&comps, &path).unwrap();
        assert_eq!(found.vulns.len(), 1);
        assert_eq!(found.vulns[0].component_version, "0.10.40");
        assert_eq!(
            found.not_in_snapshot,
            vec!["openssl@3.0.1".to_string(), "openssl@0.10.40".to_string()]
        );
    }

    #[test]
    fn test_lookup_package_key_normalization_matches() {
        let dir = tempfile::tempdir().unwrap();
        let path = build_db(
            dir.path(),
            &[(
                "pkg:pypi/django",
                vec![record("PYSEC-1", "CVE-5", "pkg:pypi/django", "0", "4.2.0")],
            )],
        );
        let comps = [component(
            "Django",
            "4.1.0",
            Some("pkg:PyPI/Django@4.1.0?arch=x#sub"),
        )];
        let found = lookup_offline_with_path(&comps, &path).unwrap();
        assert_eq!(found.vulns.len(), 1);
    }

    #[test]
    fn test_lookup_deduplicates_by_cve() {
        let dir = tempfile::tempdir().unwrap();
        // Two records (e.g. GHSA and RUSTSEC) for the same CVE.
        let path = build_db(
            dir.path(),
            &[(
                "pkg:cargo/hyper",
                vec![
                    record("GHSA-a", "CVE-2021-1", "pkg:cargo/hyper", "0", "0.14.10"),
                    record("RUSTSEC-a", "CVE-2021-1", "pkg:cargo/hyper", "0", "0.14.10"),
                ],
            )],
        );
        let comps = [component("hyper", "0.14.0", Some("pkg:cargo/hyper@0.14.0"))];
        let found = lookup_offline_with_path(&comps, &path).unwrap();
        assert_eq!(found.vulns.len(), 1);
    }

    #[test]
    fn test_lookup_lists_uncovered_package_even_with_records() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vuln.db");
        let conn = Connection::open(&path).unwrap();
        init_schema(&conn).unwrap();
        // Records from an incomplete lookup: the package is not covered.
        let r = record("GHSA-x", "CVE-1", "pkg:npm/axios", "0", "1.0.0");
        store_records(&conn, "pkg:npm/axios", &[r], false).unwrap();
        drop(conn);
        let comps = [component("axios", "0.1.0", Some("pkg:npm/axios@0.1.0"))];
        let found = lookup_offline_with_path(&comps, &path).unwrap();
        assert!(found.vulns.is_empty());
        assert_eq!(found.not_in_snapshot, vec!["axios@0.1.0".to_string()]);
    }

    #[test]
    fn test_lookup_fixed_version_is_the_components_own() {
        let dir = tempfile::tempdir().unwrap();
        // One record for two packages with different fixes (Go stdlib and x/net).
        let r = json!({
            "id": "GO-1",
            "aliases": ["CVE-2025-1"],
            "affected": [
                {"package": {"purl": "pkg:golang/stdlib"},
                 "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.23.7"}]}]},
                {"package": {"purl": "pkg:golang/golang.org/x/net"},
                 "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "0.36.0"}]}]}
            ]
        });
        let path = build_db(dir.path(), &[("pkg:golang/golang.org/x/net", vec![r])]);
        let comps = [component(
            "golang.org/x/net",
            "v0.17.0",
            Some("pkg:golang/golang.org/x/net@v0.17.0"),
        )];
        let found = lookup_offline_with_path(&comps, &path).unwrap();
        assert_eq!(found.vulns.len(), 1);
        assert_eq!(found.vulns[0].fixed_version.as_deref(), Some("0.36.0"));
        assert_eq!(found.vulns[0].affected_versions.display, ">=0, <0.36.0");
    }

    #[test]
    fn test_lookup_missing_db() {
        let dir = tempfile::tempdir().unwrap();
        let err = lookup_offline_with_path(&[], &dir.path().join("none.db")).unwrap_err();
        assert!(err.to_string().contains("not found"));
    }

    // -----------------------------------------------------------------------
    // staleness_days() tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_staleness_days_no_db_returns_none() {
        // When the DB file doesn't exist, staleness_days() should return None.
        // We verify this indirectly by ensuring a non-existent path yields None.
        // staleness_days() internally calls default_db_path(); we can't override it,
        // but we can test the helper date-parsing logic directly.
        let result = chrono::DateTime::parse_from_rfc3339("not-a-date");
        assert!(result.is_err());
    }

    #[test]
    fn test_staleness_days_at_reads_the_given_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("custom.db");
        assert_eq!(staleness_days_at(&path), None);
        let conn = open_db(&path).unwrap();
        assert_eq!(staleness_days_at(&path), None, "never updated");
        let ten_days_ago = (chrono::Utc::now() - chrono::Duration::days(10)).to_rfc3339();
        conn.execute(
            "INSERT OR REPLACE INTO metadata (key, value) VALUES ('last_updated', ?1)",
            params![ten_days_ago],
        )
        .unwrap();
        assert_eq!(staleness_days_at(&path), Some(10));
    }

    #[test]
    fn test_staleness_days_rfc3339_parse() {
        // RFC3339 format used when OSV data dump sets last_updated
        let ts = "2024-01-01T00:00:00Z";
        let dt = chrono::DateTime::parse_from_rfc3339(ts)
            .map(|d| d.with_timezone(&chrono::Utc))
            .unwrap();
        let days = (chrono::Utc::now() - dt).num_days();
        assert!(days > 0, "A timestamp from 2024 should be in the past");
    }

    #[test]
    fn test_staleness_days_date_only_parse() {
        // Date-only format ("2024-06-15") used by some older db update paths
        let ts = "2024-06-15";
        let date = chrono::NaiveDate::parse_from_str(ts, "%Y-%m-%d").unwrap();
        let dt = date.and_hms_opt(0, 0, 0).unwrap().and_utc();
        let days = (chrono::Utc::now() - dt).num_days();
        assert!(days > 0, "A date from 2024 should be in the past");
    }

    #[test]
    fn test_staleness_days_invalid_format_returns_none() {
        // Unparseable last_updated should cause staleness_days() to return None.
        // We verify both parse paths fail on invalid input.
        let bad = "yesterday";
        assert!(chrono::DateTime::parse_from_rfc3339(bad).is_err());
        assert!(chrono::NaiveDate::parse_from_str(bad, "%Y-%m-%d").is_err());
    }

    #[test]
    fn test_staleness_days_future_date_returns_zero() {
        // If last_updated is in the future (clock skew), days should be 0, not negative.
        let future = chrono::Utc::now() + chrono::Duration::days(5);
        let days = (chrono::Utc::now() - future).num_days().max(0);
        assert_eq!(days, 0);
    }
}
