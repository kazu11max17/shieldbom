//! `scan --db <PATH>`: the given file is the one checked, and a problem with
//! it is an error (exit 2), never a fallback to `~/.shieldbom/vuln.db`.
//! No network: every case stops at the database checks.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const SBOM: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/sample.cdx.json"
);

fn scan(home: &Path, extra: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_shieldbom"))
        .arg("scan")
        .arg(SBOM)
        .args(extra)
        .env("HOME", home)
        .env_remove("SHIELDBOM_API_KEY")
        .output()
        .expect("run shieldbom")
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// A HOME whose default database is not SQLite: reaching it would print
/// "not a readable" with this path.
fn home_with_garbage_db() -> (tempfile::TempDir, PathBuf) {
    let home = tempfile::tempdir().unwrap();
    let dir = home.path().join(".shieldbom");
    std::fs::create_dir_all(&dir).unwrap();
    let default_db = dir.join("vuln.db");
    std::fs::write(&default_db, "garbage, not sqlite").unwrap();
    (home, default_db)
}

#[test]
fn missing_db_file_is_an_error_not_a_fallback() {
    let (home, default_db) = home_with_garbage_db();
    let missing = home.path().join("nope.db");
    let out = scan(
        home.path(),
        &["--offline", "--db", missing.to_str().unwrap()],
    );
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(2), "{err}");
    assert!(err.contains("given with --db not found"), "{err}");
    assert!(err.contains(&missing.display().to_string()), "{err}");
    assert!(!err.contains(&default_db.display().to_string()), "{err}");
}

#[test]
fn unreadable_db_file_names_that_file() {
    let home = tempfile::tempdir().unwrap();
    let custom = home.path().join("custom.db");
    std::fs::write(&custom, "garbage, not sqlite").unwrap();
    let out = scan(
        home.path(),
        &["--offline", "--db", custom.to_str().unwrap()],
    );
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(2), "{err}");
    assert!(err.contains(&custom.display().to_string()), "{err}");
    assert!(err.contains("not a readable"), "{err}");
}

#[test]
fn without_db_option_the_default_database_is_used() {
    let (home, default_db) = home_with_garbage_db();
    let out = scan(home.path(), &["--offline"]);
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(2), "{err}");
    assert!(err.contains(&default_db.display().to_string()), "{err}");
}

#[test]
fn db_option_without_offline_is_rejected() {
    let home = tempfile::tempdir().unwrap();
    let out = scan(home.path(), &["--db", "/nonexistent/x.db"]);
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(2), "{err}");
    assert!(err.contains("--offline"), "{err}");
}
