//! `scan --vex <FILE>`: a file that cannot be used stops the scan (exit 2)
//! before any lookup. No network.

use std::process::{Command, Output};

const SBOM: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/sample.cdx.json"
);

fn scan(vex: &[&std::path::Path]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_shieldbom"));
    command
        .arg("scan")
        .arg(SBOM)
        .env_remove("SHIELDBOM_API_KEY");
    for file in vex {
        command.arg("--vex").arg(file);
    }
    command.output().expect("run shieldbom")
}

#[test]
fn unusable_vex_file_stops_the_scan() {
    let dir = tempfile::tempdir().unwrap();
    let good = dir.path().join("good.json");
    std::fs::write(
        &good,
        r#"{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://example.com/1",
        "author":"a","timestamp":"2026-01-01T00:00:00Z","version":1,"statements":[
        {"vulnerability":{"name":"CVE-2021-1"},"products":[{"@id":"pkg:npm/a@1"}],
        "status":"fixed"}]}"#,
    )
    .unwrap();
    let csaf = dir.path().join("csaf.json");
    std::fs::write(&csaf, r#"{"document":{"category":"csaf_vex"}}"#).unwrap();
    let missing = dir.path().join("missing.json");
    // Also when another file is fine.
    for bad in [&csaf, &missing] {
        let out = scan(&[&good, bad]);
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        assert_eq!(out.status.code(), Some(2), "{err}");
        assert!(err.contains(&bad.display().to_string()), "{err}");
        assert!(!err.contains("Found"), "no lookup was made: {err}");
        assert!(out.stdout.is_empty());
    }
}
