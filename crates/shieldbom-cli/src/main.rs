mod cli;
mod init;

use anyhow::Result;
use clap::Parser;
use tracing_subscriber::EnvFilter;

use cli::{Cli, Commands};

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .init();

    let cli = Cli::parse();

    match cli.command {
        Commands::Scan(args) => commands::scan(args).await,
        Commands::Validate(args) => commands::validate(args),
        Commands::Db(args) => commands::db(args).await,
        Commands::Init(args) => commands::init(&args),
        Commands::Version => {
            println!("shieldbom {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
    }
}

mod commands {
    use crate::cli::{DbArgs, DbCommands, InitArgs, ScanArgs, ValidateArgs}; // DbExportArgs, DbImportArgs used via DbCommands
    use anyhow::{bail, Context, Result};
    use shieldbom_core::db;
    use shieldbom_core::license;
    use shieldbom_core::models::AnalysisReport;
    use shieldbom_core::parser;
    use shieldbom_core::report;
    use shieldbom_core::report::OutputFormat;
    use shieldbom_core::vex;
    use shieldbom_core::vuln;

    pub async fn scan(args: Box<ScanArgs>) -> Result<()> {
        // Validate --sync requirements upfront
        if args.sync && args.api_key.is_none() {
            bail!(
                "--sync requires an API key. Set --api-key or SHIELDBOM_API_KEY environment variable.\n\
                 Register at your ShieldBOM server: POST /api/v1/auth/register"
            );
        }

        // Before any lookup: a file that cannot be used must not cost a scan,
        // and must not be ignored.
        let mut vex_documents = Vec::new();
        for path in &args.vex {
            match vex::load(path) {
                Ok(document) => vex_documents.push(document),
                Err(e) => {
                    eprintln!("Error: {e:#}");
                    std::process::exit(2);
                }
            }
        }

        // DB checks (offline mode only; online mode uses live APIs). With
        // --db, that file is used and nothing else: a missing or unusable
        // file is an error, never a fallback to the default database.
        let db_path = if args.offline {
            let db_path = match &args.db {
                Some(path) => path.clone(),
                None => db::default_db_path()?,
            };
            check_offline_db(&db_path, args.db.is_some(), args.allow_stale);
            Some(db_path)
        } else {
            None
        };

        let sbom = match parser::parse_sbom(&args.file) {
            Ok(sbom) => sbom,
            Err(e) => {
                eprintln!("Error: {e:#}");
                std::process::exit(2);
            }
        };
        eprintln!(
            "Parsed {} components from {:?} ({})",
            sbom.components.len(),
            args.file,
            sbom.format_detected
        );

        if sbom.components.is_empty() {
            eprintln!(
                "Warning: No components found in SBOM file. The file may be malformed or empty."
            );
            std::process::exit(2);
        }

        let (vulns, scan_gaps, unverified, not_in_snapshot) = if let Some(db_path) = &db_path {
            // A failed lookup must not look like an ordinary exit 1 ("issues
            // found"): the scan did not complete.
            let lookup = match vuln::match_offline_with_path(&sbom.components, db_path).await {
                Ok(lookup) => lookup,
                Err(e) => {
                    eprintln!("Error: offline lookup failed: {e:#}");
                    std::process::exit(2);
                }
            };
            (lookup.vulns, Vec::new(), Vec::new(), lookup.not_in_snapshot)
        } else {
            let outcome = vuln::match_vulnerabilities(&sbom.components, args.nvd).await?;
            (outcome.vulns, outcome.gaps, outcome.unverified, Vec::new())
        };
        eprintln!("Found {} vulnerabilities", vulns.len());
        let vex = vex::apply(&vex_documents, &sbom.components, vulns);
        if !vex_documents.is_empty() {
            eprintln!(
                "VEX: {} of them set aside as not_affected or fixed (listed separately)",
                vex.set_aside.len()
            );
            let kev = vex
                .set_aside
                .iter()
                .filter(|f| f.vulnerability.in_kev)
                .count();
            if kev > 0 {
                eprintln!(
                    "Warning: {kev} finding(s) set aside by VEX are in the CISA KEV catalogue \
                     (known to be exploited). Check that the statements are right."
                );
            }
            if vex.keeping_without_purl > 0 {
                eprintln!(
                    "Warning: {} affected or under_investigation VEX statement(s) give no PURL, \
                     so they could not be applied. Check them by hand.",
                    vex.keeping_without_purl
                );
            }
            if vex.unmatched > 0 {
                eprintln!(
                    "Note: {} of {} VEX statement(s) name no finding of this scan. To set a \
                     finding aside, a statement needs the same vulnerability ID and the same PURL, \
                     with its version and qualifiers, and a date that is not in the future.",
                    vex.unmatched, vex.statements
                );
            }
        }
        warn_scan_gaps(&scan_gaps);
        if !unverified.is_empty() {
            eprintln!(
                "Note: {} Debian/Ubuntu component(s) have no source package information \
                 (no usable `upstream` qualifier) and no findings. OSV.dev indexes these by source \
                 package, so vulnerabilities may have been missed: {}",
                unverified.len(),
                shieldbom_core::report::summarize_names(&unverified)
            );
        }
        if !not_in_snapshot.is_empty() {
            eprintln!(
                "Note: {} component(s) are not in the local database snapshot and were not \
                 checked for vulnerabilities: {}",
                not_in_snapshot.len(),
                shieldbom_core::report::summarize_names(&not_in_snapshot)
            );
        }
        if args.offline {
            eprintln!(
                "Note: offline scan. Only the local database snapshot was consulted and the \
                 CISA KEV catalogue was not checked. The snapshot covers only the packages \
                 'shieldbom db update' downloads, so a clean result is not a complete scan."
            );
        }

        let license_issues = license::check(&sbom.components);
        eprintln!("Found {} license issues", license_issues.len());

        let analysis = AnalysisReport::new(
            args.file.clone(),
            sbom.format_detected,
            sbom.components,
            vex.vulnerabilities,
            license_issues,
        )
        .with_scan_gaps(scan_gaps)
        .with_offline(args.offline)
        .with_unverified(unverified)
        .with_not_in_snapshot(not_in_snapshot)
        .with_vex_findings(vex.set_aside);

        let severity = args.severity_threshold();
        let product = args.product_metadata();
        let format = args.format.unwrap_or(OutputFormat::Table);

        // An unidentified CRA report cannot serve as technical documentation.
        // Say so loudly rather than emitting placeholders that look official.
        if matches!(format, OutputFormat::Cra) {
            let missing = product.missing_identification();
            if !missing.is_empty() {
                eprintln!(
                    "Warning: incomplete product identification ({} missing). The CRA report \
                     will contain placeholders and is marked as not suitable for compliance use.",
                    missing.join(", ")
                );
            }
        }

        report::render_with_product(&analysis, format, &product)?;

        // Write SVG badge if requested
        if let Some(badge_path) = &args.badge {
            shieldbom_core::report::write_badge(&analysis, badge_path)?;
            let ts = shieldbom_core::report::badge::current_utc_timestamp();
            eprintln!("Badge written to {}", badge_path.display());
            eprintln!("README snippet:");
            eprintln!(
                "  ![ShieldBOM](./{name})  <!-- last scanned: {ts} -->",
                name = badge_path.file_name().unwrap_or_default().to_string_lossy(),
            );
        }

        // Upload to server if --sync is enabled
        if args.sync {
            let api_key = args.api_key.as_deref().unwrap();
            sync_to_server(&analysis, api_key, &args.server).await?;
        }

        let exit_code = analysis.exit_code(&severity);
        if exit_code != 0 {
            std::process::exit(exit_code);
        }

        Ok(())
    }

    /// Exits with 2 unless the database at `db_path` can be used for an
    /// offline scan. `custom` is true for `--db`: `db update` writes only the
    /// default database, so the hints for that file differ.
    fn check_offline_db(db_path: &std::path::Path, custom: bool, allow_stale: bool) {
        let shown = db_path.display();
        // How to get a usable file at this path.
        let rebuild = if custom {
            "Create a current database with 'shieldbom db update' and \
             'shieldbom db export <FILE>', then pass that file with --db."
        } else {
            "Run 'shieldbom db update' to rebuild it."
        };
        if !db_path.exists() {
            if custom {
                eprintln!("Error: Database file given with --db not found: {shown}.");
            } else {
                eprintln!(
                    "Error: Local vulnerability database not found at {shown}.\n\
                     Run 'shieldbom db update' first."
                );
            }
            std::process::exit(2);
        }
        match db::db_state(db_path) {
            db::DbState::Current => {}
            db::DbState::Outdated => {
                eprintln!(
                    "Error: The local vulnerability database at {shown} was created by an \
                     older version of ShieldBOM (or is not a ShieldBOM database) and \
                     cannot be used by this version.\n{rebuild}"
                );
                std::process::exit(2);
            }
            db::DbState::Unreadable => {
                if custom {
                    eprintln!(
                        "Error: {shown} (given with --db) is not a readable ShieldBOM \
                         database (not SQLite, damaged, or not a file)."
                    );
                } else {
                    eprintln!(
                        "Error: {shown} is not a readable ShieldBOM database (not SQLite, or \
                         damaged).\n\
                         Remove or replace that file, then run 'shieldbom db update'."
                    );
                }
                std::process::exit(2);
            }
        }
        let refresh = if custom {
            "Export a fresh database with 'shieldbom db update' and 'shieldbom db export <FILE>'"
        } else {
            "Run 'shieldbom db update'"
        };
        // The default database keeps its messages; a --db file is named.
        let at = if custom {
            format!(" at {shown}")
        } else {
            String::new()
        };
        match db::staleness_days_at(db_path) {
            None if !allow_stale => {
                eprintln!(
                    "Error: The local vulnerability database at {shown} has no record of a \
                     complete update.\n\
                     {refresh}, or pass --allow-stale to use it anyway."
                );
                std::process::exit(2);
            }
            Some(days) if days >= 30 && !allow_stale => {
                eprintln!(
                    "Error: Vulnerability database{at} is {days} days old (last updated >30 days ago).\n\
                     {refresh} to refresh, or pass --allow-stale to override."
                );
                std::process::exit(2);
            }
            Some(days) if days >= 7 => {
                eprintln!(
                    "Warning: Vulnerability database{at} is {days} days old. \
                     {refresh} to refresh."
                );
            }
            _ => {}
        }
    }

    /// Failed lookups go to stderr unconditionally: a quiet "0 vulnerabilities"
    /// after a failed query is the worst output this tool can produce.
    fn warn_scan_gaps(gaps: &[shieldbom_core::models::ScanGap]) {
        const SHOWN: usize = 10;
        if gaps.is_empty() {
            return;
        }
        eprintln!(
            "Warning: SCAN INCOMPLETE - {} vulnerability lookup(s) failed or were not possible. \
             The result is NOT evidence of absence of vulnerabilities (exit code 2).",
            gaps.len()
        );
        for gap in gaps.iter().take(SHOWN) {
            eprintln!("  - {}", shieldbom_core::report::format_scan_gap(gap));
        }
        if gaps.len() > SHOWN {
            eprintln!("  ... and {} more", gaps.len() - SHOWN);
        }
    }

    async fn sync_to_server(
        report: &AnalysisReport,
        api_key: &str,
        server_url: &str,
    ) -> Result<()> {
        eprintln!("Syncing scan results to {}...", server_url);

        let client = reqwest::Client::new();
        let url = format!("{}/api/v1/scans", server_url.trim_end_matches('/'));

        let response = client
            .post(&url)
            .header("Authorization", format!("Bearer {}", api_key))
            .json(report)
            .send()
            .await
            .context("Failed to connect to ShieldBOM server")?;

        let status = response.status();
        if status == reqwest::StatusCode::UNAUTHORIZED {
            bail!("Authentication failed: invalid API key");
        }

        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            bail!("Server returned {}: {}", status, body);
        }

        let scan: SyncResponse = response
            .json()
            .await
            .context("Failed to parse server response")?;

        eprintln!(
            "Scan uploaded successfully (id: {}, components: {}, vulns: {})",
            scan.id, scan.total_components, scan.total_vulns
        );

        Ok(())
    }

    #[derive(serde::Deserialize)]
    struct SyncResponse {
        id: String,
        total_components: i64,
        total_vulns: i64,
    }

    pub fn init(args: &InitArgs) -> Result<()> {
        crate::init::run(args)
    }

    pub fn validate(args: ValidateArgs) -> Result<()> {
        match parser::parse_sbom(&args.file) {
            Ok(sbom) => {
                println!(
                    "Valid {} with {} components",
                    sbom.format_detected,
                    sbom.components.len()
                );
                Ok(())
            }
            Err(e) => {
                eprintln!("Validation failed: {e}");
                std::process::exit(2);
            }
        }
    }

    pub async fn db(args: DbArgs) -> Result<()> {
        match args.command {
            DbCommands::Update => {
                eprintln!("Updating vulnerability database...");
                let report = shieldbom_core::db::update().await?;
                eprintln!(
                    "\n{} records fetched, {} records in database.",
                    report.fetched, report.record_count
                );
                if report.is_complete() {
                    eprintln!("Database updated successfully.");
                    return Ok(());
                }
                eprintln!(
                    "Error: {} of {} lookups failed, so the database is NOT up to date:",
                    report.failed.len(),
                    report.queried
                );
                for (package, reason) in &report.failed {
                    eprintln!("  {package}: {reason}");
                }
                match &report.last_updated {
                    Some(t) => eprintln!(
                        "The last complete update ({t}) is kept as the database date. \
                         Run 'shieldbom db update' again."
                    ),
                    None => eprintln!(
                        "The database has never been updated completely. \
                         Run 'shieldbom db update' again."
                    ),
                }
                std::process::exit(2);
            }
            DbCommands::Info => {
                let info = shieldbom_core::db::info()?;
                println!("{info}");
                Ok(())
            }
            DbCommands::Export(args) => {
                let stats = shieldbom_core::db::export(&args.output)?;
                eprintln!("Database exported successfully.");
                eprintln!("  Output:       {}", args.output.display());
                eprintln!("  CVE records:  {}", stats.total_records);
                eprintln!("  Unique CVEs:  {}", stats.unique_cves);
                eprintln!("  Last updated: {}", stats.last_updated);
                eprintln!("  File size:    {}", stats.file_size);
                Ok(())
            }
            DbCommands::Import(args) => {
                let stats = shieldbom_core::db::import(&args.file)?;
                eprintln!("Database imported successfully.");
                eprintln!("  Source:       {}", args.file.display());
                eprintln!("  CVE records:  {}", stats.total_records);
                eprintln!("  Unique CVEs:  {}", stats.unique_cves);
                eprintln!("  Last updated: {}", stats.last_updated);
                eprintln!("  File size:    {}", stats.file_size);
                Ok(())
            }
        }
    }
}
