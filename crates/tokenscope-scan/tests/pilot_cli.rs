//! The `tokenscope-scan-pilot` command on the synthetic fixture.

use std::process::Command;

const GOLDEN: &str = include_str!("../../../fixtures/pilot/report.md");
const SCOPE: &str = include_str!("../../../fixtures/pilot/scope.json");
const SCAN: &str = include_str!("../../../fixtures/pilot/scan.json");

fn command() -> Command {
    Command::new(env!("CARGO_BIN_EXE_tokenscope-scan-pilot"))
}

fn temp(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("pilot-cli-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn fixture_output_is_json_with_the_report_layout_and_is_byte_identical() {
    let first = command().arg("--fixture").output().unwrap();
    let second = command().arg("--fixture").output().unwrap();
    assert!(first.status.success());
    assert_eq!(first.stdout, second.stdout);
    let doc: serde_json::Value = serde_json::from_slice(&first.stdout).unwrap();
    assert_eq!(doc["schema"], "tokenscope-scan.pilot-report.v1");
    assert_eq!(doc["rendered"], GOLDEN);
    let items = doc["report"]["items"].as_array().unwrap();
    let unassessed: Vec<_> = items
        .iter()
        .filter(|i| i["disposition"] == "unassessed")
        .map(|i| i["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        unassessed,
        [
            "ConfidentialTransferMint",
            "FutureExtension",
            "TransferHook",
            "no-loss-of-funds"
        ]
    );
    assert_eq!(
        doc["report"]["findings"][0]["evidence"],
        "/autoscan/findings/0"
    );
    assert_eq!(doc["report"]["retest"], "digest_changed");
}

#[test]
fn text_format_and_out_directory_match_the_checked_in_report() {
    let text = command()
        .args(["--fixture", "--format", "text"])
        .output()
        .unwrap();
    assert_eq!(String::from_utf8(text.stdout).unwrap(), GOLDEN);

    let dir = temp("out");
    let run = command()
        .arg("--fixture")
        .arg("--out")
        .arg(&dir)
        .output()
        .unwrap();
    assert!(run.status.success() && run.stdout.is_empty());
    assert_eq!(
        std::fs::read_to_string(dir.join("pilot-report.md")).unwrap(),
        GOLDEN
    );
    let json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.join("pilot-report.json")).unwrap()).unwrap();
    assert_eq!(json["rendered"], GOLDEN);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn explicit_files_work_and_a_scan_not_marked_synthetic_is_refused() {
    let dir = temp("files");
    let (scope, scan) = (dir.join("scope.json"), dir.join("scan.json"));
    std::fs::write(&scope, SCOPE).unwrap();
    std::fs::write(&scan, SCAN).unwrap();
    let ok = command()
        .arg("--scope")
        .arg(&scope)
        .arg("--scan")
        .arg(&scan)
        .args(["--format", "text"])
        .output()
        .unwrap();
    assert_eq!(String::from_utf8(ok.stdout).unwrap(), GOLDEN);

    std::fs::write(&scan, SCAN.replace("SYNTHETIC", "REAL")).unwrap();
    let refused = command()
        .arg("--scope")
        .arg(&scope)
        .arg("--scan")
        .arg(&scan)
        .output()
        .unwrap();
    assert_eq!(refused.status.code(), Some(3));
    assert!(refused.stdout.is_empty());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("synthetic fixtures only"));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn bad_arguments_and_missing_files_exit_with_usage_status() {
    for args in [
        &["--format", "xml"][..],
        &["--scope", "only.json"],
        &["--bogus"],
        &["--scope", "/nonexistent/a", "--scan", "/nonexistent/b"],
    ] {
        let run = command().args(args).output().unwrap();
        assert_eq!(run.status.code(), Some(2), "{args:?}");
        assert!(run.stdout.is_empty());
    }
}
