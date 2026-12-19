//! The synthetic product examples under `fixtures/examples` give the results their manifests
//! state, through the same `product` entry points the CLI and TUI call.

use std::{path::PathBuf, process::Command};

use serde_json::Value;
use tokenscope_scan::product;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn dir(name: &str) -> PathBuf {
    root().join("fixtures/examples").join(name)
}

fn read(path: &std::path::Path) -> Vec<u8> {
    std::fs::read(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn manifest(name: &str) -> Value {
    serde_json::from_slice(&read(&dir(name).join("manifest.json"))).unwrap()
}

#[test]
fn the_signed_report_set_gives_each_expected_state_and_reason() {
    let m = manifest("signed");
    let signers = read(&dir("signed").join(m["signers"].as_str().unwrap()));
    let now = m["now"].as_u64().unwrap();
    let cases = m["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 5);
    let mut states = Vec::new();
    for case in cases {
        let file = case["file"].as_str().unwrap();
        let out = product::verify_signed(&read(&dir("signed").join(file)), &signers, now).unwrap();
        let json: Value = serde_json::from_slice(&out.json).unwrap();
        let auth = &json["authentication"];
        assert_eq!(auth["state"], case["state"], "{file}");
        if let Some(reason) = case["reason"].as_str() {
            assert_eq!(auth["reason"], reason, "{file}");
        } else {
            assert_eq!(auth["key_id"], "synthetic-example-open", "{file}");
        }
        assert!(!out.text.is_empty());
        states.push(auth["state"].as_str().unwrap().to_owned());
    }
    states.sort();
    assert_eq!(
        states,
        [
            "authenticated",
            "rejected",
            "rejected",
            "rejected",
            "unauthenticated"
        ]
    );
}

#[test]
fn the_authenticated_example_verifies_at_any_later_time_because_its_key_period_is_open() {
    let signers = read(&dir("signed").join("signers.json"));
    let doc = read(&dir("signed").join("signed-authenticated.json"));
    for now in [1_700_000_000_u64, 1_800_000_000, 4_000_000_000] {
        let out = product::verify_signed(&doc, &signers, now).unwrap();
        let json: Value = serde_json::from_slice(&out.json).unwrap();
        assert_eq!(json["authentication"]["state"], "authenticated", "{now}");
    }
    // A reading of the clock before the signature was made is still refused.
    let early = product::verify_signed(&doc, &signers, 1_600_000_000).unwrap();
    let json: Value = serde_json::from_slice(&early.json).unwrap();
    assert_eq!(json["authentication"]["reason"], "outside_key_period");
}

#[test]
fn the_monitor_examples_show_current_stale_unobserved_and_changed_metadata() {
    let m = manifest("monitor");
    let state = dir("monitor").join(m["state"].as_str().unwrap());
    let out = product::monitor_freshness(&state, m["latest_finalized_slot"].as_u64()).unwrap();
    let json: Value = serde_json::from_slice(&out.json).unwrap();
    let rows = json["subscriptions"].as_array().unwrap();
    let expected = m["subscriptions"].as_array().unwrap();
    assert_eq!(rows.len(), expected.len());
    for want in expected {
        let id = want["subscription"].as_str().unwrap();
        let row = rows.iter().find(|r| r["subscription"] == id).unwrap();
        for field in [
            "report_freshness",
            "never_observed",
            "last_observed_slot",
            "slots_since_observed",
        ] {
            assert_eq!(row[field], want[field], "{id} {field}");
        }
    }
    assert!(out.text.contains("never observed"), "{}", out.text);

    let ledger =
        product::retest_ledger(&read(&dir("monitor").join(m["ledger"].as_str().unwrap()))).unwrap();
    let json: Value = serde_json::from_slice(&ledger.json).unwrap();
    assert_eq!(json["requests"], m["retest_requests"]);
    for state in [
        "approved, not run by Scan",
        "pending a person's decision",
        "declined",
    ] {
        assert!(ledger.text.contains(state), "{}", ledger.text);
    }
}

#[test]
fn every_ledger_request_names_an_event_that_makes_the_report_stale_or_unknown() {
    let m = manifest("monitor");
    let monitor =
        tokenscope_scan::Monitor::load(&dir("monitor").join(m["state"].as_str().unwrap())).unwrap();
    for request in m["retest_requests"].as_array().unwrap() {
        let id = request["request_id"].as_str().unwrap();
        let event = monitor
            .events_after(0)
            .iter()
            .find(|e| format!("{}:{}", e.subscription, e.sequence) == id)
            .unwrap_or_else(|| panic!("no event {id}"));
        let mut ledger = tokenscope_scan::delivery::RetestLedger::default();
        assert!(ledger.request(event).is_ok(), "{id}");
    }
}

#[test]
fn the_compare_pairs_show_the_movement_their_manifest_states() {
    let m = manifest("compare");
    let base = dir("compare");
    // The checked-in reports are what the pilot entry point produces from their inputs.
    for (name, files) in m["reports"].as_object().unwrap() {
        let scope = read(&base.join(files["scope"].as_str().unwrap()));
        let scan = read(&base.join(files["scan"].as_str().unwrap()));
        let made = product::pilot_report(&scope, &scan).unwrap();
        assert_eq!(
            made.json,
            read(&base.join(files["report"].as_str().unwrap())),
            "{name} report is stale; regenerate it from its scope and scan"
        );
    }
    let report = |name: &str| read(&base.join(m["reports"][name]["report"].as_str().unwrap()));
    for case in m["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let out = product::lifecycle_compare(
            &report(case["earlier"].as_str().unwrap()),
            &report(case["later"].as_str().unwrap()),
        )
        .unwrap();
        let json: Value = serde_json::from_slice(&out.json).unwrap();
        assert_eq!(
            json["report"]["program_digest"], case["program_digest"],
            "{name}"
        );
        for needle in case["text_contains"].as_array().unwrap() {
            let needle = needle.as_str().unwrap();
            assert!(out.text.contains(needle), "{name}: {needle}\n{}", out.text);
        }
        for needle in case["text_absent"].as_array().unwrap() {
            let needle = needle.as_str().unwrap();
            assert!(!out.text.contains(needle), "{name}: {needle}\n{}", out.text);
        }
    }
}

#[test]
fn the_local_delivery_script_prints_its_port_delivers_and_leaves_nothing_running() {
    let bin = std::path::Path::new(env!("CARGO_BIN_EXE_tokenscope-scan-monitor"))
        .parent()
        .unwrap()
        .to_owned();
    let out = Command::new(root().join("scripts/local-delivery-demo.sh"))
        .env("TOKENSCOPE_SCAN_BIN_DIR", &bin)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{text}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let first = text.lines().next().unwrap();
    let port: u16 = first.strip_prefix("port: ").unwrap().parse().unwrap();
    assert!(port > 0);
    assert!(
        text.contains(&format!("url: http://127.0.0.1:{port}/")),
        "{text}"
    );
    assert!(text.contains("\"state\": \"complete\""), "{text}");
    assert!(text.contains("acknowledged 5 deliveries"), "{text}");
    assert!(
        text.contains("Observation source: unauthenticated"),
        "{text}"
    );
    // The receiver the script started is gone: nothing accepts connections on its port.
    assert!(std::net::TcpStream::connect(("127.0.0.1", port)).is_err());
}

/// Expected outputs of the read-only operations on the monitor example. Set
/// `TOKENSCOPE_REGEN_EXAMPLES=1` to rewrite them after a deliberate change.
#[test]
fn the_ops_examples_are_what_the_operations_produce_on_the_monitor_example() {
    let monitor = dir("monitor");
    let state = read(&monitor.join("state-four-subscriptions.json"));
    let ledger = read(&monitor.join("retest-ledger.json"));
    // The retest ledger is not a delivery ledger: status takes the delivery state only.
    let subs = product::subscriptions_bytes(&state).unwrap();
    let status = product::delivery_status_bytes(&state, None).unwrap();
    let ops = dir("ops");
    let cases = [
        ("subscriptions.json", &subs.json),
        ("delivery-status.json", &status.json),
    ];
    if std::env::var_os("TOKENSCOPE_REGEN_EXAMPLES").is_some() {
        for (name, bytes) in &cases {
            std::fs::write(ops.join(name), bytes).unwrap();
        }
    }
    for (name, bytes) in cases {
        assert_eq!(&read(&ops.join(name)), bytes, "{name}");
    }
    let listed: Value = serde_json::from_slice(&subs.json).unwrap();
    assert_eq!(listed["subscriptions"].as_array().unwrap().len(), 4);
    let states: Vec<_> = listed["subscriptions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["report_freshness"].as_str().unwrap())
        .collect();
    assert_eq!(states, ["current", "stale", "unknown", "stale"]);
    assert!(
        listed["subscriptions"][2]["never_observed"]
            .as_bool()
            .unwrap()
    );
    assert!(product::delivery_status_bytes(b"", None).is_err());
    assert!(product::delivery_status_bytes(&state, Some(b"{}")).is_err());
    assert!(product::subscriptions_bytes(&ledger).is_err());
    // The file variants give the same documents.
    let from_file = product::subscriptions(&monitor.join("state-four-subscriptions.json")).unwrap();
    assert_eq!(from_file.json, subs.json);
}
