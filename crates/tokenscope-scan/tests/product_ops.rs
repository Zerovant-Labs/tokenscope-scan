//! The product operations (send, subscribe, poll, signing, subscription management, status) on
//! synthetic data, a mock chain and loopback receivers started by the test.

use std::{
    io::{BufRead, BufReader},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
};

use serde_json::Value;
use tokenscope_scan::{
    Monitor, ScanOptions, ScanReport,
    classify::BPF_LOADER_UPGRADEABLE,
    delivery::receiver_is_loopback,
    id::Cluster,
    product::{self, ProductError, SendRequest},
    rpc::{AccountSource, FinalizedAccounts, RpcAccount, RpcError},
    scan,
};

const ADDRESS: &str = "11111111111111111111111111111112";
const STATE: &str = include_str!("../../../fixtures/monitoring/state.json");
const SECRET: &str = include_str!("../../../fixtures/monitoring/synthetic-secret.txt");
const REPORT: &[u8] = include_bytes!("../../../fixtures/provenance/pilot-report.json");

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("product-ops-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn parse(out: &product::ProductOutput) -> Value {
    let v: Value = serde_json::from_slice(&out.json).unwrap();
    assert_eq!(v["schema"], out.schema);
    assert!(!out.text.is_empty());
    v
}

// ---- a synthetic upgradeable program, as the contract tests build one ----

#[derive(Clone)]
struct Chain {
    slot: u64,
    deploy_slot: u64,
    authority: u8,
    elf: &'static [u8],
}

struct Mock(std::cell::RefCell<Chain>);

impl Mock {
    fn new() -> Self {
        Self(std::cell::RefCell::new(Chain {
            slot: 1_000,
            deploy_slot: 10,
            authority: 7,
            elf: b"\x7fELF synthetic v1",
        }))
    }

    fn advance(&self, change: impl FnOnce(&mut Chain)) {
        let mut chain = self.0.borrow_mut();
        chain.slot += 1;
        change(&mut chain);
    }

    fn key(byte: u8) -> String {
        bs58::encode([byte; 32]).into_string()
    }

    fn account(&self, address: &str) -> Option<RpcAccount> {
        let chain = self.0.borrow();
        let account = |data: Vec<u8>| RpcAccount {
            owner: BPF_LOADER_UPGRADEABLE.into(),
            executable: true,
            lamports: 1,
            data,
        };
        if address == ADDRESS {
            let mut data = 2u32.to_le_bytes().to_vec();
            data.extend([3; 32]);
            Some(account(data))
        } else if address == Self::key(3) {
            let mut data = 3u32.to_le_bytes().to_vec();
            data.extend(chain.deploy_slot.to_le_bytes());
            data.push(1);
            data.extend([chain.authority; 32]);
            data.extend(chain.elf);
            Some(account(data))
        } else {
            None
        }
    }

    fn report(&self) -> Vec<u8> {
        let options = ScanOptions {
            cluster: Some(Cluster::Devnet),
            profile_only: true,
            ..ScanOptions::default()
        };
        let report: ScanReport = scan(ADDRESS, self, &options);
        serde_json::to_vec(&report).unwrap()
    }
}

impl AccountSource for Mock {
    fn get_account(&self, _: Cluster, address: &str) -> Result<Option<RpcAccount>, RpcError> {
        Ok(self.account(address))
    }

    fn get_finalized_accounts(
        &self,
        _: Cluster,
        addresses: &[String],
    ) -> Result<FinalizedAccounts, RpcError> {
        Ok(FinalizedAccounts {
            slot: self.0.borrow().slot,
            accounts: addresses.iter().map(|a| self.account(a)).collect(),
        })
    }
}

// ---- send ----

struct Receiver {
    child: Child,
    url: String,
}

impl Drop for Receiver {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn receiver(dir: &Dir, secret: &Path) -> Receiver {
    let mut child = Command::new(env!("CARGO_BIN_EXE_tokenscope-scan-receiver"))
        .args(["--listen", "127.0.0.1:0", "--secret-file"])
        .arg(secret)
        .arg("--state")
        .arg(dir.path("receiver.json"))
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let addr = line.trim().strip_prefix("listening ").unwrap().to_owned();
    Receiver {
        child,
        url: format!("http://{addr}/v1/monitor/deliveries"),
    }
}

fn secret_file(dir: &Dir) -> PathBuf {
    let path = dir.path("secret");
    std::fs::write(&path, SECRET).unwrap();
    path
}

#[test]
fn send_delivers_once_reports_the_state_and_never_prints_the_secret() {
    let dir = Dir::new("send");
    let secret = secret_file(&dir);
    let server = receiver(&dir, &secret);
    let (state, ledger) = (dir.path("monitor.json"), dir.path("delivery.json"));
    std::fs::write(&state, STATE).unwrap();
    let request = SendRequest::new(&state, &ledger, "product", &server.url, &secret);

    let first = product::send(&request).unwrap();
    let json = parse(&first);
    assert_eq!(json["outcome"]["state"], "complete");
    assert_eq!(json["outcome"]["delivered"], 5);
    assert_eq!(json["receiver"]["loopback"], true);
    assert_eq!(json["delivery_state"]["acknowledged"], 5);
    assert!(
        first.text.contains("complete: 5 newly acknowledged"),
        "{}",
        first.text
    );
    let shown = format!("{}{}", String::from_utf8_lossy(&first.json), first.text);
    assert!(
        !shown.contains(SECRET.trim()),
        "the secret is never printed"
    );

    // A second run sends nothing new and counts nothing twice.
    let again = parse(&product::send(&request).unwrap());
    assert_eq!(again["outcome"]["delivered"], 0);
    assert_eq!(again["delivery_state"]["acknowledged"], 5);
}

#[test]
fn send_refuses_a_receiver_that_is_not_loopback_unless_allowed_and_other_schemes() {
    let dir = Dir::new("send-refusals");
    let secret = secret_file(&dir);
    let (state, ledger) = (dir.path("monitor.json"), dir.path("delivery.json"));
    std::fs::write(&state, STATE).unwrap();

    assert_eq!(receiver_is_loopback("http://127.0.0.1:9/x"), Some(true));
    assert_eq!(receiver_is_loopback("http://192.0.2.1:9/x"), Some(false));
    assert_eq!(receiver_is_loopback("https://127.0.0.1:9/x"), Some(true));
    assert_eq!(receiver_is_loopback("ftp://127.0.0.1:9/x"), None);

    let remote = SendRequest::new(&state, &ledger, "c", "http://192.0.2.1:9/x", &secret);
    let refused = product::send(&remote).unwrap_err();
    assert!(matches!(refused, ProductError::Refused(m) if m.contains("plaintext http")));
    let ftp = SendRequest::new(&state, &ledger, "c", "ftp://127.0.0.1:9/x", &secret);
    assert!(matches!(product::send(&ftp), Err(ProductError::Refused(_))));
    assert!(!ledger.exists(), "a refused send writes nothing");

    let short = dir.path("short");
    std::fs::write(&short, "too short").unwrap();
    let weak = SendRequest::new(&state, &ledger, "c", "http://127.0.0.1:9/x", &short);
    assert!(matches!(product::send(&weak), Err(ProductError::Input(_))));
    let missing = dir.path("missing.json");
    let none = SendRequest::new(&missing, &ledger, "c", "http://127.0.0.1:9/x", &secret);
    assert!(matches!(product::send(&none), Err(ProductError::Input(_))));
}

// ---- subscribe, poll, subscription management, status ----

#[test]
fn subscribe_poll_list_status_prune_and_remove_over_one_state_file() {
    let dir = Dir::new("monitor");
    let state = dir.path("monitor.json");
    let chain = Mock::new();

    let added = parse(&product::subscribe(&state, &chain.report(), &[], &chain).unwrap());
    assert_eq!(added["action"], "added");
    assert_eq!(added["subscription"], "sub-1");
    assert_eq!(added["report_freshness"], "current");
    assert_eq!(added["events"].as_array().unwrap().len(), 0);
    let duplicate = product::subscribe(&state, &chain.report(), &[], &chain);
    assert!(matches!(duplicate, Err(ProductError::Refused(_))));

    let list = parse(&product::subscriptions(&state).unwrap());
    assert_eq!(list["subscriptions"][0]["address"], ADDRESS);
    assert_eq!(list["subscriptions"][0]["never_observed"], false);

    chain.advance(|_| {});
    let quiet = product::poll(&state, "sub-1", &chain).unwrap();
    assert_eq!(parse(&quiet)["learned"], false);

    chain.advance(|c| {
        c.deploy_slot = 20;
        c.elf = b"\x7fELF synthetic v2";
    });
    let changed = product::poll(&state, "sub-1", &chain).unwrap();
    let json = parse(&changed);
    assert_eq!(json["learned"], true);
    assert_eq!(json["report_freshness"], "stale");
    assert_eq!(json["event"]["changed"][1], "elf_sha256");
    assert!(changed.text.contains("retesting needs a person's approval"));
    assert!(matches!(
        product::poll(&state, "sub-9", &chain),
        Err(ProductError::Refused(_))
    ));

    // Status before and after a consumer has received the event.
    let before = parse(&product::delivery_status(&state, None).unwrap());
    assert_eq!(before["latest_sequence"], 1);
    assert_eq!(before["consumers"].as_array().unwrap().len(), 0);
    assert!(before["delivery_state"].is_null());
    let mut monitor = Monitor::load(&state).unwrap();
    monitor.acknowledge("web", 1).unwrap();
    monitor.save(&state).unwrap();
    let after = parse(&product::delivery_status(&state, None).unwrap());
    assert_eq!(after["consumers"][0]["consumer"], "web");
    assert_eq!(after["consumers"][0]["pending"], 0);
    assert_eq!(after["subscriptions"][0]["report_freshness"], "stale");

    let pruned = parse(&product::prune(&state).unwrap());
    assert_eq!(pruned["pruned"], 1);
    assert_eq!(pruned["remaining_events"], 0);

    let removed = parse(&product::unsubscribe(&state, "sub-1").unwrap());
    assert_eq!(removed["action"], "removed");
    assert_eq!(removed["remaining"], 0);
    assert!(matches!(
        product::unsubscribe(&state, "sub-1"),
        Err(ProductError::Refused(_))
    ));
    assert!(
        product::subscriptions(&state)
            .unwrap()
            .text
            .contains("no subscriptions")
    );

    // A missing state is an error, not an empty monitor.
    for result in [
        product::subscriptions(&dir.path("none.json")),
        product::prune(&dir.path("none.json")),
        product::poll(&dir.path("none.json"), "sub-1", &chain),
        product::delivery_status(&dir.path("none.json"), None),
    ] {
        assert!(matches!(result, Err(ProductError::Input(_))));
    }
}

#[test]
fn delivery_status_includes_the_delivery_state_when_there_is_one() {
    let dir = Dir::new("status");
    let secret = secret_file(&dir);
    let server = receiver(&dir, &secret);
    let (state, ledger) = (dir.path("monitor.json"), dir.path("delivery.json"));
    std::fs::write(&state, STATE).unwrap();
    product::send(&SendRequest::new(
        &state,
        &ledger,
        "web",
        &server.url,
        &secret,
    ))
    .unwrap();
    let status = product::delivery_status(&state, Some(&ledger)).unwrap();
    let json = parse(&status);
    assert_eq!(json["delivery_state"]["acknowledged"], 5);
    assert_eq!(json["consumers"][0]["pending"], 0);
    assert!(
        status.text.contains("acknowledged 5 deliveries"),
        "{}",
        status.text
    );
}

// ---- bytes variants ----

#[test]
fn the_bytes_variants_match_the_file_variants() {
    let dir = Dir::new("bytes");
    let state = dir.path("monitor.json");
    std::fs::write(&state, STATE).unwrap();
    let from_file = product::monitor_freshness(&state, Some(1100)).unwrap();
    let from_bytes = product::monitor_freshness_bytes(STATE.as_bytes(), Some(1100)).unwrap();
    assert_eq!(
        (&from_file.json, &from_file.text),
        (&from_bytes.json, &from_bytes.text)
    );
    assert!(matches!(
        product::monitor_freshness_bytes(b"", None),
        Err(ProductError::Input(_))
    ));
    assert!(matches!(
        product::monitor_freshness_bytes(b"{}", None),
        Err(ProductError::Input(_))
    ));

    let secret = secret_file(&dir);
    let server = receiver(&dir, &secret);
    let ledger = dir.path("delivery.json");
    std::fs::write(&state, STATE).unwrap();
    product::send(&SendRequest::new(
        &state,
        &ledger,
        "web",
        &server.url,
        &secret,
    ))
    .unwrap();
    let file = product::delivery_state(&ledger).unwrap();
    let bytes = product::delivery_state_bytes(&std::fs::read(&ledger).unwrap()).unwrap();
    assert_eq!((&file.json, &file.text), (&bytes.json, &bytes.text));
    assert!(matches!(
        product::delivery_state_bytes(b"not json"),
        Err(ProductError::Input(_))
    ));
}

// ---- signing ----

#[test]
fn a_development_key_signs_and_verifies_and_is_never_a_production_identity() {
    let dir = Dir::new("sign");
    let seed = dir.path("dev.seed");
    let made = product::generate_dev_key(&seed, "synthetic-dev-2026").unwrap();
    let key = parse(&made);
    assert_eq!(key["synthetic"], true);
    let seed_text = std::fs::read_to_string(&seed).unwrap();
    assert!(seed_text.starts_with("SYNTHETIC\n"));
    let seed_hex = seed_text.lines().nth(1).unwrap();
    let shown = format!("{}{}", String::from_utf8_lossy(&made.json), made.text);
    assert!(!shown.contains(seed_hex), "the seed is never printed");
    assert!(made.text.contains("SYNTHETIC"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&seed).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    // Never overwritten, and the id must be marked synthetic.
    assert!(matches!(
        product::generate_dev_key(&seed, "synthetic-dev-2026"),
        Err(ProductError::Refused(m)) if m.contains("already exists")
    ));
    assert!(matches!(
        product::generate_dev_key(&dir.path("other.seed"), "publisher-prod"),
        Err(ProductError::Refused(_))
    ));
    assert!(!dir.path("other.seed").exists());

    let signed = product::sign_report(REPORT, "synthetic-dev-2026", &seed, 1_700_000_000).unwrap();
    assert_eq!(signed.schema, "tokenscope-scan.signed-report.v1");
    let envelope = parse(&signed);
    assert_eq!(envelope["provenance"]["key_id"], "synthetic-dev-2026");
    let signers = serde_json::json!({
        "schema": "tokenscope-scan.signers.v1",
        "synthetic": true,
        "keys": [key["signers_entry"].clone()],
    });
    let verified =
        product::verify_signed(&signed.json, signers.to_string().as_bytes(), 1_800_000_000)
            .unwrap();
    assert_eq!(parse(&verified)["authentication"]["state"], "authenticated");
    // The signature is deterministic for the same inputs.
    let again = product::sign_report(REPORT, "synthetic-dev-2026", &seed, 1_700_000_000).unwrap();
    assert_eq!(signed.json, again.json);

    // A signers file that claims to be a real publisher list is refused outright.
    let real = serde_json::json!({
        "schema": "tokenscope-scan.signers.v1",
        "synthetic": false,
        "keys": [key["signers_entry"].clone()],
    });
    assert!(matches!(
        product::verify_signed(&signed.json, real.to_string().as_bytes(), 1_800_000_000),
        Err(ProductError::Refused(_))
    ));
    // A seed file without the SYNTHETIC marker cannot sign; nor can a production-looking key id.
    let unmarked = dir.path("unmarked.seed");
    std::fs::write(&unmarked, format!("{seed_hex}\n")).unwrap();
    assert!(matches!(
        product::sign_report(REPORT, "synthetic-dev-2026", &unmarked, 1),
        Err(ProductError::Refused(_))
    ));
    assert!(matches!(
        product::sign_report(REPORT, "acme-prod", &seed, 1),
        Err(ProductError::Refused(_))
    ));
    assert!(matches!(
        product::sign_report(b"[]", "synthetic-dev-2026", &seed, 1),
        Err(ProductError::Input(_))
    ));
}

// ---- inputs that must be refused, and the checked-in result examples ----

#[test]
fn hostile_inputs_are_refused_without_panics_or_leftover_files() {
    let dir = Dir::new("hostile");
    let secret = secret_file(&dir);
    let (state, ledger) = (dir.path("monitor.json"), dir.path("delivery.json"));
    std::fs::write(&state, STATE).unwrap();

    // A URL that would put credentials or a token into the output and the saved state.
    for url in [
        "http://user:pass@127.0.0.1:9/x",
        "http://127.0.0.1:9/x?token=abc",
        "http://127.0.0.1:9/x#frag",
        "http://127.0.0.1:9/x\nHost: evil",
    ] {
        let request = SendRequest::new(&state, &ledger, "c", url, &secret);
        assert!(
            matches!(product::send(&request), Err(ProductError::Refused(_))),
            "{url}"
        );
    }
    // An invalid consumer name writes no delivery state.
    let request = SendRequest::new(
        &state,
        &ledger,
        "bad name!",
        "http://127.0.0.1:9/x",
        &secret,
    );
    assert!(product::send(&request).is_err());
    assert!(!ledger.exists(), "a refused consumer leaves no ledger");

    // Malformed bytes are errors, never panics, in every bytes entry point.
    let junk: [&[u8]; 6] = [
        b"",
        b"{",
        b"[]",
        b"null",
        b"{\"version\":1}",
        &[0xff, 0xfe, 0x00],
    ];
    for bytes in junk {
        assert!(product::subscriptions_bytes(bytes).is_err());
        assert!(product::delivery_status_bytes(bytes, None).is_err());
        assert!(product::delivery_state_bytes(bytes).is_err());
        assert!(product::monitor_freshness_bytes(bytes, None).is_err());
        assert!(product::delivery_status_bytes(STATE.as_bytes(), Some(bytes)).is_err());
    }
    // An oversized report is refused before it is parsed.
    let big = vec![b' '; product::MAX_INPUT_BYTES + 1];
    let chain = Mock::new();
    assert!(matches!(
        product::subscribe(&dir.path("big.json"), &big, &[], &chain),
        Err(ProductError::Refused(_))
    ));
    assert!(!dir.path("big.json").exists());
}

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/examples/ops")
}

/// Compare with a checked-in result, or rewrite it when `TOKENSCOPE_REGEN_EXAMPLES` is set.
fn example(name: &str, bytes: &[u8]) {
    let path = fixture_dir().join(name);
    if std::env::var_os("TOKENSCOPE_REGEN_EXAMPLES").is_some() {
        std::fs::write(&path, bytes).unwrap();
    }
    assert_eq!(std::fs::read(&path).unwrap(), bytes, "{name}");
}

#[test]
fn the_send_subscribe_and_poll_results_match_their_checked_in_examples() {
    let dir = Dir::new("examples");
    let secret = secret_file(&dir);
    let server = receiver(&dir, &secret);
    let (state, ledger) = (dir.path("monitor.json"), dir.path("delivery.json"));
    std::fs::write(&state, STATE).unwrap();
    let sent = product::send(&SendRequest::new(
        &state,
        &ledger,
        "web",
        &server.url,
        &secret,
    ))
    .unwrap();
    // The port is the one thing that differs between runs.
    let port = server
        .url
        .rsplit_once(':')
        .unwrap()
        .1
        .split('/')
        .next()
        .unwrap()
        .to_owned();
    let stable = String::from_utf8(sent.json).unwrap().replace(&port, "PORT");
    example("send-result.json", stable.as_bytes());

    let monitor = dir.path("watch.json");
    let chain = Mock::new();
    let added = product::subscribe(&monitor, &chain.report(), &[], &chain).unwrap();
    example("subscribe-result.json", &added.json);
    chain.advance(|c| {
        c.deploy_slot = 20;
        c.elf = b"\x7fELF synthetic v2";
    });
    let polled = product::poll(&monitor, "sub-1", &chain).unwrap();
    example("poll-result.json", &polled.json);
}
