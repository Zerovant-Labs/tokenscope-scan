//! Automatic checks on the Solana Foundation Anchor escrow (demo/escrow-anchor) from its IDL alone.
//! Needs `target/demo/escrow.so` (built by `scripts/run-live-demo.sh`); skipped when absent.

use std::path::Path;

use tokenscope_scan::autoscan;

#[test]
fn escrow_idl_alone_reproduces_the_three_fee_findings() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let Ok(elf) = std::fs::read(root.join("target/demo/escrow.so")) else {
        eprintln!("skipped: build target/demo/escrow.so with scripts/run-live-demo.sh");
        return;
    };
    let idl: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(root.join("demo/escrow-anchor/idl.json")).unwrap(),
    )
    .unwrap();
    let pid: [u8; 32] = bs58::decode("3o3jk7aj2aGCGsbChkgeNdHcBmeEmGA7BtpnTXdVSgtr")
        .into_vec()
        .unwrap()
        .try_into()
        .unwrap();
    let r = autoscan::run(&pid, "", &elf, Some(&idl), None);
    println!("{}", serde_json::to_string_pretty(&r).unwrap());
    assert!(r.ran, "{}", r.note);
    assert_eq!(
        r.witness_paths.get("take_offer").map(Vec::as_slice),
        Some(&["make_offer".to_string(), "take_offer".to_string()][..])
    );
    let mut got: Vec<(String, String)> = r
        .findings
        .iter()
        .map(|f| (f.rule_id.clone(), f.instruction.clone()))
        .collect();
    got.sort();
    assert_eq!(
        got,
        vec![
            ("T22-FEE-ACCOUNTING".to_string(), "take_offer".to_string()),
            ("T22-FEE-REVERT".to_string(), "refund_offer".to_string()),
            ("T22-FEE-REVERT".to_string(), "take_offer".to_string()),
        ]
    );
}

#[test]
fn pinocchio_escrow_builtin_layout_catches_vulnerable_and_passes_corrected() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let Ok(vuln_elf) = std::fs::read(root.join("target/sbf-programs/demo_escrow_vulnerable.so"))
    else {
        eprintln!("skipped: build target/sbf-programs with scripts/build-programs.sh");
        return;
    };
    let Ok(corr_elf) = std::fs::read(root.join("target/sbf-programs/demo_escrow_corrected.so"))
    else {
        eprintln!("skipped: build target/sbf-programs with scripts/build-programs.sh");
        return;
    };

    let vuln_id: [u8; 32] = bs58::decode("BYNHabimxQiTqDbRwvjMxvdQsHZfEq2Em8A1BcMah258")
        .into_vec()
        .unwrap()
        .try_into()
        .unwrap();
    let vr = autoscan::run_pinocchio_escrow(&vuln_id, &vuln_elf);
    assert!(vr.ran, "{}", vr.note);
    assert_eq!(vr.score, Some(75));
    assert_eq!(vr.findings.len(), 1);
    assert_eq!(vr.findings[0].rule_id, "T22-FEE-ACCOUNTING");
    assert_eq!(vr.findings[0].instruction, "deposit");

    let corr_id: [u8; 32] = bs58::decode("AcYw1BmDMimEN7Simi8urSatz9YRvJrBBBwyD5mvwWUj")
        .into_vec()
        .unwrap()
        .try_into()
        .unwrap();
    let cr = autoscan::run_pinocchio_escrow(&corr_id, &corr_elf);
    assert!(cr.ran, "{}", cr.note);
    assert_eq!(cr.score, Some(100));
    assert!(cr.findings.is_empty(), "{:?}", cr.findings);
}
