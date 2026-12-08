use super::*;
use serde_json::{Value, json};

/// Exactly what `forge script script/Deploy.s.sol` wrote for a local anvil chain on
/// 2026-12-05 (see TEST-REPORT). Keeps the Rust parser and the Solidity writer in step.
const RECORD_FROM_FORGE: &str = r#"{
  "algorithmHashes": {
    "cellframe-dap/dilithium-mode1/sha3-256/dap-sign-v1": "0x4a91de8635f6c3d1501a16013857a31fd4ce6a46355ba9550ea013a48c90d137",
    "cellframe-dap/falcon/sha3-256/dap-sign-v1": "0xc9b015d0600e179e519be44062ed9054799a9a89de85ae6f424a9b9d6a2e1915"
  },
  "chainId": 31337,
  "compiler": "solc 0.8.28, evm shanghai, optimizer 200 runs",
  "identityKeyRegistry": "0x5FbDB2315678afecb367f032d93F642f64180aa3",
  "network": "local",
  "proofRegistry": "0xe7f1725E7734CE288F8367e1Bb143E90bb3F0512",
  "schemaVersion": 1
}"#;

fn record() -> Value {
    serde_json::from_str(RECORD_FROM_FORGE).unwrap()
}

fn parse(v: &Value) -> Result<Deployment, ChainError> {
    Deployment::parse(v.to_string().as_bytes())
}

fn refused(v: &Value) -> String {
    match parse(v) {
        Err(ChainError::Deployment(why)) => why,
        other => panic!("expected a deployment error, got {other:?}"),
    }
}

#[test]
fn algorithm_hashes_match_the_solidity_side() {
    // The same two values Foundry computed from the same strings.
    let record = record();
    for algorithm in AlgorithmId::ALL {
        let expected = record["algorithmHashes"][algorithm.as_str()]
            .as_str()
            .unwrap();
        assert_eq!(algorithm_hash(algorithm).to_string(), expected);
        assert_eq!(
            algorithm_from_hash(algorithm_hash(algorithm)),
            Some(algorithm)
        );
    }
    assert_eq!(algorithm_from_hash(B256::ZERO), None);
    assert_eq!(
        algorithm_from_hash(keccak256(b"cellframe-dap/sphincsplus")),
        None
    );
}

#[test]
fn qid_depends_on_every_input() {
    let controller = Address::repeat_byte(0x11);
    let salt = B256::repeat_byte(0x22);
    let base = qid(46630, controller, salt);
    assert_eq!(base, qid(46630, controller, salt));
    assert_ne!(base, qid(4663, controller, salt), "chain id is bound");
    assert_ne!(base, qid(46630, Address::repeat_byte(0x12), salt));
    assert_ne!(base, qid(46630, controller, B256::repeat_byte(0x23)));
}

#[test]
fn parses_the_record_the_deploy_script_writes() {
    let d = Deployment::parse(RECORD_FROM_FORGE.as_bytes()).unwrap();
    assert_eq!(d.chain_id(), LOCAL_CHAIN_ID);
    assert_eq!(d.network(), "local");
    assert_eq!(
        d.identity_key_registry().to_string(),
        "0x5FbDB2315678afecb367f032d93F642f64180aa3"
    );
    assert_eq!(
        d.proof_registry().to_string(),
        "0xe7f1725E7734CE288F8367e1Bb143E90bb3F0512"
    );

    let mut testnet = record();
    testnet["chainId"] = json!(46630);
    testnet["network"] = json!("testnet");
    assert_eq!(parse(&testnet).unwrap().network(), "testnet");
}

#[test]
fn deployment_record_is_parsed_strictly() {
    type Edit = fn(&mut Value);
    let cases: [(&str, Edit, &str); 12] = [
        (
            "mainnet",
            |v| {
                v["chainId"] = json!(4663);
                v["network"] = json!("mainnet");
            },
            "not supported",
        ),
        (
            "unknown chain",
            |v| v["chainId"] = json!(1),
            "not supported",
        ),
        (
            "network name of another chain",
            |v| v["network"] = json!("testnet"),
            "does not belong",
        ),
        (
            "schema version",
            |v| v["schemaVersion"] = json!(2),
            "schemaVersion",
        ),
        (
            "unknown field",
            |v| v["admin"] = json!("0x00"),
            "unknown field",
        ),
        (
            "missing field",
            |v| {
                v.as_object_mut().unwrap().remove("proofRegistry");
            },
            "missing field",
        ),
        (
            "zero address",
            |v| v["proofRegistry"] = json!("0x0000000000000000000000000000000000000000"),
            "zero",
        ),
        (
            "same address twice",
            |v| v["proofRegistry"] = v["identityKeyRegistry"].clone(),
            "same address",
        ),
        (
            "short address",
            |v| v["proofRegistry"] = json!("0xe7f1725E7734CE288F8367e1Bb143E90bb3F05"),
            "",
        ),
        (
            "wrong algorithm hash",
            |v| {
                v["algorithmHashes"]["cellframe-dap/falcon/sha3-256/dap-sign-v1"] =
                    json!("0x4a91de8635f6c3d1501a16013857a31fd4ce6a46355ba9550ea013a48c90d137")
            },
            "allowlist",
        ),
        (
            "extra algorithm",
            |v| {
                v["algorithmHashes"]["cellframe-dap/sphincsplus"] =
                    json!("0x4a91de8635f6c3d1501a16013857a31fd4ce6a46355ba9550ea013a48c90d137")
            },
            "allowlist",
        ),
        (
            "missing algorithm",
            |v| {
                v["algorithmHashes"]
                    .as_object_mut()
                    .unwrap()
                    .remove("cellframe-dap/falcon/sha3-256/dap-sign-v1");
            },
            "allowlist",
        ),
    ];
    for (name, edit, expected) in cases {
        let mut v = record();
        edit(&mut v);
        let why = refused(&v);
        assert!(why.contains(expected), "{name}: {why}");
    }
    assert!(matches!(
        Deployment::parse(b"not json"),
        Err(ChainError::Deployment(_))
    ));
    assert!(matches!(
        Deployment::load(Path::new("/nonexistent/testnet.json")),
        Err(ChainError::Deployment(_))
    ));
}

#[test]
fn only_https_or_local_http_endpoints_are_accepted() {
    for ok in [
        "https://rpc.testnet.chain.robinhood.com",
        "https://rpc.example/v1/path",
        "http://127.0.0.1:8545",
        "http://localhost:8545",
        "http://[::1]:8545",
    ] {
        assert!(checked_url(ok).is_ok(), "{ok}");
    }
    for bad in [
        "http://rpc.testnet.chain.robinhood.com",
        "http://192.168.1.10:8545",
        "http://localhost.example.com:8545",
        "ws://127.0.0.1:8545",
        "file:///etc/passwd",
        "https://user:secret@rpc.example",
        "not a url",
        "",
    ] {
        assert!(
            matches!(checked_url(bad), Err(ChainError::Url(_))),
            "{bad} must be refused"
        );
    }
}

#[test]
fn finality_names_round_trip() {
    for f in [Finality::Latest, Finality::Safe, Finality::Finalized] {
        assert_eq!(Finality::parse(f.as_str()), Some(f));
    }
    assert_eq!(Finality::parse("pending"), None);
    assert_eq!(Finality::default(), Finality::Latest);
}
