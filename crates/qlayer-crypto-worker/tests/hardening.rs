//! The worker switches off core dumps itself, before it does anything else, so the rule
//! holds whatever launched it. Its limit cannot be read from outside on every platform, so
//! this is checked on the source: the call is the first statement of `main`, and a failure
//! ends the process before a provider exists.

#[test]
fn main_switches_off_core_dumps_before_anything_else() {
    let source = include_str!("../src/main.rs");
    let body = source
        .split("fn main() -> ExitCode {")
        .nth(1)
        .expect("the worker has a main function");
    let statements: Vec<&str> = body
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with("//"))
        .take(4)
        .collect();
    assert_eq!(
        statements,
        [
            "if let Err(e) = qlayer_crypto::harden::disable_core_dumps() {",
            "eprintln!(\"qlayer-crypto-worker: cannot switch off core dumps: {e}\");",
            "return ExitCode::from(3);",
            "}",
        ]
    );
    let hardened = body.find("disable_core_dumps()").unwrap();
    let provider = body.find("CellframeProvider::new()").unwrap();
    assert!(hardened < provider);
    assert_eq!(source.matches("disable_core_dumps()").count(), 1);
}
