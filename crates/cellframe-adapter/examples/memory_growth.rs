//! Resident memory growth per native operation, to find leaks at the native boundary.
//!
//!   cargo run --release -p cellframe-adapter --example memory_growth
//!
//! Each operation runs 200 times to warm up, then N times between two readings of this
//! process's resident set size (`ps -o rss=`). Growth is reported in bytes per operation; a
//! page or two of noise over thousands of operations reads as 0 to 2 bytes. Unix only.
use cellframe_adapter::CellframeProvider;
use qlayer_crypto::CryptoProvider;
use qlayer_types::AlgorithmId;

fn resident_kb() -> i64 {
    let out = std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
        .expect("ps");
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse()
        .expect("resident set size")
}

fn measure(name: &str, n: usize, mut operation: impl FnMut(usize)) {
    for i in 0..200 {
        operation(i);
    }
    let before = resident_kb();
    for i in 0..n {
        operation(i);
    }
    let after = resident_kb();
    println!(
        "  {name:<40} {n:>6} ops  {before:>6} -> {after:>6} kB  {:>7.1} bytes/op",
        (after - before) as f64 * 1024.0 / n as f64
    );
}

fn main() {
    for algorithm in [
        AlgorithmId::CellframeDilithiumMode1,
        AlgorithmId::CellframeFalcon,
    ] {
        let mut p = CellframeProvider::new().expect("native provider");
        let key = p.generate_key_pair(algorithm).expect("keygen");
        let other = p.generate_key_pair(algorithm).expect("keygen");
        let public = p.public_key(key).expect("public key");
        let other_public = p.public_key(other).expect("public key");
        // A key made for this run only; it is never written anywhere.
        let private = p.export_private_key(key).expect("export").to_vec();
        let signature = p.sign(key, b"message").expect("sign");
        let mut changed = signature.clone();
        let at = changed.len() - 40;
        changed[at] ^= 0x10;
        // Byte 40 is inside the key material of both encodings. A Dilithium key damaged there
        // is accepted (it is the signing seed); a Falcon key damaged there is refused.
        let mut damaged = private.clone();
        damaged[40] ^= 1;

        println!("{algorithm:?}");
        measure("public_key", 20_000, |_| {
            p.public_key(key).expect("public key");
        });
        measure("export_private_key", 20_000, |_| {
            p.export_private_key(key).expect("export");
        });
        measure("sign", 5_000, |i| {
            p.sign(key, format!("message {i}").as_bytes())
                .expect("sign");
        });
        measure("verify: valid", 20_000, |_| {
            let _ = p.verify(algorithm, &public, b"message", &signature);
        });
        measure("verify: another message", 20_000, |_| {
            let _ = p.verify(algorithm, &public, b"other", &signature);
        });
        measure("verify: another public key", 20_000, |_| {
            let _ = p.verify(algorithm, &other_public, b"message", &signature);
        });
        measure("verify: truncated signature", 20_000, |_| {
            let _ = p.verify(
                algorithm,
                &public,
                b"message",
                &signature[..signature.len() - 1],
            );
        });
        measure("verify: changed signature", 20_000, |_| {
            let _ = p.verify(algorithm, &public, b"message", &changed);
        });
        measure("import: intact, then destroy", 3_000, |_| {
            let imported = p.import_key(algorithm, &private, &public).expect("import");
            p.destroy_key(imported).expect("destroy");
        });
        measure("import: wrong size", 20_000, |_| {
            let _ = p.import_key(algorithm, &private[..private.len() - 1], &public);
        });
        measure("import: another public key", 3_000, |_| {
            let _ = p.import_key(algorithm, &private, &other_public);
        });
        measure("import: damaged private key (byte 40)", 3_000, |_| {
            if let Ok(imported) = p.import_key(algorithm, &damaged, &public) {
                p.destroy_key(imported).expect("destroy");
            }
        });
        measure("keygen, then destroy", 2_000, |_| {
            let made = p.generate_key_pair(algorithm).expect("keygen");
            p.destroy_key(made).expect("destroy");
        });
    }
}
