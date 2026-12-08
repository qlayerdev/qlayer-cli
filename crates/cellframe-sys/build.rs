// Compiles the QLAYER shim and links the pinned DAP SDK static libraries built by
// native/build-dap-sdk.sh. Fails loudly if the native build is missing: there is
// no fallback provider.
use std::path::PathBuf;

fn main() {
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let native = manifest.join("../../native");
    let dap = std::env::var("QLAYER_DAP_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| native.join(".dap"));
    let (src, build) = (dap.join("src"), dap.join("build"));
    let lib = build.join("crypto/libdap_crypto.a");
    if !lib.exists() {
        panic!(
            "Cellframe DAP SDK not built at {}. Run native/build-dap-sdk.sh (pinned commit) \
             or set QLAYER_DAP_DIR. No substitute provider is linked.",
            dap.display()
        );
    }
    let shim = native.join("cellframe-shim");
    for f in ["qcf_shim.c", "qcf_shim.h"] {
        println!("cargo:rerun-if-changed={}", shim.join(f).display());
    }
    println!("cargo:rerun-if-env-changed=QLAYER_DAP_DIR");
    // The XKCP archive is named after the build target (x8664 or plainc on Linux x86_64, armv8
    // on Apple silicon; "-native" when the compiler takes -march=native), so it is discovered
    // rather than hard-coded. build-dap-sdk.sh leaves exactly one.
    let xkcp_dir = build.join("crypto/XKCP/xkcp_build_src/bin");
    let found: Vec<String> = std::fs::read_dir(&xkcp_dir)
        .ok()
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter_map(|n| {
            let stem = n.strip_prefix("lib")?.strip_suffix(".a")?;
            stem.starts_with("dap-XKCP-").then(|| stem.to_owned())
        })
        .collect();
    let xkcp_lib = match found.as_slice() {
        [one] => one.clone(),
        [] => panic!("no libdap-XKCP-*.a in {}", xkcp_dir.display()),
        many => panic!(
            "several XKCP archives in {} ({}); rerun native/build-dap-sdk.sh",
            xkcp_dir.display(),
            many.join(", ")
        ),
    };
    let xkcp_headers = xkcp_dir.join(format!("lib{xkcp_lib}.a.headers"));
    cc::Build::new()
        .file(shim.join("qcf_shim.c"))
        .include(&shim)
        .include(src.join("core/include"))
        .include(src.join("core/src/unix"))
        .include(src.join("crypto/include"))
        .include(src.join("crypto/src"))
        .include(src.join("3rdparty/json-c"))
        .include(src.join("3rdparty/uthash/src"))
        .include(build.join("core/json-c"))
        .include(build.join("core"))
        .include(&xkcp_headers)
        .flag_if_supported("-Wall")
        .flag_if_supported("-Wextra")
        .compile("qlayer_cf_shim");
    let libs = [
        ("crypto", "dap_crypto"),
        (
            "crypto/src/Kyber/crypto_kem/kyber512/optimized",
            "dap_crypto_kyber512",
        ),
        ("crypto/XKCP/xkcp_build_src/bin", xkcp_lib.as_str()),
        ("core", "dap_core"),
        ("core/src/unix", "dap_core_unix"),
        ("core/json-c", "dap_json-c"),
    ];
    for (dir, _) in libs {
        println!(
            "cargo:rustc-link-search=native={}",
            build.join(dir).display()
        );
    }
    // The DAP archives reference each other. rust-lld (the default Rust linker on
    // x86_64-unknown-linux-gnu) and Apple ld64 resolve archive back-references without grouping.
    for (_, n) in libs {
        println!("cargo:rustc-link-lib=static={n}");
    }
    for n in ["pthread", "m", "dl"] {
        println!("cargo:rustc-link-lib={n}");
    }
}
