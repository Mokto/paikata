fn main() {
    println!("cargo::rustc-check-cfg=cfg(packaged_gitleaks)");
    println!("cargo::rerun-if-changed=../keywords.hs");
    if std::path::Path::new("../keywords.hs").is_file() {
        println!("cargo::rustc-cfg=packaged_gitleaks");
        println!(
            "cargo::rustc-link-search=native={}",
            std::path::Path::new("..").canonicalize().unwrap().display()
        );
        println!("cargo::rustc-link-lib=static=hs_runtime");
    }
}
