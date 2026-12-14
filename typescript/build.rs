fn main() {
    for name in ["typescript", "tsx"] {
        let dir = format!("{name}/lib");
        println!("cargo:rerun-if-changed={dir}");
        cc::Build::new()
            .include(&dir)
            .file(format!("{dir}/parser.c"))
            .file(format!("{dir}/scanner.c"))
            .warnings(false)
            .compile(name);
    }
}
