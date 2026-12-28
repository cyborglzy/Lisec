fn main() {
    cc::Build::new().file("csrc/redact.c").compile("redact");
    println!("cargo:rerun-if-changed=csrc/redact.c");
}
