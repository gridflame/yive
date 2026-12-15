fn main() {
    println!("cargo:rerun-if-changed=assets/yive.ico");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let mut r = winresource::WindowsResource::new();
        r.set_icon("assets/yive.ico");
        r.set("ProductName", "yive");
        r.set("FileDescription", "yive");
        r.set("LegalCopyright", "MIT license");
        r.compile().expect("embedding the icon failed");
    }
}
