fn main() {
    #[cfg(target_os = "macos")]
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        println!("cargo:rerun-if-changed=src/native.m");
        cc::Build::new()
            .file("src/native.m")
            .flag("-fobjc-arc")
            .flag("-fblocks")
            .compile("netdock_native");
        for framework in ["SystemConfiguration", "Security", "AppKit"] {
            println!("cargo:rustc-link-lib=framework={framework}");
        }
    }
    tauri_build::build();
}
