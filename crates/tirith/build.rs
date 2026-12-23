fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        // `objc2` names Foundation as a library even though Tirith uses nothing
        // from it directly. Loading it at every start takes longer than checking
        // a command, so leave out libraries without a single used symbol.
        println!("cargo:rustc-link-arg-bins=-Wl,-dead_strip_dylibs");
    }
}
