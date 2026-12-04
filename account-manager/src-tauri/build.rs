fn main() {
    #[cfg(feature = "desktop")]
    {
        tauri_build::build();

        // tauri-build 2.7.4 -> tauri-winres 0.3.6 -> embed-resource 3.0.11
        // emits rustc-link-arg-bins, so its Common Controls v6 manifest does
        // not reach the separate session_ipc integration-test executable.
        // Tauri's default common-controls-v6 feature imports v6-only APIs
        // (e.g. Muda's TaskDialogIndirect) before the test harness starts.
        // Cargo's tests-only linkage leaves the production resource alone.
        if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows")
            && std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc")
        {
            let manifest =
                std::path::PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").unwrap())
                    .join("tests/session_ipc.manifest");
            println!("cargo:rerun-if-changed={}", manifest.display());
            println!("cargo:rustc-link-arg-tests=/MANIFEST:EMBED");
            println!(
                "cargo:rustc-link-arg-tests=/MANIFESTINPUT:{}",
                manifest.display()
            );
        }
    }
}
