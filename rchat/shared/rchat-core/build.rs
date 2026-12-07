// The JNI parity tests read the Android app's Kotlin bridge, which exists only in the
// private app repo. They compile when the bridge is reachable and are off by default:
// either RCHAT_APP_TREE points at the app repo root (the private repo's scripts set it
// for their parity runs), or the legacy in-repo layout has android/ two levels up.
fn main() {
    const BRIDGE_REL: &str = "android/app/src/main/java/net/rchat/client/core";
    println!("cargo::rustc-check-cfg=cfg(rchat_app_tree)");
    println!("cargo::rerun-if-env-changed=RCHAT_APP_TREE");
    let bridge_dir = std::env::var("RCHAT_APP_TREE")
        .ok()
        .map(|t| std::path::PathBuf::from(t).join(BRIDGE_REL))
        .filter(|d| d.join("RChatCore.kt").exists())
        .or_else(|| {
            let legacy = std::path::Path::new("../../").join(BRIDGE_REL);
            legacy.join("RChatCore.kt").exists().then_some(legacy)
        });
    if let Some(dir) = bridge_dir {
        println!("cargo::rustc-cfg=rchat_app_tree");
        println!("cargo::rustc-env=RCHAT_BRIDGE_DIR={}", dir.display());
        println!("cargo::rerun-if-changed={}", dir.display());
    }
}
