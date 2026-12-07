// The JNI parity tests read the Android app's Kotlin bridge, which exists only in the
// private app repo. They compile when the bridge is reachable and are off by default:
// either RCHAT_APP_TREE points at the app repo root (the private repo's scripts set it
// for their parity runs), or the legacy in-repo layout has android/ two levels up.
fn main() {
    const BRIDGE_REL: &str = "android/app/src/main/java/net/rchat/client/core";
    println!("cargo::rustc-check-cfg=cfg(rchat_app_tree)");
    println!("cargo::rerun-if-env-changed=RCHAT_APP_TREE");
    let bridge_dir = match std::env::var("RCHAT_APP_TREE") {
        // Set explicitly: the bridge must be there; a typo or moved path would otherwise
        // silently compile the parity tests out, so fail loudly instead of falling back.
        Ok(tree) => {
            let dir = std::path::PathBuf::from(&tree).join(BRIDGE_REL);
            assert!(
                dir.join("RChatCore.kt").exists(),
                "RCHAT_APP_TREE={tree} but RChatCore.kt is not at {}/RChatCore.kt; \
                 point RCHAT_APP_TREE at the app repo root or unset it",
                dir.display()
            );
            Some(dir)
        }
        Err(std::env::VarError::NotPresent) => {
            let legacy = std::path::Path::new("../../").join(BRIDGE_REL);
            legacy.join("RChatCore.kt").exists().then_some(legacy)
        }
        Err(e) => panic!("RCHAT_APP_TREE is not valid Unicode: {e}"),
    };
    if let Some(dir) = bridge_dir {
        println!("cargo::rustc-cfg=rchat_app_tree");
        println!("cargo::rustc-env=RCHAT_BRIDGE_DIR={}", dir.display());
        println!("cargo::rerun-if-changed={}", dir.display());
    }
}
