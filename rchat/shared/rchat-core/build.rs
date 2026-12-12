// Copyright (C) 2024-2026 PDG Global Limited (Hong Kong)
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// This file is part of rChat.
//
// rChat is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published
// by the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// rChat is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with rChat.  If not, see <https://www.gnu.org/licenses/>.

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
