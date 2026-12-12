#!/bin/bash
# Copyright (C) 2024-2026 PDG Global Limited (Hong Kong)
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# This file is part of rChat.
#
# rChat is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published
# by the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# rChat is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with rChat.  If not, see <https://www.gnu.org/licenses/>.

set -e

# Quick build script for macOS development (faster than full iOS build)

echo "Building RChat Core for macOS (development)..."

# Build for macOS native
cargo build --release --target aarch64-apple-darwin

# Generate Swift bindings
echo "Generating Swift bindings..."
cargo run --bin uniffi-bindgen generate --library ./target/aarch64-apple-darwin/release/librchat_core.a --language swift --out-dir ./bindings

# Rename modulemap for XCFramework
if [ -f ./bindings/rchat_coreFFI.modulemap ]; then
    mv ./bindings/rchat_coreFFI.modulemap ./bindings/module.modulemap
fi

# Create XCFramework for macOS only
echo "Creating XCFramework..."
rm -rf RChatCore.xcframework

xcodebuild -create-xcframework \
    -library ./target/aarch64-apple-darwin/release/librchat_core.a -headers ./bindings \
    -output RChatCore.xcframework

echo ""
echo "Build complete!"
echo "XCFramework: $(pwd)/RChatCore.xcframework"
echo "Swift bindings: $(pwd)/bindings/rchat_core.swift"
