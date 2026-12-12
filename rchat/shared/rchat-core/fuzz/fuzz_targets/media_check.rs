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

#![no_main]
//! The photo and voice checks (file-safety spec §4, §7) on arbitrary input.

use libfuzzer_sys::fuzz_target;

#[path = "../../src/media_check.rs"]
#[allow(dead_code)]
mod media_check;

fuzz_target!(|data: &[u8]| {
    let photo = media_check::photo_ok(data);
    let _ = media_check::voice_ok(data);
    let _ = media_check::heif_major_brand(data);
    if let Some((w, h)) = media_check::photo_dimensions(data) {
        if photo {
            assert!(u64::from(w) * u64::from(h) <= media_check::MAX_PHOTO_PIXELS);
        }
    }
});
