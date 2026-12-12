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
//! The file classifier (file-safety spec §3, §7) on arbitrary input: the
//! first byte says how much of the rest is the name.

use libfuzzer_sys::fuzz_target;

#[path = "../../src/file_check.rs"]
#[allow(dead_code)]
mod file_check;

fuzz_target!(|data: &[u8]| {
    let Some((&n, rest)) = data.split_first() else {
        return;
    };
    let (name, bytes) = rest.split_at(usize::from(n).min(rest.len()));
    let name = String::from_utf8_lossy(name);
    let verdict = file_check::classify(&name, bytes);
    assert_eq!(verdict.is_blocked(), verdict.code() != 0);
});
