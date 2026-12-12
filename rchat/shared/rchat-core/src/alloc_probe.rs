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

//! Test-only allocator probes (N-3): while armed on the current thread,
//! every buffer freed is scanned for a secret's bytes, so a test can prove
//! no copy of it is freed unwiped. Two shapes: `freed_hex_seed` looks for
//! one exact seed's 128-character hex form, `freed_hex_seeds` for any run
//! of 128 hex digits except a uniform one (a run of a single repeated
//! character: synthetic fixtures like `"00".repeat(64)` are dropped unwiped
//! by other tests and heap memory is reused across tests, so a uniform run
//! can be a stale fixture's, never a real seed's — a random seed is never
//! uniform).

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

/// The process-wide needle (`freed_containing_any_thread`): armed flag,
/// the 32 bytes as four words, and the hits.
static GLOBAL_ARMED: AtomicBool = AtomicBool::new(false);
static GLOBAL_NEEDLE: [AtomicU64; 4] = [
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
];
static GLOBAL_HITS: AtomicUsize = AtomicUsize::new(0);
/// One process-wide probe at a time.
static GLOBAL_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn global_needle() -> [u8; 32] {
    let mut n = [0u8; 32];
    for (i, w) in GLOBAL_NEEDLE.iter().enumerate() {
        n[i * 8..i * 8 + 8].copy_from_slice(&w.load(Ordering::SeqCst).to_le_bytes());
    }
    n
}

struct Probe;

thread_local! {
    static ARMED: Cell<bool> = const { Cell::new(false) };
    static HITS: Cell<usize> = const { Cell::new(0) };
    /// The thread-local needle and its length (32 for a binary secret,
    /// 128 for a seed's hex form).
    static NEEDLE: Cell<Option<([u8; 128], usize)>> = const { Cell::new(None) };
    static NEEDLE_HITS: Cell<usize> = const { Cell::new(0) };
    static COUNTING: Cell<bool> = const { Cell::new(false) };
    static ALLOCATED: Cell<usize> = const { Cell::new(0) };
}

/// True for a run of at least `min` hex digits that is not uniform (see the
/// module doc). Comparing against the run's first character is enough: any
/// later difference makes the run non-uniform.
/// Known edge: `min - 1` copies of one digit followed by a different digit
/// (e.g. 128 '0's then one 'a') counts as "varied" — the exclusion only
/// covers the all-same-character fixtures it exists for, and a random seed
/// hex string is essentially never either shape, so the imprecision is
/// accepted rather than resetting at the uniform boundary.
fn has_hex_run(bytes: &[u8], min: usize) -> bool {
    let mut run = 0usize;
    let mut first = 0u8;
    let mut varied = false;
    for b in bytes {
        if b.is_ascii_hexdigit() {
            if run == 0 {
                first = *b;
                varied = false;
            } else if *b != first {
                varied = true;
            }
            run += 1;
            if run >= min && varied {
                return true;
            }
        } else {
            run = 0;
        }
    }
    false
}

// SAFETY: forwards to `System`; the scan only reads the block being freed,
// which is valid for `layout.size()` bytes until `System.dealloc`.
unsafe impl GlobalAlloc for Probe {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if COUNTING.try_with(Cell::get).unwrap_or(false) {
            let _ = ALLOCATED.try_with(|a| a.set(a.get().saturating_add(layout.size())));
        }
        System.alloc(layout)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ARMED.try_with(Cell::get).unwrap_or(false) {
            let bytes = std::slice::from_raw_parts(ptr, layout.size());
            if has_hex_run(bytes, 128) {
                let _ = HITS.try_with(|h| h.set(h.get() + 1));
            }
            if let Some((needle, len)) = NEEDLE.try_with(Cell::get).ok().flatten() {
                if bytes.windows(len).any(|w| w == &needle[..len]) {
                    let _ = NEEDLE_HITS.try_with(|h| h.set(h.get() + 1));
                }
            }
        }
        if GLOBAL_ARMED.load(Ordering::SeqCst) {
            let bytes = std::slice::from_raw_parts(ptr, layout.size());
            let needle = global_needle();
            if bytes.windows(needle.len()).any(|w| w == needle) {
                GLOBAL_HITS.fetch_add(1, Ordering::SeqCst);
            }
        }
        System.dealloc(ptr, layout)
    }
}

#[global_allocator]
static PROBE: Probe = Probe;

/// Run `f` and count the buffers freed on this thread holding a non-uniform
/// run of 128 hex digits (a random seed's hex form; uniform runs are
/// ignored, see the module doc). For a test whose seed is known (a fixture
/// like `[0xcd; 64]`), prefer the exact `freed_hex_seed`: it cannot be
/// tripped by some other fixture's hex run surviving in reused heap memory.
pub(crate) fn freed_hex_seeds<F: FnOnce()>(f: F) -> usize {
    HITS.with(|h| h.set(0));
    ARMED.with(|a| a.set(true));
    f();
    ARMED.with(|a| a.set(false));
    HITS.with(Cell::get)
}

/// The thread-local-needle probes' shared arming.
fn run_with_needle<F: FnOnce()>(needle: [u8; 128], len: usize, f: F) -> usize {
    NEEDLE_HITS.with(|h| h.set(0));
    NEEDLE.with(|n| n.set(Some((needle, len))));
    ARMED.with(|a| a.set(true));
    f();
    ARMED.with(|a| a.set(false));
    NEEDLE.with(|n| n.set(None));
    NEEDLE_HITS.with(Cell::get)
}

/// Run `f` and count the buffers freed on this thread still holding
/// `seed`'s 128-character lowercase hex form, so a test can prove no hex
/// copy of a known seed is freed unwiped. Exact match, so another fixture's
/// hex run cannot trip it; the test's own copies of the seed must still be
/// wiped before they are freed, because heap memory is reused across tests.
pub(crate) fn freed_hex_seed<F: FnOnce()>(seed: [u8; 64], f: F) -> usize {
    let mut hex = [0u8; 128];
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    for (i, b) in seed.iter().enumerate() {
        hex[i * 2] = DIGITS[usize::from(b >> 4)];
        hex[i * 2 + 1] = DIGITS[usize::from(b & 0x0f)];
    }
    run_with_needle(hex, 128, f)
}

/// Run `f` and count the buffers freed on this thread that still contain
/// `needle` (32 bytes of a binary secret), so a test can prove a heap secret
/// is wiped before it is freed.
pub(crate) fn freed_containing<F: FnOnce()>(needle: [u8; 32], f: F) -> usize {
    let mut full = [0u8; 128];
    full[..32].copy_from_slice(&needle);
    run_with_needle(full, 32, f)
}

/// Run `f` and return the total bytes it allocated on this thread (every
/// allocation and reallocation counted in full, frees not subtracted), so a
/// test can bound what a parser allocates by its input (Task 13).
pub(crate) fn bytes_allocated<F: FnOnce()>(f: F) -> usize {
    ALLOCATED.with(|a| a.set(0));
    COUNTING.with(|c| c.set(true));
    f();
    COUNTING.with(|c| c.set(false));
    ALLOCATED.with(Cell::get)
}

/// `freed_containing` for buffers freed on **any** thread while `f` runs
/// (for code that hops to a runtime or worker thread). Use a random
/// needle: frees from other tests running meanwhile then cannot match.
pub(crate) fn freed_containing_any_thread<F: FnOnce()>(needle: [u8; 32], f: F) -> usize {
    let _one = GLOBAL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    for (i, w) in GLOBAL_NEEDLE.iter().enumerate() {
        let mut word = [0u8; 8];
        word.copy_from_slice(&needle[i * 8..i * 8 + 8]);
        w.store(u64::from_le_bytes(word), Ordering::SeqCst);
    }
    GLOBAL_HITS.store(0, Ordering::SeqCst);
    GLOBAL_ARMED.store(true, Ordering::SeqCst);
    f();
    GLOBAL_ARMED.store(false, Ordering::SeqCst);
    GLOBAL_HITS.load(Ordering::SeqCst)
}
