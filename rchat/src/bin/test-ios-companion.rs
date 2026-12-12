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

//! iOS test companion (protocol v2): a predictable peer for manual testing.
//!
//! 1. `--print-card` prints this peer's card; add it in the app by pasting
//!    or scanning the JSON (the app pins it as "Keys from their code").
//! 2. Run with `--peer-card '<the app's card JSON>'`: the companion pins the
//!    app, asks for a circuit, and replies "pong: <text>" to every message,
//!    marking each one read.
//! 3. `--demo` (demo contact): named "rChat Demo" (`--name`), no
//!    `--peer-card`. Accepts every message request, welcomes each person
//!    once, answers each text with "You said: <text>" (cut at 500
//!    characters) and each file with "Got your <kind>, thanks.", marks
//!    messages read, and answers calls (test tone, video echoed, at most 120 s). Runs until stopped
//!    (`--duration-secs 0`), retries a relay that is down, keeps only
//!    bounded state, and logs counts only (no content, no identities).
//!    Use `--state-dir` and `--seed-file` (the identity comes from the seed,
//!    so keep it secret and stable): the contact code is then the same every
//!    run, and `--print-card` prints it.

#[path = "support/demo.rs"]
pub mod demo;
#[path = "support/harness.rs"]
pub mod harness;

use clap::Parser;
use harness::{Card, Peer};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

#[derive(Parser, Debug)]
#[command(
    name = "test-ios-companion",
    about = "Protocol v2 peer for manual iOS testing"
)]
struct Args {
    #[arg(long, default_value = "ws://127.0.0.1:18443")]
    server: String,
    #[arg(long)]
    origin: Option<String>,
    #[arg(long, default_value = "ios-companion")]
    seed: String,
    /// The iOS app's contact card JSON.
    #[arg(long = "peer-card")]
    peer_card: Option<String>,
    #[arg(long)]
    print_card: bool,
    /// Always-on demo contact (see the top of this file).
    #[arg(long)]
    demo: bool,
    /// Contact name (default "Companion", "rChat Demo" with --demo).
    #[arg(long)]
    name: Option<String>,
    /// Read the identity seed from this file (trimmed); overrides --seed.
    #[arg(long)]
    seed_file: Option<PathBuf>,
    /// 0 runs forever with --demo.
    #[arg(long, default_value_t = 600)]
    duration_secs: u64,
    /// Wait this long after a message arrives before answering it (the
    /// Android background-delivery test sends, leaves the foreground, and
    /// expects the answer while backgrounded).
    #[arg(long, default_value_t = 0)]
    reply_delay_secs: u64,
    /// The companion's state directory (sessions survive a restart).
    #[arg(long)]
    state_dir: Option<PathBuf>,
    /// How to handle an incoming call: answer (then send --tone-hz and
    /// listen for --expect-hz), decline, busy, or ignore (let it ring out).
    #[arg(long, default_value = "ignore")]
    calls: String,
    /// Read every 20 ms: when present, its trimmed content overrides
    /// --calls; each change to `call` places one call to the app. Lets one
    /// companion serve every step of a run without a restart.
    #[arg(long)]
    calls_mode_file: Option<PathBuf>,
    /// Video behaviour: echo, decline, ignore or none (no video capability).
    #[arg(long)]
    video_mode_file: Option<PathBuf>,
    #[arg(long, default_value_t = 440.0)]
    tone_hz: f64,
    #[arg(long, default_value_t = 880.0)]
    expect_hz: f64,
}

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(std::env::var("RUST_LOG").unwrap_or_else(|_| "info".to_string()))
        .init();
    let args = Args::parse();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("companion error: {e}");
            ExitCode::from(1)
        }
    }
}

/// Read a seed from a file, refusing anything group/world-readable: seeds
/// regenerate private keys, so they are credentials and the file must be
/// 0600; a check that can't fail isn't one.
fn read_seed_file(path: &std::path::Path) -> Result<String, String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let mode = std::fs::metadata(path)
            .map_err(|e| format!("--seed-file: {}: {e}", path.display()))?
            .mode();
        if mode & 0o077 != 0 {
            return Err(format!(
                "--seed-file: {} is not 0600 — seeds are credentials; chmod 600 first",
                path.display()
            ));
        }
    }
    Ok(std::fs::read_to_string(path)
        .map_err(|e| format!("--seed-file: {}: {e}", path.display()))?
        .trim()
        .to_string())
}

fn run(args: &Args) -> Result<(), String> {
    let seed = match &args.seed_file {
        Some(f) => read_seed_file(f)?,
        None => args.seed.clone(),
    };
    if args.demo && (seed.is_empty() || seed == "ios-companion") {
        return Err("--demo needs its own secret --seed-file (or --seed)".into());
    }
    // A demo run starts with nobody accepted: sessions of earlier runs'
    // visitors are dropped, so they cannot pile up across restarts.
    if args.demo && !args.print_card {
        if let Some(dir) = &args.state_dir {
            let n = harness::wipe_peer_records(dir)?;
            println!("demo: dropped {n} old session(s) at startup");
        }
    }
    let default_name = if args.demo { "rChat Demo" } else { "Companion" };
    let mut me = Peer::new(
        args.name.as_deref().unwrap_or(default_name),
        &args.server,
        args.origin.as_deref(),
        &seed,
        args.state_dir.clone(),
        None,
    )?;
    if args.print_card {
        println!("{}", me.card.to_json());
        return Ok(());
    }
    if args.demo {
        me = me.without_sent_log();
        return run_demo(args, &me);
    }
    let app = Card::parse(args.peer_card.as_deref().ok_or("--peer-card is required")?)?;
    // E15: pin before start, as the app does.
    me.pin(&app)?;
    me.start(Duration::from_secs(15))?;
    me.ask(&app)?;
    let client = me.client.clone();
    let mode = CallMode {
        default: args.calls.clone(),
        file: args.calls_mode_file.clone(),
        tone_hz: args.tone_hz,
        expect_hz: args.expect_hz,
        video_file: args.video_mode_file.clone(),
        video_default: "ignore".into(),
        max_call: None,
    };
    let app_ik = app.ik.clone();
    let video_client = client.clone();
    std::thread::spawn(move || call_loop(&client, &mode, &app_ik));
    std::thread::spawn(move || video_loop(&video_client));
    println!("Companion card: {}", me.card.to_json());
    println!("Waiting for the app (up to {} s)...", args.duration_secs);
    let end = Instant::now() + Duration::from_secs(args.duration_secs);
    let mut answered: HashSet<String> = HashSet::new();
    let mut reported: HashSet<String> = HashSet::new();
    let mut retrying: HashSet<String> = HashSet::new();
    let mut seen_at: HashMap<String, Instant> = HashMap::new();
    while Instant::now() < end {
        let new: Vec<(String, String)> = me.snapshot(|r| {
            r.messages
                .iter()
                .filter(|m| m.sender_identity == app.ik && m.is_text && !answered.contains(&m.id))
                .map(|m| {
                    (
                        m.id.clone(),
                        String::from_utf8_lossy(&m.content).into_owned(),
                    )
                })
                .collect()
        });
        // A message counts as answered only once its reply was taken; until
        // then it is retried on every pass (every 250 ms).
        for (id, text) in new {
            if reported.insert(id.clone()) {
                println!("received: {text}");
            }
            let first = *seen_at.entry(id.clone()).or_insert_with(Instant::now);
            if first.elapsed() < Duration::from_secs(args.reply_delay_secs) {
                continue;
            }
            match me.send(&app, &format!("pong: {text}")) {
                Ok(_) => {
                    answered.insert(id.clone());
                    let _ = me.client.send_read_receipt(app.ik.clone(), vec![id]);
                }
                Err(e) if retrying.insert(id.clone()) => {
                    println!("reply not sent yet ({e}); retrying until it is");
                }
                Err(_) => {}
            }
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    let _ = me.client.disconnect();
    Ok(())
}

/// The demo contact: calls are answered with a test tone and video echoed
/// back (at most `DEMO_CALL_MAX_SECS`); everything else is `demo::run`.
fn run_demo(args: &Args, me: &Peer) -> Result<(), String> {
    let stop = AtomicBool::new(false);
    demo::start_with_retry(me, &stop);
    let mode = demo_call_mode(args.tone_hz, args.expect_hz);
    let client = me.client.clone();
    let video_client = client.clone();
    std::thread::spawn(move || call_loop(&client, &mode, ""));
    std::thread::spawn(move || video_loop(&video_client));
    println!("Demo contact card: {}", me.card.to_json());
    let duration = (args.duration_secs > 0).then(|| Duration::from_secs(args.duration_secs));
    demo::run(me, &stop, duration);
    let _ = me.client.disconnect();
    Ok(())
}

/// What the call loop does: `default` unless `file` exists, then its
/// trimmed content (`answer`, `decline`, `busy`, `ignore` or `call`).
struct CallMode {
    default: String,
    file: Option<PathBuf>,
    tone_hz: f64,
    expect_hz: f64,
    video_file: Option<PathBuf>,
    /// Without a video file: the video behaviour.
    video_default: String,
    /// An answered call ends after this (the demo contact's calls never run forever).
    max_call: Option<Duration>,
}

/// The demo contact's longest call.
const DEMO_CALL_MAX_SECS: u64 = 120;

/// The demo contact answers every call with a test tone and echoes video back.
fn demo_call_mode(tone_hz: f64, expect_hz: f64) -> CallMode {
    CallMode {
        default: "answer".into(),
        file: None,
        tone_hz,
        expect_hz,
        video_file: None,
        video_default: "echo".into(),
        max_call: Some(Duration::from_secs(DEMO_CALL_MAX_SECS)),
    }
}

fn call_over(started: Instant, now: Instant, max: Option<Duration>) -> bool {
    max.is_some_and(|m| now.saturating_duration_since(started) >= m)
}

impl CallMode {
    fn current(&self) -> String {
        self.file
            .as_ref()
            .and_then(|f| std::fs::read_to_string(f).ok())
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|| self.default.clone())
    }

    fn video(&self) -> String {
        self.video_file
            .as_ref()
            .and_then(|f| std::fs::read_to_string(f).ok())
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|| self.video_default.clone())
    }
}

/// The call the loop tracks (and caps) after `event`: only that call's own
/// end clears it, and a glare replacement moves it to the new id.
fn tracked_after(tracked: Option<String>, event: &serde_json::Value) -> Option<String> {
    let id = event["call_id"].as_str().unwrap_or_default();
    match event["type"].as_str().unwrap_or_default() {
        "ended" if tracked.as_deref() == Some(id) => None,
        "connecting"
            if tracked.is_some() && event["replaced_call_id"].as_str() == tracked.as_deref() =>
        {
            Some(id.to_string())
        }
        _ => tracked,
    }
}

/// Answers, declines or refuses calls as told, places one call to the app
/// each time the mode changes to `call`; while a call runs, sends a tone
/// every 20 ms and reports once it hears the app's tone.
fn call_loop(client: &rchat_core::RChatClient, mode: &CallMode, app_ik: &str) {
    let mut last_mode = String::new();
    let mut last_video = String::new();
    let mut in_call: Option<String> = None;
    let mut call_started = Instant::now();
    let mut heard = Vec::new();
    let mut reported = false;
    let mut frame = 0usize;
    let mut out = [0i16; 960];
    // Paced on a deadline, not a plain sleep, so a busy host (an emulator
    // running beside) never makes it send fewer than 50 frames a second.
    let mut next = Instant::now();
    loop {
        let now_mode = mode.current();
        let video_mode = mode.video();
        if video_mode != last_video {
            client.call_video_configure(if video_mode == "none" { 0 } else { 3 }, false, false);
            last_video = video_mode.clone();
        }
        if now_mode != last_mode {
            if now_mode == "call" {
                match client.call_place(app_ik.to_string()) {
                    Ok(id) => in_call = Some(id),
                    Err(e) => println!("call: place failed {e}"),
                }
            }
            last_mode = now_mode.clone();
        }
        while let Some(json) = client.call_poll_event() {
            let v: serde_json::Value = serde_json::from_str(&json).unwrap_or_default();
            let id = v["call_id"].as_str().unwrap_or_default().to_string();
            match v["type"].as_str().unwrap_or_default() {
                "incoming" => {
                    println!("call: incoming");
                    match now_mode.as_str() {
                        "answer" => match client.call_answer(id.clone()) {
                            Ok(()) => {
                                call_started = Instant::now();
                                if v["video"].as_bool().unwrap_or(false) && video_mode == "echo" {
                                    let _ = client.call_video_set_camera(true);
                                }
                                in_call = Some(id);
                            }
                            Err(e) => println!("call: answer failed {e}"),
                        },
                        "decline" => {
                            let _ = client.call_decline(id, false);
                        }
                        "busy" => {
                            let _ = client.call_decline(id, true);
                        }
                        _ => {}
                    }
                }
                "ringing" => println!("call: ringing"),
                "connected" => println!("call: connected"),
                "status" => println!("call: status {json}"),
                "video_request" => {
                    println!("video: request");
                    match video_mode.as_str() {
                        "echo" => {
                            let _ = client.call_video_respond(true);
                            let _ = client.call_video_set_camera(true);
                        }
                        "decline" => {
                            let _ = client.call_video_respond(false);
                        }
                        _ => {}
                    }
                }
                "video" if v["agreed"].as_bool().unwrap_or(false) => println!("video: agreed"),
                "ended" => {
                    println!(
                        "call: ended {} {}",
                        v["result"].as_str().unwrap_or_default(),
                        v["duration_secs"]
                    );
                    if in_call.as_deref() == Some(id.as_str()) {
                        heard.clear();
                        reported = false;
                    }
                }
                _ => {}
            }
            in_call = tracked_after(in_call, &v);
        }
        if let Some(id) = in_call.as_ref() {
            if call_over(call_started, Instant::now(), mode.max_call) {
                let _ = client.call_end(id.clone());
                call_started = Instant::now();
            }
        }
        if in_call.is_some() {
            if client.call_push_pcm(&harness::tone(mode.tone_hz, frame)) == 960 {
                frame += 1;
            }
            if client.call_pull_pcm(&mut out) == 960 {
                heard.extend_from_slice(&out);
                if heard.len() >= 48_000 {
                    if !reported && harness::tone_share(&heard, mode.expect_hz) > 0.3 {
                        println!("call: heard {}", mode.expect_hz);
                        reported = true;
                    }
                    heard.drain(..24_000);
                }
            }
        }
        next += Duration::from_millis(20);
        let now = Instant::now();
        if next + Duration::from_millis(200) < now {
            next = now;
        }
        std::thread::sleep(next.saturating_duration_since(now));
    }
}

/// Echoes each complete encoded frame back to the app. The handle never waits on the client lock.
fn video_loop(client: &rchat_core::RChatClient) {
    let video = client.call_video_handle();
    let mut buf = vec![0u8; 393_216];
    let mut echoed = 0usize;
    let mut took = false;
    let mut echo_not_ready = false;
    loop {
        if let Ok(Some(frame)) = video.take(&mut buf) {
            if !took {
                println!("video: took");
                took = true;
            }
            let sent = video.send_frame(&buf[..frame.len], frame.keyframe, frame.rotation_deg);
            if sent > 0 {
                echoed += 1;
                if echoed.is_multiple_of(30) {
                    println!("video: echoed {echoed}");
                }
            } else if sent == 0 && !echo_not_ready {
                println!("video: echo not ready");
                echo_not_ready = true;
            } else if sent < 0 {
                println!("video: echo rejected");
            }
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[cfg(test)]
mod demo_call_tests {
    use super::*;

    #[test]
    fn demo_mode_forces_calls_answer_and_video_echo() {
        let m = demo_call_mode(440.0, 880.0);
        assert_eq!(m.current(), "answer");
        assert_eq!(m.video(), "echo");
        assert_eq!(m.max_call, Some(Duration::from_secs(DEMO_CALL_MAX_SECS)));
    }

    #[test]
    fn only_the_tracked_calls_end_clears_it_and_glare_moves_it() {
        let ended = |id: &str| serde_json::json!({"type": "ended", "call_id": id});
        let a = Some("aa".to_string());
        assert_eq!(
            tracked_after(a.clone(), &ended("bb")),
            a,
            "another call's end keeps the cap on ours"
        );
        assert_eq!(tracked_after(a.clone(), &ended("aa")), None);
        let glare =
            serde_json::json!({"type": "connecting", "call_id": "cc", "replaced_call_id": "aa"});
        assert_eq!(tracked_after(a.clone(), &glare), Some("cc".to_string()));
        let other =
            serde_json::json!({"type": "connecting", "call_id": "cc", "replaced_call_id": "dd"});
        assert_eq!(tracked_after(a.clone(), &other), a);
    }

    #[test]
    fn demo_mode_answered_call_ends_after_max_duration() {
        let t0 = Instant::now();
        let cap = Some(Duration::from_secs(DEMO_CALL_MAX_SECS));
        assert!(!call_over(
            t0,
            t0 + Duration::from_secs(DEMO_CALL_MAX_SECS - 1),
            cap
        ));
        assert!(call_over(
            t0,
            t0 + Duration::from_secs(DEMO_CALL_MAX_SECS),
            cap
        ));
        assert!(!call_over(t0, t0 + Duration::from_secs(100_000), None));
    }
}

#[cfg(test)]
mod tests {
    use super::harness::{tone, tone_share};

    #[test]
    fn tone_share_finds_its_own_frequency_and_not_another() {
        let pcm: Vec<i16> = (0..50).flat_map(|n| tone(440.0, n)).collect();
        assert!(tone_share(&pcm, 440.0) > 0.9);
        assert!(tone_share(&pcm, 880.0) < 0.05);
    }
}
