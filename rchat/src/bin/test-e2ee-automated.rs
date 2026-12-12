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

//! Protocol-v2 scenario client for the end-to-end scripts (spec §12.3).
//!
//! One process = one account. Pins peers from contact cards, asks for
//! circuits, and checks one scenario. Exit status 0 only when the
//! scenario's assertions hold; results are printed as `RESULT key=value`.
//!
//! `--mode script --steps "a;b;…"` replays an app's call order step by step
//! (spec §18.10 E10–E16): with `--state-dir` a process can be killed and
//! restarted with its sessions, and `--device-key-seed` gives it a software
//! device key (and a v2 card).

#[path = "support/harness.rs"]
pub mod harness;

use clap::{ArgGroup, Parser, ValueEnum};
use harness::{result, Card, Peer, Recorded};
use std::collections::HashMap;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum Mode {
    /// Pin the cards, ask, exchange messages, expect delivered receipts.
    Chat,
    /// Requester: pin the first card, ask with an intro, then talk once accepted.
    Request,
    /// Recipient of a request: wait for it, accept it, then talk.
    Accept,
    /// Recipient of ANY peer's request (no --peer-card needed): wait for the
    /// first knock, pin its keys, accept, then reply once to every text the
    /// peer sends until `--timeout-secs`. The demo/review contact. After a
    /// restart it picks up an already-accepted peer from their queued texts.
    AcceptAny,
    /// Block every card; expect nothing at all from them.
    Block,
    /// After the circuit forms, wait for the peer to go offline, then send.
    OfflineSend,
    /// Connect and publish; expect no messages and no requests.
    ExpectNone,
    /// Run the `--steps` list (see `script`).
    Script,
}

#[derive(Parser, Debug)]
#[command(name = "test-e2ee-automated", about = "Protocol v2 scenario client")]
#[command(group = ArgGroup::new("iseed").args(["identity_seed", "identity_seed_file"]).required(true).multiple(false))]
#[command(group = ArgGroup::new("dkseed").args(["device_key_seed", "device_key_seed_file"]).multiple(false))]
struct Args {
    #[arg(long)]
    name: String,
    /// Identity seed. NOTE: this is a credential (it regenerates the
    /// identity's private keys) — prefer --identity-seed-file so it never
    /// appears on argv (ps shows argv to every same-UID process).
    #[arg(long)]
    identity_seed: Option<String>,
    /// Read the identity seed from this file instead. Must be 0600.
    #[arg(long)]
    identity_seed_file: Option<PathBuf>,
    #[arg(long, default_value = "ws://127.0.0.1:18443")]
    server: String,
    /// `dev_origin` of a --no-tls relay (default: derived from --server).
    #[arg(long)]
    origin: Option<String>,
    /// Contact card JSON {"n":..,"ik":..,"ak":..} (v1) or
    /// {"v":2,"n":..,"ik":..,"ak":..,"dk":..,"dkh":..,"dks":..} (v2); repeatable.
    #[arg(long = "peer-card")]
    peer_cards: Vec<String>,
    /// Print this account's card (v2 with --device-key-seed) and exit.
    #[arg(long)]
    print_card: bool,
    /// Keep sealed session records here (created if missing); the records
    /// in it are imported before the first connect.
    #[arg(long)]
    state_dir: Option<PathBuf>,
    /// Sign session notices with a software P-256 device key from this seed.
    /// Same credential caveat as --identity-seed: prefer the file form.
    #[arg(long)]
    device_key_seed: Option<String>,
    /// Read the device-key seed from this file instead. Must be 0600.
    #[arg(long)]
    device_key_seed_file: Option<PathBuf>,
    /// Script mode: steps separated by ';' (see `script`).
    #[arg(long, default_value = "")]
    steps: String,
    #[arg(long, value_enum, default_value = "chat")]
    mode: Mode,
    #[arg(long, default_value_t = 3)]
    send: usize,
    #[arg(long, default_value_t = 3)]
    expect: usize,
    #[arg(long, default_value_t = 60)]
    timeout_secs: u64,
    /// Chat: go offline this many seconds after the circuit forms.
    #[arg(long, default_value_t = 0)]
    offline_secs: u64,
    /// Chat: success means the circuit never forms and nothing arrives.
    #[arg(long)]
    expect_refusal: bool,
    /// Chat with --offline-secs: go offline as soon as the circuit forms,
    /// before the peer's first packet (an initiator's session-init still
    /// unanswered), instead of waiting for it.
    #[arg(long)]
    offline_before_reply: bool,
    /// Test only (E27, never the app): every disappearing countdown is this
    /// many seconds instead of the message's `expire_secs`.
    #[arg(long)]
    timer_override_secs: Option<f64>,
    /// Accept-any: stop accepting new peers past this many. An open relay's
    /// bound: scripted fresh-identity knocks would otherwise grow
    /// the serve set and accepted-peers.jsonl without limit; the cap
    /// converts that into at most this many served strangers, later knocks
    /// refused and logged. Flag exists so the test can prove the refusal.
    #[arg(long, default_value_t = 50)]
    accept_any_max_peers: usize,
    /// Accept-any: stop replying to one peer after this many replies;
    /// converts reply-flooding into silence for that peer only, everyone
    /// else keeps being served. Per run: the counter resets on each
    /// re-arm, acceptable on a box that lives for days. The welcome
    /// sequence (see --accept-any-welcome) counts against the same
    /// budget, so a peer's total outbound stays capped.
    #[arg(long, default_value_t = 200)]
    accept_any_max_replies: usize,
    /// Accept-any: after a peer's session forms, send the canned welcome
    /// sequence once (off by default). At most once per peer: recorded in
    /// the state dir before sending, so a restart — even a crash-loop —
    /// never re-sends. Only fires for peers that knocked and paired with
    /// us, so it cannot reach strangers the contact has no card for.
    #[arg(long)]
    accept_any_welcome: bool,
}

/// Wait before disconnecting so our last delivered receipts leave: the
/// core holds one 0.5-3 s (spec §5.6, ticker 250 ms) before sending it, so
/// wait past the longest delay. A shorter wait (request/accept used 2 s)
/// dropped them whenever our delay beat the peer's by more than that.
const RECEIPT_DRAIN: Duration = Duration::from_millis(3_750);

/// Read a seed from a file, refusing anything group/world-readable: seeds
/// regenerate private keys, so they are credentials and the file must be
/// 0600; a check that can't fail isn't one.
fn read_seed_file(path: &std::path::Path, what: &str) -> Result<String, String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let mode = std::fs::metadata(path)
            .map_err(|e| format!("{what}: {}: {e}", path.display()))?
            .mode();
        if mode & 0o077 != 0 {
            return Err(format!(
                "{what}: {} is not 0600 — seeds are credentials; chmod 600 first",
                path.display()
            ));
        }
    }
    let s = std::fs::read_to_string(path)
        .map_err(|e| format!("{what}: {}: {e}", path.display()))?
        .trim()
        .to_string();
    if s.is_empty() {
        return Err(format!("{what}: {} is empty", path.display()));
    }
    Ok(s)
}

/// Every card the demo contact accepted in earlier runs, one JSON card per
/// line (the peer's PUBLIC keys — no credentials). Re-pinned before connect
/// so the core's restore keeps their session records: the pin book belongs
/// to the app, and a record whose peer is not pinned at restore is deleted.
const ACCEPTED_LOG: &str = "accepted-peers.jsonl";

fn load_accepted(dir: &std::path::Path) -> Result<Vec<Card>, String> {
    let path = dir.join(ACCEPTED_LOG);
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let c = Card::parse(line).map_err(|e| format!("{}: {e}", path.display()))?;
        if seen.insert(c.ik.clone()) {
            out.push(c);
        }
    }
    Ok(out)
}

/// The first 8 chars of an identity for log lines; never panics on short
/// or non-ASCII ids (malformed knocks reach this via the error paths).
fn short(id: &str) -> &str {
    id.get(..8).unwrap_or(id)
}

fn save_accepted(dir: &std::path::Path, card: &Card) -> Result<(), String> {
    use std::io::Write as _;
    let path = dir.join(ACCEPTED_LOG);
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    writeln!(f, "{}", card.to_json()).map_err(|e| format!("{}: {e}", path.display()))
}

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(std::env::var("RUST_LOG").unwrap_or_else(|_| "warn".to_string()))
        .init();
    let args = Args::parse();
    match run(&args) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(e) => {
            eprintln!("[{}] error: {e}", args.name);
            ExitCode::from(2)
        }
    }
}

fn run(args: &Args) -> Result<bool, String> {
    let timer_override = match args.timer_override_secs {
        Some(t) if t.is_finite() && t > 0.0 => Some(Duration::from_secs_f64(t)),
        Some(_) => return Err("--timer-override-secs must be positive".into()),
        None => None,
    };
    let identity_seed = match (&args.identity_seed, &args.identity_seed_file) {
        (Some(seed), None) => seed.clone(),
        (None, Some(path)) => read_seed_file(path, "--identity-seed-file")?,
        _ => unreachable!("clap iseed group"),
    };
    let device_key_seed = match (&args.device_key_seed, &args.device_key_seed_file) {
        (Some(seed), None) => Some(seed.clone()),
        (None, Some(path)) => Some(read_seed_file(path, "--device-key-seed-file")?),
        (None, None) => None,
        _ => unreachable!("clap dkseed group"),
    };
    let me = Peer::with_timer_override(
        &args.name,
        &args.server,
        args.origin.as_deref(),
        &identity_seed,
        args.state_dir.clone(),
        device_key_seed,
        timer_override,
    )?;
    if args.print_card {
        println!("{}", me.card.to_json());
        return Ok(true);
    }
    let cards = args
        .peer_cards
        .iter()
        .map(String::as_str)
        .map(Card::parse)
        .collect::<Result<Vec<_>, _>>()?;
    let timeout = Duration::from_secs(args.timeout_secs);
    if args.mode == Mode::Script {
        return script(&me, &cards, &args.steps);
    }
    // E15: pin before start, as the app does: a session record restored at
    // connect, or a packet queued for us, then finds its peer pinned.
    match args.mode {
        Mode::Chat => cards.iter().try_for_each(|c| me.pin(c))?,
        Mode::Request | Mode::OfflineSend => me.pin(first(&cards)?)?,
        Mode::AcceptAny => {
            // The app owns the pin book, and a record of a peer not pinned
            // at restore is deleted — so the demo contact re-pins everyone
            // it accepted in earlier runs before connecting, as the app
            // re-pins its contacts at launch. Public keys only.
            if let Some(dir) = &args.state_dir {
                for c in load_accepted(dir)? {
                    me.pin(&c)?;
                }
            }
        }
        _ => {}
    }
    if args.mode == Mode::Block {
        // Block before connecting: a knock already queued for us is
        // delivered as `QueuedMessage` right after publish, so blocking
        // after `start` would race it into a request. While disconnected,
        // `set_peer_blocked` only updates the core's peer book.
        for c in &cards {
            me.client
                .set_peer_blocked(c.ik.clone(), true)
                .map_err(|e| e.to_string())?;
        }
    }
    me.start(Duration::from_secs(15))?;
    match args.mode {
        Mode::Chat => chat(&me, &cards, args, timeout),
        Mode::Request => request(&me, &cards, args, timeout),
        Mode::Accept => accept(&me, &cards, args, timeout),
        Mode::AcceptAny => accept_any(&me, args, timeout),
        Mode::Block => block(&me, &cards, timeout),
        Mode::OfflineSend => offline_send(&me, &cards, args, timeout),
        Mode::ExpectNone => expect_none(&me, timeout),
        Mode::Script => unreachable!("handled above"),
    }
}

fn first(cards: &[Card]) -> Result<&Card, String> {
    cards
        .first()
        .ok_or_else(|| "this mode needs --peer-card".to_string())
}

fn send_n(me: &Peer, peer: &Card, n: usize) -> Result<Vec<String>, String> {
    (1..=n)
        .map(|i| me.send(peer, &format!("msg-{i} from {}", me.name)))
        .collect()
}

fn chat(me: &Peer, cards: &[Card], args: &Args, timeout: Duration) -> Result<bool, String> {
    let peer = first(cards)?;
    // Pinned before start (`run`).
    for c in cards {
        me.ask(c)?;
    }
    let established = harness::wait_until(timeout, || me.client.has_session(peer.ik.clone()));
    result("established", established);
    result(
        "key_event_3",
        me.snapshot(|r| r.key_events_for(&peer.ik, 3)),
    );
    if args.expect_refusal {
        let received = me.snapshot(|r| r.texts_from(&peer.ik).len());
        result("received", received);
        return Ok(!established && received == 0);
    }
    if !established {
        return Ok(false);
    }
    if args.offline_secs > 0 {
        // Stay until the peer's first packet on the new session has come
        // (its session notice leaves 0.5-3.25 s after the session forms):
        // an initiator whose session-init is still unanswered keeps the
        // identity circuit open on its reconnect, so the peer only re-pairs
        // after the relay's unresumed-pair grace (up to ~3 min), past this
        // client's wait (protocol v3 §C.3; `after_publish_ok`).
        if !args.offline_before_reply {
            std::thread::sleep(RECEIPT_DRAIN);
        }
        me.client
            .disconnect_transport_only()
            .map_err(|e| e.to_string())?;
        std::thread::sleep(Duration::from_secs(args.offline_secs));
        me.start(Duration::from_secs(15))?;
        // No explicit ask here: after publish-ok the core sends its own
        // resume ask (Task 14 `after_publish_ok`). A second, resume-less ask
        // racing the relay's `CircuitExists` would make the relay tear the
        // pair down (spec §6.2 step 2). Wait for the resumed session instead.
        let back = std::time::Instant::now();
        if !harness::wait_until(timeout, || me.client.has_session(peer.ik.clone())) {
            result("resumed", false);
            return Ok(false);
        }
        // Until the pair has a live circuit with a session again
        // (`has_session`), not until a message arrives: the messages queued
        // for us may already have been decrypted from the offline queue.
        result("live_session_secs", back.elapsed().as_secs());
    }
    let ids = send_n(me, peer, args.send)?;
    result("sent", ids.len());
    let got = me.wait(timeout, |r| r.texts_from(&peer.ik).len() >= args.expect);
    let received = me.snapshot(|r| r.texts_from(&peer.ik).len());
    result("received", received);
    let receipts_ok = me.wait(timeout, |r| ids.iter().all(|id| r.has_receipt(id, 1)));
    let delivered = me.snapshot(|r| ids.iter().filter(|id| r.has_receipt(id, 1)).count());
    result("receipts_delivered", delivered);
    // Tell the peer we read what it sent (kind 2).
    let incoming: Vec<String> = me.snapshot(|r| {
        r.messages
            .iter()
            .filter(|m| m.sender_identity == peer.ik)
            .map(|m| m.id.clone())
            .collect()
    });
    if !incoming.is_empty() {
        me.client
            .send_read_receipt(peer.ik.clone(), incoming)
            .map_err(|e| e.to_string())?;
    }
    std::thread::sleep(RECEIPT_DRAIN);
    let _ = me.client.disconnect();
    Ok(got && receipts_ok)
}

fn request(me: &Peer, cards: &[Card], args: &Args, timeout: Duration) -> Result<bool, String> {
    let peer = first(cards)?;
    // Pinned before start (`run`).
    me.ask(peer)?;
    let intro_text = format!("intro from {}", me.name);
    let intro_id = me
        .client
        .set_intro(peer.ik.clone(), intro_text.clone())
        .map_err(|e| e.to_string())?;
    let established = harness::wait_until(timeout, || me.client.has_session(peer.ik.clone()));
    result("established", established);
    if !established {
        return Ok(false);
    }
    // The intro becomes the first real message, under the intro's id, so the
    // recipient (who already has it) de-duplicates it.
    me.client
        .send_text_message_using_id(peer.ik.clone(), intro_text, intro_id.clone())
        .map_err(|e| e.to_string())?;
    let mut ids = vec![intro_id];
    ids.extend(send_n(me, peer, args.send)?);
    result("sent", ids.len());
    let got = me.wait(timeout, |r| r.texts_from(&peer.ik).len() >= args.expect);
    result("received", me.snapshot(|r| r.texts_from(&peer.ik).len()));
    let receipts_ok = me.wait(timeout, |r| ids.iter().all(|id| r.has_receipt(id, 1)));
    result(
        "receipts_delivered",
        me.snapshot(|r| ids.iter().filter(|id| r.has_receipt(id, 1)).count()),
    );
    std::thread::sleep(RECEIPT_DRAIN);
    let _ = me.client.disconnect();
    Ok(got && receipts_ok)
}

fn accept(me: &Peer, cards: &[Card], args: &Args, timeout: Duration) -> Result<bool, String> {
    // The card names who we expect to hear from; it is NOT pinned up front.
    let peer = first(cards)?;
    let has_intro = |r: &harness::Recorded| {
        r.requests_from(&peer.ik)
            .iter()
            .any(|q| !q.intro_text.is_empty())
    };
    if !me.wait(timeout, has_intro) {
        result("requests", me.snapshot(|r| r.requests_from(&peer.ik).len()));
        return Ok(false);
    }
    let req = me.snapshot(|r| {
        r.requests_from(&peer.ik)
            .into_iter()
            .find(|q| !q.intro_text.is_empty())
            .expect("checked above")
    });
    result("intro_received", 1);
    me.client
        .pin_peer_key(
            req.identity_hex.clone(),
            req.agreement_hex.clone(),
            Some(req.kem_hex.clone()),
        )
        .map_err(|e| e.to_string())?;
    me.client
        .mark_message_seen(req.identity_hex.clone(), req.intro_message_id_hex.clone())
        .map_err(|e| e.to_string())?;
    me.ask(peer)?;
    let established = harness::wait_until(timeout, || me.client.has_session(peer.ik.clone()));
    result("established", established);
    if !established {
        return Ok(false);
    }
    let got = me.wait(timeout, |r| r.texts_from(&peer.ik).len() >= args.expect);
    let texts = me.snapshot(|r| r.texts_from(&peer.ik));
    let duplicate = texts.iter().filter(|t| **t == req.intro_text).count();
    result("received", texts.len());
    result("duplicate", duplicate);
    let ids = send_n(me, peer, args.send)?;
    let receipts_ok = me.wait(timeout, |r| ids.iter().all(|id| r.has_receipt(id, 1)));
    std::thread::sleep(RECEIPT_DRAIN);
    let _ = me.client.disconnect();
    Ok(got && duplicate == 0 && receipts_ok)
}

/// Accept-any (the demo/review contact): serve EVERY peer that knocks,
/// cards unknown up front — the reviewer's first identity, their identity
/// after they test Reset Identity, a second review device, all of them.
/// Each new knock is pinned from its keys (ML-KEM included, R11), its intro
/// marked seen and asked back; after that every incoming text gets one
/// canned reply, until `--timeout-secs`. Accepted cards (public keys only)
/// are appended to `accepted-peers.jsonl` in the state dir and re-pinned
/// before the next run's connect, so a restart keeps their session records
/// and re-pairs with them; a peer whose texts are waiting is adopted
/// without a new knock. The caller's wrapper restarts this in a loop.
/// `--send`/`--expect` do not apply here.
/// Canned welcome lines for --accept-any-welcome, sent once per accepted
/// peer: generic only — no hard-coded name (the contact's --name is what
/// the peer sees), no links. Counts against accept_any_max_replies.
const WELCOME_LINE_COUNT: usize = 4;

fn welcome_lines(name: &str) -> [String; WELCOME_LINE_COUNT] {
    [
        "Welcome to the review demo.".to_string(),
        format!("This message was sent automatically when you accepted the request from {name}."),
        format!("Send any message here and {name} replies automatically."),
        format!("You can block {name} from the contact page, and delete the account in Settings."),
    ]
}

/// How much of the per-peer reply budget the welcome sequence consumes:
/// its lines truncated to the budget. A pure function so the accounting
/// can be tested without a relay.
fn welcome_budget(max_replies: usize) -> usize {
    WELCOME_LINE_COUNT.min(max_replies)
}

/// The serve loop's reply condition as a function, so the test asserts
/// the loop's own rule instead of a copy: a peer keeps getting replies
/// while its welcome plus its replies stay inside the per-peer cap.
fn may_reply(count: usize, welcome_len: usize, max: usize) -> bool {
    count + welcome_len < max
}

/// Identity keys (public, no credentials) of the peers the welcome already
/// went out to, one per line. Persisted in the state dir so a restart —
/// planned or a crash — never sends the welcome twice to the same peer.
const WELCOMED_LOG: &str = "welcomed-peers.txt";

fn load_welcomed(dir: &std::path::Path) -> Result<std::collections::HashSet<String>, String> {
    let path = dir.join(WELCOMED_LOG);
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(std::collections::HashSet::new())
        }
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    Ok(text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(str::to_string)
        .collect())
}

/// Append a peer to the welcomed log BEFORE its welcome is sent: a crash
/// mid-send then still counts as sent, so the welcome is at most once per
/// peer no matter how the run ends. Created 0600 like the seed files.
fn record_welcomed(dir: &std::path::Path, ik: &str) -> Result<(), String> {
    use std::io::Write as _;
    let path = dir.join(WELCOMED_LOG);
    let mut opts = std::fs::OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let mut f = opts
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    writeln!(f, "{ik}").map_err(|e| format!("{}: {e}", path.display()))
}

fn accept_any(me: &Peer, args: &Args, timeout: Duration) -> Result<bool, String> {
    let deadline = std::time::Instant::now() + timeout;
    let mut peers: HashMap<String, Card> = HashMap::new();
    // Re-adopt everyone accepted in earlier runs: they were re-pinned
    // before connect (`run`), their records survived the restart, and the
    // core re-pairs with them; we re-ask and reply as for a fresh peer.
    if let Some(dir) = &args.state_dir {
        for c in load_accepted(dir)? {
            peers.insert(c.ik.clone(), c);
        }
    }
    let mut asked: HashMap<String, ()> = HashMap::new();
    let mut answered: HashMap<String, usize> = HashMap::new();
    let mut established: HashMap<String, ()> = HashMap::new();
    // Peers whose send failed once: never retried, but still received.
    let mut send_failed: std::collections::HashSet<String> = std::collections::HashSet::new();
    // Seen-text count per peer from the serve pass above; the wait
    // baseline uses this so it covers exactly what that pass saw.
    let mut served_texts: HashMap<String, usize> = HashMap::new();
    let mut seen_requests = 0usize;
    let mut sent_ids: Vec<String> = Vec::new();
    let mut capped: std::collections::HashSet<String> = std::collections::HashSet::new();
    // Peers the welcome already went out to: never re-sent, but their
    // share of the reply budget stays reserved on every later pass.
    // Loaded from the state dir so a restart (planned or crash-loop)
    // never re-sends; without a state dir, once per run is all we can
    // promise.
    let mut welcomed: std::collections::HashSet<String> = match &args.state_dir {
        Some(dir) => load_welcomed(dir)?,
        None => std::collections::HashSet::new(),
    };
    loop {
        // 1. New knocks: pin from the request, mark the intro seen.
        let reqs = me.snapshot(|r| r.requests.clone());
        for req in reqs.iter().skip(seen_requests) {
            if peers.contains_key(&req.identity_hex) {
                continue;
            }
            // Open-relay bound: past the cap a new knock is refused — not
            // pinned, not answered — and logged. The cap bounds NEW
            // strangers; peers accepted in earlier runs stay served.
            if peers.len() >= args.accept_any_max_peers {
                result("refused_over_peer_cap", &req.identity_hex);
                continue;
            }
            result("intro_received", usize::from(!req.intro_text.is_empty()));
            // One peer's failure must not end the run: like ask/send in
            // the serve loop below, record it and move on to the next peer.
            if let Err(e) = me.client.pin_peer_key(
                req.identity_hex.clone(),
                req.agreement_hex.clone(),
                Some(req.kem_hex.clone()),
            ) {
                result("pin_failed", &req.identity_hex);
                eprintln!("pin failed for {}: {e}", short(&req.identity_hex));
                continue;
            }
            if !req.intro_message_id_hex.is_empty() {
                if let Err(e) = me
                    .client
                    .mark_message_seen(req.identity_hex.clone(), req.intro_message_id_hex.clone())
                {
                    result("seen_failed", &req.identity_hex);
                    eprintln!("mark seen failed for {}: {e}", short(&req.identity_hex));
                    continue;
                }
            }
            // Card.kem is base64 (me.pin decodes it); the request carries
            // the same key as hex — convert so the persisted card
            // round-trips through the next run's re-pin.
            let kem_b64 = match hex::decode(&req.kem_hex).ok().map(|raw| {
                use base64::Engine as _;
                base64::engine::general_purpose::STANDARD.encode(raw)
            }) {
                Some(k) => k,
                None => {
                    result("bad_kem", &req.identity_hex);
                    eprintln!(
                        "accepted knock: bad kem hex for {}",
                        short(&req.identity_hex)
                    );
                    continue;
                }
            };
            result("accepted", &req.identity_hex);
            let card = Card {
                name: format!("peer-{}", short(&req.identity_hex)),
                ik: req.identity_hex.clone(),
                ak: req.agreement_hex.clone(),
                dk: None,
                kem: Some(kem_b64),
                bs: None,
            };
            // Keep the card so the next run re-pins this peer before
            // connect; without the pin the restore deletes their record.
            // A failed save loses only that persistence: log it and serve
            // the peer for this run.
            if let Some(dir) = &args.state_dir {
                if let Err(e) = save_accepted(dir, &card) {
                    result("save_failed", &req.identity_hex);
                    eprintln!("saving accepted peer {}: {e}", short(&req.identity_hex));
                }
            }
            peers.insert(req.identity_hex.clone(), card);
        }
        seen_requests = reqs.len();
        // 2. Restart resume: texts waiting from senders we accepted in an
        // earlier run adopt that peer without a new knock.
        let senders = me.snapshot(|r| {
            r.messages
                .iter()
                .filter(|m| m.is_text)
                .map(|m| m.sender_identity.clone())
                .collect::<Vec<_>>()
        });
        for ik in senders {
            // `r.messages` holds only received messages (the
            // on_message_received callback), never our own sends.
            if !peers.contains_key(&ik) {
                result("resumed", &ik);
                peers.insert(
                    ik.clone(),
                    Card {
                        name: format!("peer-{}", &ik[..8]),
                        ik: ik.clone(),
                        ak: String::new(),
                        dk: None,
                        kem: None,
                        bs: None,
                    },
                );
            }
        }
        // 3. Serve every peer: one ask (idempotent re-form after a restart),
        //    note the session when it forms, one canned reply per new text.
        for (ik, card) in peers.iter() {
            // Snapshot the seen-text count first so the wait baseline below
            // counts exactly what this pass saw — including for peers the
            // ask/skip paths never serve. Taking the baseline AFTER serving
            // would let a text that arrived in between land inside it, and
            // the wait would never wake for it.
            let total = me.snapshot(|r| r.texts_from(ik).len());
            served_texts.insert(ik.clone(), total);
            if !asked.contains_key(ik) {
                match me.ask(card) {
                    Ok(()) => {
                        asked.insert(ik.clone(), ());
                    }
                    Err(e) => {
                        // One peer's failure must not end the run: log it,
                        // stop asking this peer, keep serving everyone else.
                        result("ask_failed", ik);
                        eprintln!("ask failed for {}: {e}", &ik[..8.min(ik.len())]);
                        asked.insert(ik.clone(), ());
                        continue;
                    }
                }
            }
            if !established.contains_key(ik) && me.client.has_session(ik.clone()) {
                established.insert(ik.clone(), ());
                result("established", ik);
            }
            // Canned welcome, once per peer on its first established
            // session — and at most once ever: with a state dir the peer
            // is appended to welcomed-peers.txt BEFORE the send, so a
            // crash mid-send still never re-sends; a failed record write
            // means no welcome this pass (replies still work). Same
            // per-peer budget as replies, and the same send-failure rule:
            // log it, stop replying to this peer, keep serving everyone
            // else.
            let mut welcome_len = 0usize;
            if args.accept_any_welcome && established.contains_key(ik) && !welcomed.contains(ik) {
                let recorded = match &args.state_dir {
                    Some(dir) => match record_welcomed(dir, ik) {
                        Ok(()) => true,
                        Err(e) => {
                            result("welcome_record_failed", ik);
                            eprintln!(
                                "recording welcomed peer {} failed: {e}",
                                &ik[..8.min(ik.len())]
                            );
                            false
                        }
                    },
                    None => true,
                };
                if recorded {
                    welcomed.insert(ik.clone());
                    for line in welcome_lines(&me.name)
                        .iter()
                        .take(welcome_budget(args.accept_any_max_replies))
                    {
                        match me.send(card, line) {
                            Ok(id) => {
                                welcome_len += 1;
                                sent_ids.push(id);
                            }
                            Err(e) => {
                                result("send_failed", ik);
                                eprintln!(
                                    "welcome send failed for {}: {e}",
                                    &ik[..8.min(ik.len())]
                                );
                                send_failed.insert(ik.clone());
                                break;
                            }
                        }
                    }
                    result("welcomed", ik);
                }
            } else if welcomed.contains(ik) {
                welcome_len = welcome_budget(args.accept_any_max_replies);
            }
            let count = answered.entry(ik.clone()).or_insert(0);
            // Per-peer reply cap: past it the peer goes silent (its texts
            // are still received), everyone else keeps being served. A peer
            // whose send already failed is skipped for good: count stays at
            // the replies actually sent, so the result tally is not inflated
            // and we never retry (and re-log) on each new text. The welcome
            // consumes the same budget.
            while !send_failed.contains(ik)
                && *count < total
                && may_reply(*count, welcome_len, args.accept_any_max_replies)
            {
                match me.send(card, &format!("msg-{} from {}", *count + 1, me.name)) {
                    Ok(id) => {
                        *count += 1;
                        sent_ids.push(id);
                    }
                    Err(e) => {
                        // One peer's failure must not end the run: log it,
                        // stop replying to this peer (its texts are still
                        // received), keep serving everyone else.
                        result("send_failed", ik);
                        eprintln!("send failed for {}: {e}", &ik[..8.min(ik.len())]);
                        send_failed.insert(ik.clone());
                        break;
                    }
                }
            }
            if total + welcome_len > args.accept_any_max_replies && capped.insert(ik.clone()) {
                result("reply_cap_reached", ik);
            }
        }
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            break;
        }
        // 4. Wait for anything new: a knock, or a text from any served peer.
        let base_requests = seen_requests;
        // New text means past what we have SEEN, not past what we answered:
        // a peer over the reply cap has more texts than answers, and basing
        // the wait on the answer count would make it return at once, so the
        // loop would spin at 100% CPU until the deadline. The baseline is
        // the serve pass's own snapshot, not a fresh one: re-reading here
        // would fold a text that arrived during the serve pass into the
        // baseline, and the wait would never wake for it.
        let base_texts = served_texts.clone();
        let watch: Vec<String> = peers.keys().cloned().collect();
        if !me.wait(left, |r| {
            r.requests.len() > base_requests
                || watch
                    .iter()
                    .any(|ik| r.texts_from(ik).len() > *base_texts.get(ik).unwrap_or(&0))
                || r.messages
                    .iter()
                    .any(|m| m.is_text && !peers.contains_key(&m.sender_identity))
        }) {
            break;
        }
    }
    result("peers", peers.len());
    result("answered", answered.values().sum::<usize>());
    result(
        "receipts_delivered",
        me.snapshot(|r| sent_ids.iter().filter(|id| r.has_receipt(id, 1)).count()),
    );
    std::thread::sleep(RECEIPT_DRAIN);
    let _ = me.client.disconnect();
    Ok(!established.is_empty())
}

fn block(me: &Peer, cards: &[Card], timeout: Duration) -> Result<bool, String> {
    // The blocks were applied in `run()` before `start`.
    std::thread::sleep(timeout);
    let (requests, messages) = me.snapshot(|r| {
        let req = cards
            .iter()
            .map(|c| r.requests_from(&c.ik).len())
            .sum::<usize>();
        let msg = cards
            .iter()
            .map(|c| r.texts_from(&c.ik).len())
            .sum::<usize>();
        (req, msg)
    });
    result("requests", requests);
    result("received", messages);
    let _ = me.client.disconnect();
    Ok(requests == 0 && messages == 0)
}

fn offline_send(me: &Peer, cards: &[Card], args: &Args, timeout: Duration) -> Result<bool, String> {
    let peer = first(cards)?;
    // Pinned before start (`run`).
    me.ask(peer)?;
    let established = harness::wait_until(timeout, || me.client.has_session(peer.ik.clone()));
    result("established", established);
    if !established {
        return Ok(false);
    }
    // The peer runs `chat --offline-secs N` with N > this pause, so it is
    // offline when these leave: the relay queues them under the recipient.
    std::thread::sleep(Duration::from_secs(args.offline_secs.max(2)));
    let ids = send_n(me, peer, args.send)?;
    let acked = me.wait(timeout, |r| ids.iter().all(|id| r.acks.contains(id)));
    result(
        "acked",
        me.snapshot(|r| ids.iter().filter(|id| r.acks.contains(id)).count()),
    );
    let receipts_ok = me.wait(timeout, |r| ids.iter().all(|id| r.has_receipt(id, 1)));
    result(
        "receipts_delivered",
        me.snapshot(|r| ids.iter().filter(|id| r.has_receipt(id, 1)).count()),
    );
    let _ = me.client.disconnect();
    Ok(acked && receipts_ok)
}

fn expect_none(me: &Peer, timeout: Duration) -> Result<bool, String> {
    std::thread::sleep(timeout);
    let (messages, requests) = me.snapshot(|r| (r.messages.len(), r.requests.len()));
    result("received", messages);
    result("requests", requests);
    let _ = me.client.disconnect();
    Ok(messages == 0 && requests == 0)
}

/// `--steps`: an app's call order, one step at a time, for the first card.
/// Each step prints `STEP <step>`. A step that errors, or an `expect*` or
/// `wait*` that times out, prints the report and exits 1. A run that
/// completes waits `RECEIPT_DRAIN`, then re-checks every count it asserted
/// (the latest assertion of each quantity), that no key event arrived if
/// `nokeyevents` was asserted, and that no error was recorded: a late
/// duplicate or a late event fails the run too. Then it disconnects.
///
/// - `pin` (every card, with its device key), `start` (connect + publish),
///   `ask` (`request_circuit`), `setrcpt` (`set_recipient(ik, Some(ak))`)
/// - `send <text>`
/// - `discon` (`disconnect_transport_only`), `reconnect` (connect + publish
///   on the kept client: the I-1 path, so nothing is re-imported),
///   `kill` (exit 0 with no disconnect: the app killed), `fulldiscon`
///   (the app's full disconnect: store detached, circuits closed, exit 0)
/// - `sleep <secs>`, `waitsession <secs>`, `waitfile <path> <secs>` (until
///   the script signals by creating the file)
/// - `expect <n> <secs>`: until n texts received (more fails: a duplicate)
/// - `expectorder <t1,t2,..>`: the texts received so far start with these,
///   in this order
/// - `expectevent <kind> <n> <secs>`: until n events of that kind (spec
///   §18.9 codes; more fails); n = 0: none may arrive within the window
/// - `expectundelivered <reason> <n> <resent> <secs>`: in one window, until
///   n `PeerUndelivered`, every one with that reason and for an id we sent,
///   and `resent` `ResendEligible`, every one for one of those ids
/// - `expectreceipts <n> <secs>`: until n of our messages have a delivered
///   receipt
/// - `expectacks <n> <secs>`: until n of our messages have the relay's ack;
///   an ack for an id we never sent (another spelling) fails
/// - `nokeyevents`: no key event (held to the end)
/// - `expectcircuits <n> <secs>`: until n `on_circuit_established` for the
///   peer (more fails)
/// - `stamp <label>`: prints `STAMP <label> <unix seconds>` (the script
///   lines the delay proxy's frame log up with it)
/// - `steady <500|1000|2000|off>`: steady traffic (§B), in the foreground
/// - `sendlong <bytes> <label>`: a text of exactly that many UTF-8 bytes,
///   starting with the label
/// - `sendfile <bytes> <%-escaped name> [mime]`: a file of `file_bytes`
/// - `sendmaxfile <0|1>`: a file whose plaintext is exactly
///   `MAX_FILE_PLAINTEXT` (0, must be accepted) or one byte more (1, must be
///   refused with `FileTooLarge` and send nothing)
/// - `expectfiles <n> <secs>`: until n files received, every one with
///   exactly the expected bytes (more fails)
/// - `expectfilename <index> <%-escaped name>`: the index-th file received
///   carries exactly this (cleaned) name
/// - `settimer <secs>`: the disappearing timer (§I.2) for the peer
/// - `expecttimer <secs> <by_me 0|1> <n> <wait>`: until n timer changes
///   reported, the latest being (secs, by_me); n held
/// - `expectexpire <secs>`: every text and file received so far carries
///   this `expire_secs` (held)
/// - `expectpurged <n> <secs>`: until n disappearing messages purged
/// - `expectresumed <0|1>`: the current TLS connection did (1) or did not
///   (0) resume from a ticket, and the relay accepted this connection's
///   publish (its connection proof, bound to this connection's exporter)
/// - with `--features e2e-hooks` only (test hooks in the core, §C):
///   `clockoffset <±secs>` (the pair clock), `askttl <secs>` (blind ask
///   timeout), `bumpcounter <n>` (pair counter desync), `replaceps`
///   (pair-secret mismatch), `expectepoch <day> <counter>` (the stored
///   pair epoch)
/// - `expectrequests <n> <secs>`: until n message requests from the peer
///   (more fails); `accept`: pin the latest one's keys (its knock's ML-KEM
///   key included) and ask
/// - `report`: `RESULT received=[..] receipts_delivered=N ... events=k:n,..`
fn script(me: &Peer, cards: &[Card], steps: &str) -> Result<bool, String> {
    let peer = first(cards)?;
    let mut held = Held::default();
    for step in steps.split(';').map(str::trim).filter(|s| !s.is_empty()) {
        println!("STEP {step}");
        let ok = run_step(me, cards, peer, step, &mut held).unwrap_or_else(|e| {
            println!("STEP {step} error: {e}");
            false
        });
        if !ok {
            println!("STEP {step} FAILED");
            report(me, peer);
            return Ok(false);
        }
    }
    // Our last delivered receipts (and a notice) leave before we go: one
    // re-scheduled by a reconnect is still in its 0.5-3 s window. Anything
    // late (a duplicate, a second event) has arrived by now too.
    std::thread::sleep(RECEIPT_DRAIN);
    let broken = me.snapshot(|r| held.broken(r));
    let _ = me.client.disconnect();
    if !broken.is_empty() {
        println!("STEP final re-check FAILED: {}", broken.join("; "));
        report(me, peer);
        return Ok(false);
    }
    Ok(true)
}

/// A count that must still hold at the end of the run.
type Count = Box<dyn Fn(&Recorded) -> usize>;

/// The counts a run asserted, by quantity: a later assertion of the same
/// quantity (`expect 2`, then `expect 4`) replaces the earlier one.
#[derive(Default)]
struct Held(Vec<(String, usize, Count)>);

impl Held {
    fn hold(&mut self, what: String, want: usize, count: Count) {
        self.0.retain(|(w, _, _)| *w != what);
        self.0.push((what, want, count));
    }

    /// Every held count that changed, and any recorded error.
    fn broken(&self, r: &Recorded) -> Vec<String> {
        let mut out: Vec<String> = self
            .0
            .iter()
            .filter_map(|(what, want, count)| {
                let got = count(r);
                (got != *want).then(|| format!("{what}: {got}, asserted {want}"))
            })
            .collect();
        out.extend(r.errors.iter().map(|e| format!("error: {e}")));
        out
    }
}

/// `n` was reached within the window, and is held to the end.
fn hold_count(me: &Peer, held: &mut Held, what: String, n: usize, secs: f64, count: Count) -> bool {
    let ok = wait_count(me, n, secs, &count);
    held.hold(what, n, count);
    ok
}

fn run_step(
    me: &Peer,
    cards: &[Card],
    peer: &Card,
    step: &str,
    held: &mut Held,
) -> Result<bool, String> {
    let (op, arg) = step.split_once(' ').unwrap_or((step, ""));
    let mut args = arg.split_whitespace();
    let mut num = |what: &str| -> Result<f64, String> {
        args.next()
            .and_then(|a| a.parse::<f64>().ok())
            .filter(|v| v.is_finite() && *v >= 0.0)
            .ok_or_else(|| format!("{op}: missing or bad {what}"))
    };
    let start_wait = Duration::from_secs(15);
    let ik = peer.ik.clone();
    match op {
        "pin" => cards.iter().try_for_each(|c| me.pin(c)).map(|_| true),
        "start" | "reconnect" => me.start(start_wait).map(|_| true),
        "ask" => me.ask(peer).map(|_| true),
        "setrcpt" => me
            .client
            .set_recipient(peer.ik.clone(), Some(peer.ak.clone()))
            .map(|_| true)
            .map_err(|e| e.to_string()),
        "send" => me.send(peer, arg).map(|_| true),
        "discon" => me
            .client
            .disconnect_transport_only()
            .map(|_| true)
            .map_err(|e| e.to_string()),
        "kill" => std::process::exit(0),
        // The app's full disconnect (`rchat_disconnect`, e.g. Settings →
        // Save & Reconnect): the store is detached first (the FFI's
        // disconnect generation refuses its later writes), then the client
        // disconnects (closing its circuits); the process then exits, and
        // the script starts it again from its state dir (the app's
        // initialize + import + connect).
        "fulldiscon" => {
            me.client.detach_state_store();
            let _ = me.client.disconnect();
            std::process::exit(0)
        }
        "sleep" => {
            std::thread::sleep(Duration::from_secs_f64(num("seconds")?));
            Ok(true)
        }
        "waitsession" => {
            let t = Duration::from_secs_f64(num("seconds")?);
            Ok(harness::wait_until(t, || {
                me.client.has_session(peer.ik.clone())
            }))
        }
        "waitfile" => {
            let (path, secs) = arg
                .rsplit_once(' ')
                .and_then(|(p, t)| Some((p, t.parse::<f64>().ok()?)))
                .filter(|(_, t)| t.is_finite() && *t >= 0.0)
                .ok_or_else(|| "waitfile: <path> <seconds>".to_string())?;
            let t = Duration::from_secs_f64(secs);
            Ok(harness::wait_until(t, || {
                std::path::Path::new(path).exists()
            }))
        }
        "expect" => {
            let (n, t) = (num("count")? as usize, num("seconds")?);
            let count: Count = Box::new(move |r| r.texts_from(&ik).len());
            Ok(hold_count(me, held, "texts".into(), n, t, count))
        }
        "expectorder" => {
            let want: Vec<String> = arg
                .split(',')
                .filter(|t| !t.is_empty())
                .map(str::to_string)
                .collect();
            let out_of_order: Count =
                Box::new(move |r| usize::from(!r.texts_from(&ik).starts_with(&want)));
            let ok = me.snapshot(|r| out_of_order(r)) == 0;
            held.hold("texts out of order".into(), 0, out_of_order);
            Ok(ok)
        }
        "expectevent" => {
            let kind = num("kind")? as i32;
            let (n, t) = (num("count")? as usize, num("seconds")?);
            let count: Count = Box::new(move |r| r.events_of(kind));
            Ok(hold_count(me, held, format!("events {kind}"), n, t, count))
        }
        "expectundelivered" => {
            let reason = num("reason")? as u8;
            let (n, resent) = (num("count")? as usize, num("resent count")? as usize);
            let t = Duration::from_secs_f64(num("seconds")?);
            me.wait(t, |r| {
                r.undelivered().len() >= n && r.resend_eligible().len() >= resent
            });
            // Exactly n, all with this reason and for ids we sent; every
            // ResendEligible names one of those ids.
            let stray: Count = Box::new(move |r| {
                let und = r.undelivered();
                let bad = und
                    .iter()
                    .filter(|(why, id)| *why != reason || !r.sent.contains_key(id))
                    .count();
                let foreign = r
                    .resend_eligible()
                    .iter()
                    .filter(|id| !und.iter().any(|(_, u)| u == *id))
                    .count();
                bad + foreign
            });
            let ok = me.snapshot(|r| {
                r.undelivered().len() == n && r.resend_eligible().len() == resent && stray(r) == 0
            });
            held.hold("events 2".into(), n, Box::new(|r| r.events_of(2)));
            held.hold("events 10".into(), resent, Box::new(|r| r.events_of(10)));
            held.hold("stray undelivered or resend".into(), 0, stray);
            Ok(ok)
        }
        "expectreceipts" => {
            let (n, t) = (num("count")? as usize, num("seconds")?);
            let count: Count = Box::new(Recorded::delivered_sent);
            Ok(hold_count(me, held, "receipts".into(), n, t, count))
        }
        "expectacks" => {
            let (n, t) = (num("count")? as usize, num("seconds")?);
            let count: Count = Box::new(Recorded::acked_sent);
            let foreign: Count =
                Box::new(|r| r.acks.iter().filter(|a| !r.sent.contains_key(*a)).count());
            let ok = hold_count(me, held, "acks".into(), n, t, count);
            let clean = me.snapshot(|r| foreign(r)) == 0;
            held.hold("acks for ids we never sent".into(), 0, foreign);
            Ok(ok && clean)
        }
        "nokeyevents" => {
            // Only the warnings count: 2 mismatch, 3 bad signature. Code 5
            // (an ML-KEM key learned from a contact's knock) is informational.
            let count: Count = Box::new(|r| {
                r.key_events
                    .iter()
                    .filter(|(_, code, _)| matches!(code, 2 | 3))
                    .count()
            });
            let ok = me.snapshot(|r| count(r)) == 0;
            held.hold("mismatch key events".into(), 0, count);
            Ok(ok)
        }
        "expectrequests" => {
            let (n, t) = (num("count")? as usize, num("seconds")?);
            let count: Count = Box::new(move |r| r.requests_from(&ik).len());
            Ok(hold_count(me, held, "requests".into(), n, t, count))
        }
        // Accept the peer's request as the app does: pin the keys its knock
        // carried (with its ML-KEM key, §A.5), then ask.
        "accept" => {
            let req = me
                .snapshot(|r| r.requests_from(&peer.ik).into_iter().last())
                .ok_or("accept: no request from the peer")?;
            println!(
                "REQUEST kem_hex_len={} intro={:?}",
                req.kem_hex.len(),
                req.intro_text
            );
            if req.kem_hex.len() != 2368 {
                return Err(format!(
                    "request carries a {}-hex ML-KEM key",
                    req.kem_hex.len()
                ));
            }
            me.client
                .pin_peer_key(
                    req.identity_hex.clone(),
                    req.agreement_hex.clone(),
                    Some(req.kem_hex),
                )
                .map_err(|e| e.to_string())?;
            me.ask(peer).map(|_| true)
        }
        "expectcircuits" => {
            let (n, t) = (num("count")? as usize, num("seconds")?);
            let count: Count = Box::new(move |r| r.circuits_with(&ik));
            Ok(hold_count(me, held, "circuits".into(), n, t, count))
        }
        "stamp" => {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|e| e.to_string())?
                .as_secs_f64();
            println!("STAMP {arg} {now:.6}");
            Ok(true)
        }
        "steady" => {
            let (on, ms) = if arg == "off" {
                (false, rchat_core::steady::STEADY_DEFAULT_SLOT_MS)
            } else {
                (true, num("slot ms")? as u32)
            };
            me.client
                .set_steady_traffic(on, ms, true)
                .map(|_| true)
                .map_err(|e| e.to_string())
        }
        "sendlong" => {
            let len = num("bytes")? as usize;
            let label = args.next().ok_or("sendlong: <bytes> <label>")?;
            if label.len() > len {
                return Err("sendlong: label longer than the text".into());
            }
            let text = format!("{label}{}", "x".repeat(len - label.len()));
            me.send(peer, &text).map(|_| true)
        }
        "sendfile" => {
            let len = num("bytes")? as usize;
            let name = harness::pct_decode(args.next().ok_or("sendfile: <bytes> <name> [mime]")?)?;
            let mime = args.next().unwrap_or("application/octet-stream");
            me.send_file(peer, &name, mime, len).map(|_| true)
        }
        "sendmaxfile" => {
            use rchat_core::file_msg::{FILE_HEADER_LEN, MAX_FILE_PLAINTEXT};
            let over = num("0|1")? as usize;
            let (name, mime) = ("max.bin", "application/octet-stream");
            let len = MAX_FILE_PLAINTEXT - FILE_HEADER_LEN - name.len() - mime.len() + over;
            let outcome = me.send_file(peer, name, mime, len);
            match (over, outcome) {
                (0, r) => r.map(|_| true),
                (_, Err(e)) if e.to_lowercase().contains("too large") => Ok(true),
                (_, Err(e)) => Err(format!("refused, but not as too large: {e}")),
                (_, Ok(id)) => Err(format!("a file over the limit was sent as {id}")),
            }
        }
        "expectfiles" => {
            let (n, t) = (num("count")? as usize, num("seconds")?);
            let from = ik.clone();
            let count: Count =
                Box::new(move |r| r.files.iter().filter(|f| f.sender == from).count());
            let ok = hold_count(me, held, "files".into(), n, t, count);
            let bad: Count = Box::new(|r| r.files.iter().filter(|f| !f.content_ok).count());
            let clean = me.snapshot(|r| bad(r)) == 0;
            held.hold("files with wrong bytes".into(), 0, bad);
            Ok(ok && clean)
        }
        "expectfilename" => {
            let index = num("index")? as usize;
            let want = harness::pct_decode(args.next().ok_or("expectfilename: <index> <name>")?)?;
            let got = me.snapshot(|r| r.files.get(index).map(|f| f.name.clone()));
            println!("FILENAME {index} {got:?}");
            Ok(got.as_deref() == Some(want.as_str()))
        }
        "settimer" => {
            let secs = num("seconds")? as u32;
            let outcome = me
                .client
                .set_disappearing_timer(peer.ik.clone(), secs)
                .map_err(|e| e.to_string())?;
            println!("TIMER set {secs}: {outcome:?}");
            Ok(true)
        }
        "expecttimer" => {
            let secs = num("timer seconds")? as u32;
            let by_me = num("by_me")? != 0.0;
            let (n, t) = (num("count")? as usize, num("seconds")?);
            let from = ik.clone();
            let count: Count =
                Box::new(move |r| r.timers.iter().filter(|x| x.peer == from).count());
            let ok = hold_count(me, held, "timer changes".into(), n, t, count);
            let latest = me.snapshot(|r| r.timers.iter().rev().find(|x| x.peer == ik).cloned());
            Ok(ok && latest.is_some_and(|x| x.secs == secs && x.by_me == by_me))
        }
        "expectexpire" => {
            let secs = num("seconds")? as u32;
            let from = ik.clone();
            let bad: Count = Box::new(move |r| r.expire_mismatches(&from, secs));
            let ok = me.snapshot(|r| bad(r)) == 0;
            held.hold(format!("received without expire_secs {secs}"), 0, bad);
            Ok(ok)
        }
        "expectpurged" => {
            let (n, t) = (num("count")? as usize, num("seconds")?);
            let count: Count = Box::new(|r| r.purged.len());
            Ok(hold_count(me, held, "purged".into(), n, t, count))
        }
        "expectresumed" => {
            let want = num("0|1")? != 0.0;
            let resumed = me.client.tls_session_resumed();
            let proven = me.client.is_key_bundle_published();
            let tickets = me.client.tls_ticket_count();
            println!("TLS resumed={resumed} publish_accepted={proven} tickets={tickets}");
            Ok(resumed == want && proven)
        }
        "clockoffset" | "askttl" | "bumpcounter" | "replaceps" | "expectepoch" => {
            hook_step(me, peer, op, arg)
        }
        "report" => {
            report(me, peer);
            Ok(true)
        }
        other => Err(format!("unknown step {other:?}")),
    }
}

/// The steps that need the core's test hooks (`--features e2e-hooks`).
#[cfg(feature = "e2e-hooks")]
fn hook_step(me: &Peer, peer: &Card, op: &str, arg: &str) -> Result<bool, String> {
    let e = |e: rchat_core::RChatError| e.to_string();
    let int = || {
        arg.trim()
            .parse::<i64>()
            .map_err(|_| format!("{op}: bad number {arg:?}"))
    };
    match op {
        "clockoffset" => me.client.test_set_pair_clock_offset(int()?).map_err(e)?,
        "askttl" => {
            let secs = arg
                .trim()
                .parse::<f64>()
                .ok()
                .filter(|t| t.is_finite() && *t > 0.0);
            let secs = secs.ok_or("askttl: <seconds>")?;
            me.client
                .test_set_blind_ask_ttl(Duration::from_secs_f64(secs))
                .map_err(e)?
        }
        "bumpcounter" => {
            let by = u32::try_from(int()?).map_err(|_| "bumpcounter: <n>")?;
            me.client
                .test_bump_pair_counter(peer.ik.clone(), by)
                .map_err(e)?
        }
        "replaceps" => me
            .client
            .test_replace_pair_secret(peer.ik.clone())
            .map_err(e)?,
        "expectepoch" => {
            let want: Vec<i64> = arg
                .split_whitespace()
                .map(|v| v.parse::<i64>())
                .collect::<Result<_, _>>()
                .map_err(|_| "expectepoch: <day> <counter>")?;
            let epoch = me.client.test_pair_epoch(peer.ik.clone());
            println!("EPOCH {epoch:?}");
            return Ok(want.len() == 2
                && epoch.is_some_and(|(d, c)| i64::from(d) == want[0] && i64::from(c) == want[1]));
        }
        _ => return Err(format!("unknown hook step {op}")),
    }
    Ok(true)
}

#[cfg(not(feature = "e2e-hooks"))]
fn hook_step(_: &Peer, _: &Card, op: &str, _: &str) -> Result<bool, String> {
    Err(format!(
        "{op}: this test client was built without --features e2e-hooks"
    ))
}

/// Wait until `count` reaches `n`, then hold it to exactly `n` (more is a
/// duplicate). `n = 0`: the count must stay 0 for the whole window.
fn wait_count(me: &Peer, n: usize, secs: f64, count: &Count) -> bool {
    let t = Duration::from_secs_f64(secs);
    if n == 0 {
        return !me.wait(t, |r| count(r) > 0);
    }
    me.wait(t, |r| count(r) >= n) && me.snapshot(|r| count(r)) == n
}

fn report(me: &Peer, peer: &Card) {
    let line = me.snapshot(|r| {
        let mut kinds: Vec<i32> = r.status.iter().map(|e| e.code()).collect();
        kinds.sort_unstable();
        kinds.dedup();
        let events = kinds
            .iter()
            .map(|k| format!("{k}:{}", r.events_of(*k)))
            .collect::<Vec<_>>()
            .join(",");
        let reasons: Vec<u8> = r.undelivered().iter().map(|(why, _)| *why).collect();
        format!(
            "received={:?} files={:?} timers={:?} purged={} sent={} receipts_delivered={} acked={} resent={} events={} undelivered_reasons={:?} key_events={} errors={:?}",
            r.texts_from(&peer.ik).iter().map(|t| if t.len() > 40 { format!("{}…({} B)", &t[..t.char_indices().nth(24).map_or(t.len(), |(i, _)| i)], t.len()) } else { t.clone() }).collect::<Vec<_>>(),
            r.files.iter().map(|f| (f.name.clone(), f.len, f.expire_secs, f.content_ok)).collect::<Vec<_>>(),
            r.timers.iter().map(|t| (t.secs, t.by_me)).collect::<Vec<_>>(),
            r.purged.len(),
            r.sent_order.len(),
            r.delivered_sent(),
            r.acked_sent(),
            r.resent.len(),
            events,
            reasons,
            r.key_events.len(),
            r.errors,
        )
    });
    println!("RESULT {line}");
}

#[cfg(test)]
mod tests {
    use super::harness::{read_records, Card, CardDk, FileSink};
    use rchat_core::state_store::StateSink;

    #[test]
    fn short_never_panics_on_short_or_non_ascii_ids() {
        assert_eq!(super::short("abcdef01abcdef02"), "abcdef01");
        assert_eq!(super::short("abc"), "abc");
        assert_eq!(super::short(""), "");
        // 8 bytes that are not one char each: byte slicing would panic here.
        let non_ascii = "日本語abc";
        assert_eq!(super::short(non_ascii), non_ascii);
    }

    fn key64(c: char) -> String {
        c.to_string().repeat(64)
    }

    #[test]
    fn welcome_lines_are_generic_and_linkless() {
        let lines = super::welcome_lines("TestContact");
        assert_eq!(lines.len(), super::WELCOME_LINE_COUNT);
        for line in &lines {
            assert!(!line.contains("http"), "no links in {line}");
        }
        // The contact name comes from --name, nothing hard-coded: every
        // line that names the contact uses what was passed in.
        assert!(lines[1].contains("TestContact"));
        assert!(lines[2].contains("TestContact"));
        assert!(lines[3].contains("TestContact"));
    }

    #[test]
    fn welcomed_record_survives_a_restart_and_stays_0600() {
        let dir = std::env::temp_dir().join(format!("rchat-welcomed-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ik = key64('a');
        // Run 1: the peer is not yet recorded, so it is recorded BEFORE
        // its welcome is sent — a crash mid-send then still never
        // re-sends.
        assert!(super::load_welcomed(&dir).unwrap().is_empty());
        super::record_welcomed(&dir, &ik).unwrap();
        // Run 2 with the same state dir: the peer loads as welcomed, so
        // nothing is sent to it.
        let run2 = super::load_welcomed(&dir).unwrap();
        assert!(run2.contains(&ik), "second run sends nothing");
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            let mode = std::fs::metadata(dir.join(super::WELCOMED_LOG))
                .unwrap()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "welcomed-peers.txt is 0600");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    // The serve loop's own reply rule (super::may_reply): replies run
    // while welcome + replies stay under the cap. The welcome can never
    // overflow the budget, and replies stop at max − welcome_len, so a
    // peer's total outbound stays capped no matter how the two mix.
    #[test]
    fn welcome_consumes_the_same_per_peer_reply_budget() {
        for max in [0usize, 1, 2, 3, 4, 5, 200] {
            let wl = super::welcome_budget(max);
            assert!(
                wl <= super::WELCOME_LINE_COUNT,
                "never more lines than the welcome has"
            );
            assert!(wl <= max, "welcome never overflows the budget");
            let mut replies = 0usize;
            while super::may_reply(replies, wl, max) {
                replies += 1;
            }
            assert!(
                replies + wl <= max,
                "welcome + replies stay capped (max={max})"
            );
            if max > super::WELCOME_LINE_COUNT {
                assert_eq!(
                    wl,
                    super::WELCOME_LINE_COUNT,
                    "full sequence fits (max={max})"
                );
                assert_eq!(
                    replies,
                    max - super::WELCOME_LINE_COUNT,
                    "replies get the remainder"
                );
            } else {
                assert_eq!(wl, max, "welcome fills the whole budget (max={max})");
                assert_eq!(replies, 0, "no budget left for replies");
            }
        }
    }

    #[test]
    fn cards_v1_and_v2_round_trip_and_bad_ones_are_refused() {
        let v1 = format!(r#"{{"n":"A","ik":"{}","ak":"{}"}}"#, key64('A'), key64('b'));
        let c = Card::parse(&v1).unwrap();
        assert_eq!((c.ik.as_str(), c.dk.is_none()), (key64('a').as_str(), true));
        assert_eq!(Card::parse(&c.to_json()).unwrap(), c);
        assert!(!c.to_json().contains("\"v\""), "a v1 card stays v1");

        let dk = CardDk {
            dk: "04".to_string() + &"c".repeat(128),
            dkh: false,
            dks: "d".repeat(128),
        };
        let v2 = Card {
            dk: Some(dk.clone()),
            ..c.clone()
        };
        let json = v2.to_json();
        assert!(json.starts_with(r#"{"v":2,"n":"A""#), "{json}");
        assert_eq!(Card::parse(&json).unwrap(), v2);

        let partial = json.replace(r#","dkh":false"#, "");
        assert!(Card::parse(&partial).is_err(), "v2 without dkh");
        assert!(
            Card::parse(&json.replace(r#""v":2"#, r#""v":1"#)).is_err(),
            "v1 with a dk"
        );
        assert!(Card::parse(&json.replace(r#""v":2"#, r#""v":3"#)).is_err());
        assert!(Card::parse(&json.replace(&"d".repeat(128), &"d".repeat(126))).is_err());

        // R1 (ahead of card v3): the ML-KEM key travels as base64 of 1184 bytes.
        use base64::Engine as _;
        let b64 = |n: usize| base64::engine::general_purpose::STANDARD.encode(vec![7u8; n]);
        let with_kem = Card {
            kem: Some(b64(1184)),
            ..c.clone()
        };
        assert_eq!(Card::parse(&with_kem.to_json()).unwrap(), with_kem);
        let short = Card {
            kem: Some(b64(1183)),
            ..c.clone()
        };
        assert!(Card::parse(&short.to_json()).is_err(), "kem of 1183 bytes");

        // Card v3 as the apps write it: kem and bs, device key optional.
        let v3 = Card {
            bs: Some(b64(64)),
            ..with_kem.clone()
        };
        let json3 = v3.to_json();
        assert!(json3.starts_with(r#"{"v":3,"n":"A""#), "{json3}");
        assert_eq!(Card::parse(&json3).unwrap(), v3);
        let v3dk = Card {
            dk: Some(dk.clone()),
            ..v3.clone()
        };
        assert_eq!(Card::parse(&v3dk.to_json()).unwrap(), v3dk);
        assert!(
            Card::parse(&json3.replace(&format!(r#","bs":"{}""#, b64(64)), "")).is_err(),
            "v3 without bs"
        );
        assert!(
            Card::parse(&json3.replace(&b64(64), &b64(63))).is_err(),
            "bs of 63 bytes"
        );
        assert!(Card::parse(&json3.replace(r#""v":3"#, r#""v":4"#)).is_err());
        assert!(Card::parse(&with_kem.to_json().replace("BwcH", "!!!!")).is_err());
    }

    #[test]
    fn file_sink_writes_replaces_deletes_and_reads_back() {
        // A fresh directory of our own (create_dir fails if it exists).
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("rchat-filesink-{}-{nanos}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let sink = FileSink(dir.clone());
        let key = "0123456789abcdef0123456789abcdef";
        sink.write(key, b"one").unwrap();
        sink.write(key, b"two").unwrap();
        sink.write("meta", b"m").unwrap();
        std::fs::write(dir.join("sent.jsonl"), b"[]\n").unwrap(); // not a record
        let mut got = read_records(&dir).unwrap();
        got.sort();
        assert_eq!(
            got,
            vec![
                (key.to_string(), b"two".to_vec()),
                ("meta".to_string(), b"m".to_vec())
            ]
        );
        sink.write(key, b"").unwrap();
        sink.write(key, b"").unwrap(); // deleting a missing record is fine
        assert_eq!(read_records(&dir).unwrap().len(), 1);
        assert!(sink.write("../escape", b"x").is_err(), "only record keys");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
