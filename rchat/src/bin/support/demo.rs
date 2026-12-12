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

//! The demo contact (`test-ios-companion --demo`): accepts every
//! message request, welcomes each person once and echoes their messages.
//! Nothing here logs message content or identities; only counts and events.

use super::harness::{Card, Peer};
use rchat_core::ConnectionStatus;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

pub const WELCOME: &str = "Hi, this is the rChat demo contact. Messages here are end-to-end encrypted. Send me anything and I'll reply.";
const MAX_ECHO_CHARS: usize = 500;
/// Entries idle for longer than this are forgotten.
const KEEP: Duration = Duration::from_secs(24 * 3600);
/// Hard cap on each remembered set (oldest dropped first).
const CAP: usize = 10_000;
/// At most this many people are accepted (pinned, with a session) at once;
/// at the cap the least recently active is unpinned to make room.
pub const MAX_PEOPLE: usize = 2_000;
/// New people accepted per minute and per hour; over either, a request is
/// left unanswered (the sender can knock again later).
pub const MAX_ACCEPTS_PER_MINUTE: usize = 30;
pub const MAX_ACCEPTS_PER_HOUR: usize = 500;
/// A reply that cannot be sent for this long is dropped.
const REPLY_TTL: Duration = Duration::from_secs(600);
/// Not connected for this long: connect and publish again.
const DOWN_FOR: Duration = Duration::from_secs(10);

/// "You said: <text>", the text cut to 500 characters.
pub fn echo_text(text: &str) -> String {
    let cut: String = text.chars().take(MAX_ECHO_CHARS).collect();
    format!("You said: {cut}")
}

/// "Got your photo, thanks." for a received file, by its MIME type.
pub fn file_reply(mime: &str) -> String {
    let m = mime.to_ascii_lowercase();
    let kind = if m.starts_with("image/") {
        "photo"
    } else if m.starts_with("audio/") {
        "voice message"
    } else if m.starts_with("video/") {
        "video"
    } else {
        "file"
    };
    format!("Got your {kind}, thanks.")
}

/// The people the demo has accepted: when each was last active and whether
/// they were welcomed, plus the accept rate limiter.
#[derive(Default)]
pub struct Roster {
    people: HashMap<String, (Instant, bool)>,
    accepts: VecDeque<Instant>,
}

impl Roster {
    pub fn contains(&self, ik: &str) -> bool {
        self.people.contains_key(ik)
    }

    pub fn len(&self) -> usize {
        self.people.len()
    }

    pub fn is_empty(&self) -> bool {
        self.people.is_empty()
    }

    /// Whether one more new person may be accepted at `now`; counts it if so.
    pub fn admit(&mut self, now: Instant) -> bool {
        let hour = Duration::from_secs(3600);
        while self
            .accepts
            .front()
            .is_some_and(|t| now.duration_since(*t) >= hour)
        {
            self.accepts.pop_front();
        }
        let minute = self
            .accepts
            .iter()
            .filter(|t| now.duration_since(**t) < Duration::from_secs(60))
            .count();
        if minute >= MAX_ACCEPTS_PER_MINUTE || self.accepts.len() >= MAX_ACCEPTS_PER_HOUR {
            return false;
        }
        self.accepts.push_back(now);
        true
    }

    /// Record activity (adding the person if new).
    pub fn touch(&mut self, ik: &str, now: Instant) {
        self.people.entry(ik.to_string()).or_insert((now, false)).0 = now;
    }

    /// True once, the first time it is asked for this person.
    pub fn first_welcome(&mut self, ik: &str) -> bool {
        let e = self
            .people
            .entry(ik.to_string())
            .or_insert((Instant::now(), false));
        !std::mem::replace(&mut e.1, true)
    }

    /// Remove and return the least recently active person.
    pub fn evict_lru(&mut self) -> Option<String> {
        let ik = self
            .people
            .iter()
            .min_by_key(|(_, (t, _))| *t)
            .map(|(k, _)| k.clone())?;
        self.people.remove(&ik);
        Some(ik)
    }

    /// Remove and return everyone idle for `KEEP` or more, then the least
    /// recently active while over `MAX_PEOPLE`.
    pub fn trim(&mut self, now: Instant) -> Vec<String> {
        let mut gone: Vec<String> = self
            .people
            .iter()
            .filter(|(_, (t, _))| now.duration_since(*t) >= KEEP)
            .map(|(k, _)| k.clone())
            .collect();
        for k in &gone {
            self.people.remove(k);
        }
        while self.people.len() > MAX_PEOPLE {
            match self.evict_lru() {
                Some(k) => gone.push(k),
                None => break,
            }
        }
        gone
    }
}

/// Forget a person for good: unpin (which closes any circuit) and drop
/// their queued replies.
fn forget(me: &Peer, queue: &mut VecDeque<Outgoing>, ik: &str) {
    let _ = me.client.unpin_peer_key(ik.to_string());
    queue.retain(|o| o.to != ik);
    println!("demo: forgot an idle person");
}

/// `forget` for one person with nothing queued (the integration test).
pub fn forget_person(me: &Peer, ik: &str) {
    forget(me, &mut VecDeque::new(), ik);
}

struct Outgoing {
    to: String,
    text: String,
    queued: Instant,
}

/// Insert, then keep the map within `CAP` and `KEEP`.
fn remember<V>(map: &mut HashMap<String, (Instant, V)>, key: String, v: V) {
    map.insert(key, (Instant::now(), v));
    if map.len() > CAP {
        if let Some(oldest) = map
            .iter()
            .min_by_key(|(_, (t, _))| *t)
            .map(|(k, _)| k.clone())
        {
            map.remove(&oldest);
        }
    }
}

fn card_for(ik: &str) -> Card {
    Card {
        name: String::new(),
        ik: ik.to_string(),
        ak: String::new(),
        dk: None,
        kem: None,
        bs: None,
    }
}

/// Connect and publish, retrying until the relay accepts the bundle (or
/// `stop`). A relay that is down at boot is not fatal.
pub fn start_with_retry(me: &Peer, stop: &AtomicBool) {
    while !stop.load(Ordering::Relaxed) {
        match me.start(Duration::from_secs(15)) {
            Ok(()) => return,
            Err(_) => {
                println!("demo: relay not reachable yet, retrying");
                std::thread::sleep(Duration::from_secs(5));
            }
        }
    }
}

/// Runs until `stop` is set or `duration` (None = forever) ends.
pub fn run(me: &Peer, stop: &AtomicBool, duration: Option<Duration>) {
    let end = duration.map(|d| Instant::now() + d);
    // Per person: whether the welcome went out. Per message id: handled.
    let mut people = Roster::default();
    let mut handled: HashMap<String, (Instant, ())> = HashMap::new();
    let mut queue: VecDeque<Outgoing> = VecDeque::new();
    let mut down_since: Option<Instant> = None;
    let mut last_prune = Instant::now();
    let (mut accepted, mut replied) = (0u64, 0u64);

    while !stop.load(Ordering::Relaxed) && end.is_none_or(|e| Instant::now() < e) {
        // Take what arrived; keep the recorder's growth bounded.
        let (messages, requests, files, status) = {
            let mut r = me.rec.lock().unwrap();
            r.acks.clear();
            r.receipts.clear();
            r.status.clear();
            r.errors.clear();
            r.circuits.clear();
            r.key_events.clear();
            r.timers.clear();
            r.purged.clear();
            r.resent.clear();
            while r.sent_order.len() > CAP {
                let id = r.sent_order.remove(0);
                r.sent.remove(&id);
                r.sent_expire.remove(&id);
            }
            (
                std::mem::take(&mut r.messages),
                std::mem::take(&mut r.requests),
                std::mem::take(&mut r.files),
                r.connection.clone(),
            )
        };

        for req in requests {
            let ik = req.identity_hex.clone();
            if !people.contains(&ik) {
                let now = Instant::now();
                if !people.admit(now) {
                    println!("demo: request over the rate limit, left unanswered");
                    continue;
                }
                if people.len() >= MAX_PEOPLE {
                    if let Some(old) = people.evict_lru() {
                        forget(me, &mut queue, &old);
                    }
                }
            }
            let pinned = me
                .client
                .pin_peer_key(ik.clone(), req.agreement_hex, Some(req.kem_hex))
                .is_ok();
            if pinned && !people.contains(&ik) {
                people.touch(&ik, Instant::now());
                accepted += 1;
                println!("demo: accepted a request ({accepted} so far)");
            }
            // Already pinned (a repeat request) is fine; blocked or
            // conflicting keys fail the ask and are left alone.
            if me.ask(&card_for(&ik)).is_err() {
                continue;
            }
            if !req.intro_message_id_hex.is_empty() {
                let _ = me
                    .client
                    .mark_message_seen(ik.clone(), req.intro_message_id_hex.clone());
            }
            // The app's first message travels as the intro, which the core
            // does not deliver again: answer it from here.
            if !req.intro_text.is_empty() && handled.insert_new(&req.intro_message_id_hex) {
                answer(&mut people, &mut queue, &ik, &echo_text(&req.intro_text));
            }
        }

        for m in messages {
            if !m.is_text || !handled.insert_new(&m.id) {
                continue;
            }
            let _ = me
                .client
                .send_read_receipt(m.sender_identity.clone(), vec![m.id.clone()]);
            let text = String::from_utf8_lossy(&m.content);
            answer(
                &mut people,
                &mut queue,
                &m.sender_identity,
                &echo_text(&text),
            );
        }
        for f in files {
            if !handled.insert_new(&f.id) {
                continue;
            }
            let _ = me
                .client
                .send_read_receipt(f.sender.clone(), vec![f.id.clone()]);
            answer(&mut people, &mut queue, &f.sender, &file_reply(&f.mime));
        }

        // Send in order; a person whose send failed waits for the next pass
        // (no session yet), and a reply older than REPLY_TTL is dropped.
        let mut blocked: Vec<String> = Vec::new();
        let mut keep = VecDeque::new();
        while let Some(o) = queue.pop_front() {
            if blocked.contains(&o.to) {
                keep.push_back(o);
                continue;
            }
            match me.send(&card_for(&o.to), &o.text) {
                Ok(_) => {
                    replied += 1;
                    println!("demo: replied ({replied} so far)");
                }
                Err(_) if o.queued.elapsed() < REPLY_TTL => {
                    blocked.push(o.to.clone());
                    keep.push_back(o);
                }
                Err(_) => {}
            }
        }
        queue = keep;

        // The core retries a few times, then gives up: start again.
        match status {
            Some(ConnectionStatus::Connected) => down_since = None,
            _ => {
                let since = *down_since.get_or_insert_with(Instant::now);
                if since.elapsed() > DOWN_FOR {
                    println!("demo: connection down, reconnecting");
                    let _ = me.start(Duration::from_secs(15));
                    down_since = None;
                }
            }
        }

        if last_prune.elapsed() > Duration::from_secs(60) {
            let now = Instant::now();
            for ik in people.trim(now) {
                forget(me, &mut queue, &ik);
            }
            handled.retain(|_, (t, _)| now.duration_since(*t) < KEEP);
            last_prune = now;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// Queue the welcome (first time for this person) and the answer.
fn answer(people: &mut Roster, queue: &mut VecDeque<Outgoing>, ik: &str, text: &str) {
    let now = Instant::now();
    people.touch(ik, now);
    let welcomed = !people.first_welcome(ik);
    if queue.len() >= CAP {
        return;
    }
    if !welcomed {
        queue.push_back(Outgoing {
            to: ik.to_string(),
            text: WELCOME.to_string(),
            queued: now,
        });
    }
    queue.push_back(Outgoing {
        to: ik.to_string(),
        text: text.to_string(),
        queued: now,
    });
}

trait InsertNew {
    /// True the first time `id` is seen.
    fn insert_new(&mut self, id: &str) -> bool;
}

impl InsertNew for HashMap<String, (Instant, ())> {
    fn insert_new(&mut self, id: &str) -> bool {
        if self.contains_key(id) {
            return false;
        }
        remember(self, id.to_string(), ());
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn echo_is_cut_at_500_chars() {
        let long = "é".repeat(900);
        let e = echo_text(&long);
        assert_eq!(e.chars().count(), "You said: ".len() + 500);
        assert_eq!(echo_text("hi"), "You said: hi");
    }

    #[test]
    fn accepts_are_rate_limited_per_minute_and_hour() {
        let t0 = Instant::now();
        let mut r = Roster::default();
        for _ in 0..MAX_ACCEPTS_PER_MINUTE {
            assert!(r.admit(t0));
        }
        assert!(!r.admit(t0));
        // A minute later the minute window is free again.
        let mut t = t0 + Duration::from_secs(61);
        assert!(r.admit(t));
        // Spread out, the hour cap still binds.
        let mut r = Roster::default();
        let mut n = 0;
        for i in 0..MAX_ACCEPTS_PER_HOUR * 2 {
            t = t0 + Duration::from_secs(i as u64 * 7);
            if t.duration_since(t0) >= Duration::from_secs(3600) {
                break;
            }
            if r.admit(t) {
                n += 1;
            }
        }
        assert_eq!(n, MAX_ACCEPTS_PER_HOUR);
    }

    #[test]
    fn roster_evicts_idle_and_least_recent_first() {
        let t0 = Instant::now();
        let mut r = Roster::default();
        r.touch("old", t0);
        r.touch("mid", t0 + Duration::from_secs(10));
        assert_eq!(r.evict_lru().as_deref(), Some("old"));
        r.touch("old2", t0 + Duration::from_secs(20));
        let gone = r.trim(t0 + KEEP + Duration::from_secs(15));
        assert_eq!(gone, vec!["mid".to_string()]);
        assert!(r.contains("old2") && r.len() == 1);
        for i in 0..MAX_PEOPLE + 5 {
            r.touch(&format!("p{i}"), t0 + Duration::from_secs(100 + i as u64));
        }
        let gone = r.trim(t0 + Duration::from_secs(200));
        assert_eq!(r.len(), MAX_PEOPLE);
        assert!(gone.contains(&"old2".to_string()));
    }

    #[test]
    fn file_kinds() {
        assert_eq!(file_reply("image/jpeg"), "Got your photo, thanks.");
        assert_eq!(file_reply("audio/aac"), "Got your voice message, thanks.");
        assert_eq!(file_reply("application/pdf"), "Got your file, thanks.");
    }

    #[test]
    fn seen_ids_are_capped() {
        let mut m: HashMap<String, (Instant, ())> = HashMap::new();
        for i in 0..CAP + 50 {
            assert!(m.insert_new(&i.to_string()));
        }
        assert_eq!(m.len(), CAP);
        assert!(!m.insert_new(&(CAP + 49).to_string()));
    }
}
