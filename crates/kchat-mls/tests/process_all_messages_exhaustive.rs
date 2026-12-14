//! Exhaustive check of `process_all_messages` against the TLA+ model in
//! `crates/kchat-mls/formal/Membership.tla`, over every membership history of
//! up to `KCHAT_MAX_EVENTS` events and every way the receiver can sync it.
//!
//! Actors: alice (a stable member who makes the group's commits), bob (the
//! receiver under test, a stable member) and the users whose membership
//! changes: carol (device `d1`, and `d2` with `KCHAT_DEVICES=2`) and, with
//! `KCHAT_USERS=2`, dave (device `d1`).
//!
//! The events, what allows them and what they do are the actions of the TLA+
//! model (there `ExtJoin` is also bounded by `MaxLeaves`). Each history is
//! played on real MLS groups, and the tree is checked against the model after
//! every event.
//!
//! Bob syncs a history as any sequence of batches: a batch ends after any
//! event that sends a message, starts right after the last commit bob applied
//! (messages after it, proposals included, can come again), and may be synced
//! again while it holds proposals after its last commit.
//!
//! For each batch, as in the model:
//! - C: bob's epoch and tree hash equal alice's, with no error.
//! - Conformance: the users in `members_to_remove` and the devices in
//!   `members_to_readd` are exactly those of `Sdk(b, FALSE)`.
//! - RealOk: for each user, NoWrongRemove, NoMissedRemove, NoUselessRemove,
//!   NoSpuriousRemove, NoWrongReAdd, NoMissedReAdd and NoSpuriousReAdd hold on
//!   the real result, except that an MLS leave delivered again is not
//!   reported and does not cancel re-adds (known limitation: it cannot be
//!   decrypted again). NoMissedRemove also excuses an MLS leave from a device
//!   followed by a commit removing only that device (known limitation).
//! - IdealOk (symbolic, every history): the properties hold on `Sdk(b, TRUE)`.
//!
//! Run (`KCHAT_MAX_EVENTS` default 4, `KCHAT_DEVICES` 1 or 2, `KCHAT_USERS`
//! 1 or 2, `KCHAT_SHARD=i/n` plays every n-th history starting at i):
//! `cargo test -p kchat-mls --release --test process_all_messages_exhaustive -- --ignored --nocapture`

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// Each closed SQLite pool keeps its r2d2 worker threads for up to 30s (the
/// reaper job stays scheduled), so opening pools too fast exhausts the
/// per-process thread limit. Caps the split runs per window.
fn throttle_pools() {
    const WINDOW: Duration = Duration::from_secs(31);
    const MAX_RUNS_PER_WINDOW: u32 = 900;
    static STATE: Mutex<Option<(Instant, u32)>> = Mutex::new(None);
    let mut state = STATE.lock().expect("throttle lock");
    let (start, runs) = state.get_or_insert((Instant::now(), 0));
    if *runs >= MAX_RUNS_PER_WINDOW {
        std::thread::sleep(WINDOW.saturating_sub(start.elapsed()));
        *start = Instant::now();
        *runs = 0;
    }
    *runs += 1;
}

use kchat_mls::{
    AllMessagesOfGroupArgs, CreateCustomProposalArgs, CustomProposalType, MessageType, MlsMessage,
    ProcessAllMessagesArgs, create_custom_proposal, open_group_status_connection,
    process_all_messages,
};
use openmls::{
    group::{MlsGroup, MlsGroupCreateConfig, MlsGroupJoinConfig},
    prelude::BasicCredential,
};
use uq_openmls::{
    core::{
        DEFAULT_CIPHERSUITE, add_members, create_group, delete_group, export_group_info,
        generate_key_package, group, group_signer, join_by_external_commit, leave_group,
        merge_pending_commit, process_operation_message, process_welcome, readd, remove_members,
        update_leaf_node,
    },
    provider::SqliteProvider,
};

// Member ids use the client format `jid/<resource>-<fingerprint>`; the server
// sends only the fingerprint as a message's sender.
const ALICE: &str = "alice/Android-d1-5b2e9c4a-7f13-4d8e-a6b0-1c9f3e2d8a71";
const BOB: &str = "bob/Android-d1-c84f1a3d-2e6b-4f9c-b7d5-0a3e6c1f9b42";
const USERS: [&str; 2] = ["carol", "dave"];
const IDS: [&str; 3] = [
    "carol/Android-d1-1e7a4b9c-3d52-4c8f-9e06-b2f5a7d3c194",
    "carol/Android-d2-9d3c6e2f-8a41-4b7e-a5c9-4f1b8e6d2a07",
    "dave/Android-d1-6a0f2d8b-4e95-4a1c-8b37-e9c2d5f1a068",
];
const OWNER: [usize; 3] = [0, 0, 1];
const U: usize = USERS.len();
const N: usize = IDS.len();

/// The fingerprint part of a `jid/<resource>-<fingerprint>` member id.
fn fingerprint(member_id: &str) -> &str {
    let (_, resource) = member_id.split_once('/').expect("jid/resource");
    resource
        .splitn(3, '-')
        .nth(2)
        .expect("resource-fingerprint")
}

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_path(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "kchat-exh-{name}-{}-{nanos}-{n}.sqlite",
        std::process::id()
    ))
}

fn remove_db(path: &Path) {
    let _ = fs::remove_file(path);
    let _ = fs::remove_file(format!("{}-wal", path.display()));
    let _ = fs::remove_file(format!("{}-shm", path.display()));
}

fn copy_db(from: &Path, to: &Path) {
    fs::copy(from, to).expect("copy db");
    let wal = PathBuf::from(format!("{}-wal", from.display()));
    if wal.exists() {
        fs::copy(&wal, format!("{}-wal", to.display())).expect("copy wal");
    }
}

fn provider(path: &Path) -> SqliteProvider {
    SqliteProvider::new(&path.to_string_lossy(), &None).expect("provider")
}

fn join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .use_ratchet_tree_extension(true)
        .max_past_epochs(32)
        .build()
}

fn env_usize(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn devices_of(u: usize) -> impl Iterator<Item = usize> {
    (0..N).filter(move |&d| OWNER[d] == u)
}

/// Users and devices in play.
struct Scope {
    users: Vec<usize>,
    devices: Vec<usize>,
}

impl Scope {
    fn from_env() -> Self {
        let users = env_usize("KCHAT_USERS", 1).clamp(1, 2);
        let carol = env_usize("KCHAT_DEVICES", 1).clamp(1, 2);
        let mut devices: Vec<usize> = (0..carol).collect();
        if users == 2 {
            devices.push(2);
        }
        Self {
            users: (0..users).collect(),
            devices,
        }
    }

    fn events(&self) -> Vec<Event> {
        let mut out = vec![Event::Update];
        for &u in &self.users {
            out.extend([
                Event::RosterOnly(u),
                Event::LeaveCustom(u),
                Event::Kick(u),
                Event::Remove(u),
            ]);
        }
        for &d in &self.devices {
            out.extend([
                Event::Add(d),
                Event::ExtJoin(d),
                Event::LeaveMls(d),
                Event::ReAddRequest(d),
                Event::ReAddCommit(d),
                Event::DeviceUpdate(d),
                Event::StorageLoss(d),
                Event::RemoveDevice(d),
            ]);
        }
        out
    }
}

/// The actions of the TLA+ model.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Event {
    Add(usize),
    RosterOnly(usize),
    ReAddCommit(usize),
    ExtJoin(usize),
    LeaveMls(usize),
    LeaveCustom(usize),
    Kick(usize),
    Remove(usize),
    ReAddRequest(usize),
    Update,
    DeviceUpdate(usize),
    StorageLoss(usize),
    RemoveDevice(usize),
}

impl Event {
    fn is_commit(self) -> bool {
        matches!(
            self,
            Event::Add(_)
                | Event::ExtJoin(_)
                | Event::Kick(_)
                | Event::Remove(_)
                | Event::ReAddCommit(_)
                | Event::Update
                | Event::DeviceUpdate(_)
                | Event::RemoveDevice(_)
        )
    }

    fn sends_message(self) -> bool {
        !matches!(self, Event::StorageLoss(_) | Event::RosterOnly(_))
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
struct Model {
    roster: [bool; U],
    /// A device of the user got a leaf since the user last left.
    joined: [bool; U],
    local: [bool; N],
    key: [bool; N],
    leaves: [usize; N],
    readd_open: [bool; N],
}

impl Model {
    fn has_leaf(&self, u: usize) -> bool {
        devices_of(u).any(|d| self.leaves[d] > 0)
    }

    fn member(&self, u: usize) -> bool {
        self.roster[u] && self.joined[u]
    }

    fn valid(&self, event: Event) -> bool {
        match event {
            Event::Add(_) | Event::Update => true,
            Event::RosterOnly(u) => !self.roster[u],
            Event::ReAddCommit(d) => self.readd_open[d],
            Event::ExtJoin(d) => !self.local[d],
            Event::LeaveMls(d) => self.roster[OWNER[d]] && self.local[d],
            Event::LeaveCustom(u) => self.roster[u],
            Event::Kick(u) => self.roster[u] && self.has_leaf(u),
            Event::Remove(u) => !self.roster[u] && self.has_leaf(u),
            Event::ReAddRequest(d) => self.roster[OWNER[d]] && self.local[d] && !self.readd_open[d],
            Event::DeviceUpdate(d) => self.local[d],
            Event::StorageLoss(d) => self.local[d] || self.key[d],
            Event::RemoveDevice(d) => self.leaves[d] > 0,
        }
    }

    fn drop_user(&mut self, u: usize) {
        for d in devices_of(u) {
            self.local[d] = false;
        }
    }

    fn apply(mut self, event: Event) -> Self {
        if event.is_commit() {
            self.readd_open = [false; N];
        }
        match event {
            Event::Add(d) | Event::ReAddCommit(d) => {
                if let Event::Add(_) = event {
                    self.roster[OWNER[d]] = true;
                }
                self.joined[OWNER[d]] = true;
                self.leaves[d] = 1;
                self.local[d] = true;
                self.key[d] = true;
            }
            Event::RosterOnly(u) => self.roster[u] = true,
            Event::ExtJoin(d) => {
                self.roster[OWNER[d]] = true;
                self.joined[OWNER[d]] = true;
                if !(self.key[d] && self.leaves[d] > 0) {
                    self.leaves[d] += 1;
                }
                self.local[d] = true;
                self.key[d] = true;
            }
            Event::LeaveMls(d) => {
                let u = OWNER[d];
                self.roster[u] = false;
                self.joined[u] = false;
                self.drop_user(u);
            }
            Event::LeaveCustom(u) => {
                self.roster[u] = false;
                self.joined[u] = false;
                self.drop_user(u);
            }
            Event::Kick(u) | Event::Remove(u) => {
                if let Event::Kick(_) = event {
                    self.roster[u] = false;
                }
                self.joined[u] = false;
                for d in devices_of(u) {
                    self.leaves[d] = 0;
                }
                self.drop_user(u);
            }
            Event::ReAddRequest(d) => self.readd_open[d] = true,
            Event::Update | Event::DeviceUpdate(_) => {}
            Event::StorageLoss(d) | Event::RemoveDevice(d) => {
                if let Event::RemoveDevice(_) = event {
                    self.leaves[d] = 0;
                    // A user left with no leaf is no longer back in the tree.
                    self.joined[OWNER[d]] &= self.has_leaf(OWNER[d]);
                }
                self.local[d] = false;
                self.key[d] = false;
            }
        }
        self
    }
}

fn histories(scope: &Scope, max_len: usize) -> Vec<Vec<Event>> {
    fn go(
        model: Model,
        events: &[Event],
        prefix: &mut Vec<Event>,
        max_len: usize,
        out: &mut Vec<Vec<Event>>,
    ) {
        if prefix.last().is_some_and(|e| e.sends_message()) {
            out.push(prefix.clone());
        }
        if prefix.len() == max_len {
            return;
        }
        for &event in events {
            if model.valid(event) {
                prefix.push(event);
                go(model.apply(event), events, prefix, max_len, out);
                prefix.pop();
            }
        }
    }
    let mut out = Vec::new();
    go(
        Model::default(),
        &scope.events(),
        &mut Vec::new(),
        max_len,
        &mut out,
    );
    out
}

// --- The SDK of the model ---------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Commit,
    MlsLeave,
    CustomRemove,
    ReAdd,
}

/// A message as bob sees it, with the system state right after it.
#[derive(Clone, Debug)]
struct Msg {
    kind: Kind,
    dev: usize,
    user: usize,
    added: Vec<usize>,
    ext: bool,
    /// A commit removing only device `dev`.
    remove_device: bool,
    delivered: bool,
    member_after: [bool; U],
    leaves_after: [usize; N],
}

impl Msg {
    fn new(event: Event, after: &Model) -> Option<Self> {
        let (kind, dev, user, added, ext) = match event {
            Event::Add(d) | Event::ReAddCommit(d) => (Kind::Commit, 0, 0, vec![d], false),
            Event::ExtJoin(d) => (Kind::Commit, 0, 0, vec![d], true),
            Event::Kick(_) | Event::Remove(_) | Event::Update | Event::DeviceUpdate(_) => {
                (Kind::Commit, 0, 0, Vec::new(), false)
            }
            Event::RemoveDevice(d) => (Kind::Commit, d, 0, Vec::new(), false),
            Event::LeaveMls(d) => (Kind::MlsLeave, d, OWNER[d], Vec::new(), false),
            Event::LeaveCustom(u) => (Kind::CustomRemove, 0, u, Vec::new(), false),
            Event::ReAddRequest(d) => (Kind::ReAdd, d, OWNER[d], Vec::new(), false),
            Event::RosterOnly(_) | Event::StorageLoss(_) => return None,
        };
        Some(Self {
            kind,
            dev,
            user,
            added,
            ext,
            remove_device: matches!(event, Event::RemoveDevice(_)),
            delivered: false,
            member_after: std::array::from_fn(|u| after.member(u)),
            leaves_after: after.leaves,
        })
    }

    fn has_leaf(&self, u: usize) -> bool {
        devices_of(u).any(|d| self.leaves_after[d] > 0)
    }
}

fn commit_after(b: &[Msg], i: usize) -> bool {
    b[i + 1..].iter().any(|m| m.kind == Kind::Commit)
}

/// Users to remove and devices to re-add.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Output {
    remove: BTreeSet<usize>,
    readd: BTreeSet<usize>,
}

/// `Sdk(b, remember)` of the model.
fn sdk(b: &[Msg], remember: bool) -> Output {
    // (user, device); `None` for a custom Remove.
    let mut rm: BTreeSet<(usize, Option<usize>)> = BTreeSet::new();
    let mut rd: BTreeSet<usize> = BTreeSet::new();
    let mut open: BTreeSet<usize> = BTreeSet::new();
    for (i, m) in b.iter().enumerate() {
        match m.kind {
            Kind::Commit => {
                let back: BTreeSet<usize> = m
                    .added
                    .iter()
                    .filter(|d| m.ext || !open.contains(d))
                    .map(|&d| OWNER[d])
                    .collect();
                rm.retain(|&(u, dev)| {
                    !back.contains(&u)
                        && match dev {
                            None => m.has_leaf(u),
                            Some(d) => m.leaves_after[d] > 0,
                        }
                });
                open.clear();
            }
            Kind::MlsLeave => {
                if !m.delivered || remember {
                    rm.insert((m.user, Some(m.dev)));
                    rd.retain(|&d| OWNER[d] != m.user);
                }
            }
            Kind::CustomRemove => {
                if m.has_leaf(m.user) {
                    rm.insert((m.user, None));
                    rd.retain(|&d| OWNER[d] != m.user);
                }
            }
            Kind::ReAdd => {
                open.insert(m.dev);
                if !commit_after(b, i) {
                    rd.insert(m.dev);
                }
            }
        }
    }
    Output {
        remove: rm.into_iter().map(|(u, _)| u).collect(),
        readd: rd,
    }
}

fn leave_of(m: &Msg, u: usize) -> bool {
    matches!(m.kind, Kind::MlsLeave | Kind::CustomRemove) && m.user == u
}

/// Known limitation: an MLS leave from a device, then a commit removing only
/// that device. Excuses leave `i` only, not other leaves of the user.
fn leave_device_removed(b: &[Msg], i: usize) -> bool {
    b[i].kind == Kind::MlsLeave
        && b[i + 1..]
            .iter()
            .any(|c| c.remove_device && c.dev == b[i].dev)
}

fn adds_of(m: &Msg, u: usize) -> bool {
    m.kind == Kind::Commit && m.added.iter().any(|&d| OWNER[d] == u)
}

/// `AllOpen(b, k, u)`: commit `k` adds devices of `u` that all have a re-add
/// request with no commit between; the SDK treats it as a possible stale
/// re-add.
fn all_open(b: &[Msg], k: usize, u: usize) -> bool {
    !b[k].ext
        && b[k].added.iter().filter(|&&d| OWNER[d] == u).all(|&d| {
            b[..k].iter().enumerate().any(|(j, r)| {
                r.kind == Kind::ReAdd
                    && r.dev == d
                    && !b[j + 1..k].iter().any(|x| x.kind == Kind::Commit)
            })
        })
}

/// `MaybeStaleReAdd(b, u)`: an add bob cannot tell from a stale re-add, and
/// every later add of `u` also looks like one to the SDK (`all_open`).
fn maybe_stale_readd(b: &[Msg], u: usize) -> bool {
    (0..b.len()).any(|i| {
        adds_of(&b[i], u)
            && all_open(b, i, u)
            && b[i].added.iter().filter(|&&d| OWNER[d] == u).all(|&d| {
                b[..i].iter().enumerate().any(|(j, r)| {
                    r.kind == Kind::ReAdd
                        && r.dev == d
                        && !b[j + 1..i].iter().any(|x| x.kind == Kind::Commit)
                        && b[j + 1..i].iter().any(|x| leave_of(x, u))
                })
            })
            && (i + 1..b.len()).all(|k| !adds_of(&b[k], u) || all_open(b, k, u))
    })
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Violation {
    CommitNotApplied,
    GroupError(String),
    Conformance,
    WrongRemove,
    MissedRemove,
    UselessRemove,
    SpuriousRemove,
    WrongReAdd,
    MissedReAdd,
    SpuriousReAdd,
}

/// `UserOk(b, out, u, TRUE, redeliv)` of the model.
fn user_violations(b: &[Msg], out: &Output, u: usize, redeliv: bool) -> Vec<Violation> {
    let last = b.last().expect("batch");
    let member = last.member_after[u];
    let removed = out.remove.contains(&u);
    // A leave that still asks for `u`'s removal: the SDK can read it (with
    // `redeliv`, not an MLS leave delivered again), `u` is not back in after
    // it (a stale re-add does not put `u` back in), and it is not excused by
    // `leave_device_removed`.
    let live = |i: usize| {
        leave_of(&b[i], u)
            && !(redeliv && b[i].kind == Kind::MlsLeave && b[i].delivered)
            && !b[i + 1..].iter().any(|x| x.member_after[u])
            && !leave_device_removed(b, i)
    };
    let needs_removal = (0..b.len()).any(live);
    let mut v = Vec::new();
    if removed && member && !maybe_stale_readd(b, u) {
        v.push(Violation::WrongRemove);
    }
    if needs_removal && !member && last.has_leaf(u) && !removed {
        v.push(Violation::MissedRemove);
    }
    if removed && !last.has_leaf(u) {
        v.push(Violation::UselessRemove);
    }
    if removed && !b.iter().any(|m| leave_of(m, u)) {
        v.push(Violation::SpuriousRemove);
    }
    if !member && out.readd.iter().any(|&d| OWNER[d] == u) && !(redeliv && redelivered_leave(b, u))
    {
        v.push(Violation::WrongReAdd);
    }
    if member
        && devices_of(u).any(|d| {
            !out.readd.contains(&d)
                && b.iter()
                    .enumerate()
                    .any(|(i, m)| m.kind == Kind::ReAdd && m.dev == d && !commit_after(b, i))
        })
    {
        v.push(Violation::MissedReAdd);
    }
    let open_request = |d: usize| {
        b.iter()
            .enumerate()
            .any(|(i, m)| m.kind == Kind::ReAdd && m.dev == d && !commit_after(b, i))
    };
    if out.readd.iter().any(|&d| OWNER[d] == u && !open_request(d)) {
        v.push(Violation::SpuriousReAdd);
    }
    v
}

fn redelivered_leave(b: &[Msg], u: usize) -> bool {
    b.iter()
        .any(|m| m.kind == Kind::MlsLeave && m.user == u && m.delivered)
}

// --- Syncs ------------------------------------------------------------------

/// A batch: events `start..=end`, and the messages bob gets for them.
struct Batch {
    start: usize,
    end: usize,
    msgs: Vec<Msg>,
}

/// Every way bob can sync the history: a batch ends after any event that sends
/// a message, starts right after the last commit bob applied, and may come
/// again while it holds proposals after its last commit.
fn splits(history: &[Event]) -> BTreeSet<Vec<(usize, usize)>> {
    let cuts: Vec<usize> = (0..history.len() - 1)
        .filter(|&i| history[i].sends_message())
        .chain([history.len() - 1])
        .collect();
    let mut out = BTreeSet::new();
    // Each cut: 0 = no batch ends there, 1 = one, 2 = synced twice. The last
    // event always ends a batch.
    let combos = 3usize.pow(cuts.len() as u32 - 1) * 2;
    for mut code in 0..combos {
        let mut start = 0;
        let mut split = Vec::new();
        for (k, &end) in cuts.iter().enumerate() {
            let times = if k + 1 == cuts.len() {
                code % 2 + 1
            } else {
                let t = code % 3;
                code /= 3;
                t
            };
            for _ in 0..times {
                if start <= end && history[start..=end].iter().any(|e| e.sends_message()) {
                    split.push((start, end));
                }
                if let Some(i) = (start..=end).rev().find(|&i| history[i].is_commit()) {
                    start = i + 1;
                }
            }
        }
        out.insert(split);
    }
    out
}

fn batches(history: &[Event], split: &[(usize, usize)]) -> Vec<Batch> {
    let mut models = vec![Model::default()];
    for &event in history {
        models.push(models.last().expect("model").apply(event));
    }
    let mut seen_upto: Option<usize> = None;
    split
        .iter()
        .map(|&(start, end)| {
            let msgs = (start..=end)
                .filter_map(|i| {
                    let mut m = Msg::new(history[i], &models[i + 1])?;
                    m.delivered = seen_upto.is_some_and(|s| i <= s);
                    Some(m)
                })
                .collect();
            seen_upto = Some(seen_upto.map_or(end, |s| s.max(end)));
            Batch { start, end, msgs }
        })
        .collect()
}

fn describe(history: &[Event], split: &[(usize, usize)]) -> String {
    split
        .iter()
        .map(|&(start, end)| format!("{:?}", &history[start..=end]))
        .collect::<Vec<_>>()
        .join(" ")
}

// --- Real MLS ---------------------------------------------------------------

#[derive(Clone)]
struct Truth {
    epoch: u64,
    tree_hash: Vec<u8>,
}

struct Device {
    db: PathBuf,
    provider: SqliteProvider,
}

struct World {
    group_id: String,
    alice_db: PathBuf,
    alice: SqliteProvider,
    devices: Vec<Device>,
    bob_snapshot: PathBuf,
}

impl World {
    fn new() -> Self {
        let group_id = format!("g-{}", COUNTER.fetch_add(1, Ordering::Relaxed));
        let alice_db = temp_path("alice");
        let bob_db = temp_path("bob");
        let alice = provider(&alice_db);
        let devices = IDS
            .iter()
            .map(|_| {
                let db = temp_path("device");
                let provider = provider(&db);
                Device { db, provider }
            })
            .collect();

        create_group(
            &alice,
            ALICE,
            &group_id,
            DEFAULT_CIPHERSUITE,
            &MlsGroupCreateConfig::builder()
                .ciphersuite(DEFAULT_CIPHERSUITE)
                .use_ratchet_tree_extension(true)
                .max_past_epochs(32)
                .build(),
            None,
        )
        .expect("create group");

        {
            let bob = provider(&bob_db);
            let kp = generate_key_package(BOB, &bob, DEFAULT_CIPHERSUITE, false, None).expect("kp");
            let mut g = group(&alice, &group_id, []).expect("alice group");
            let signer = group_signer(&g, &alice).expect("signer");
            let added = add_members(&mut g, &alice, &signer, &[kp]).expect("add bob");
            merge_pending_commit(&mut g, &alice).expect("merge");
            process_welcome(&bob, &added.welcome, &join_config()).expect("bob joins");
        }

        Self {
            group_id,
            alice_db,
            alice,
            devices,
            bob_snapshot: bob_db,
        }
    }

    fn alice_group(&self) -> MlsGroup {
        group(&self.alice, &self.group_id, []).expect("alice group")
    }

    fn device_group(&self, d: usize) -> MlsGroup {
        group(&self.devices[d].provider, &self.group_id, []).expect("device group")
    }

    fn truth(&self) -> (Truth, [usize; N]) {
        let g = self.alice_group();
        let mut leaves = [0; N];
        for member in g.members() {
            if let Ok(credential) = BasicCredential::try_from(member.credential.clone())
                && let Some(d) = IDS
                    .iter()
                    .position(|id| credential.identity() == id.as_bytes())
            {
                leaves[d] += 1;
            }
        }
        (
            Truth {
                epoch: g.epoch().as_u64(),
                tree_hash: g.tree_hash().to_vec(),
            },
            leaves,
        )
    }

    fn commit(&self, blob: Vec<u8>) -> MlsMessage {
        MlsMessage {
            blob,
            epoch: self.alice_group().epoch().as_u64(),
            sender: fingerprint(ALICE).to_owned(),
            message_type: MessageType::Commit,
        }
    }

    fn proposal(&self, d: usize, blob: Vec<u8>) -> MlsMessage {
        MlsMessage {
            blob,
            epoch: self.alice_group().epoch().as_u64() + 1,
            sender: fingerprint(IDS[d]).to_owned(),
            message_type: MessageType::Proposal,
        }
    }

    fn custom(&self, d: usize, kind: CustomProposalType) -> MlsMessage {
        self.proposal(
            d,
            create_custom_proposal(
                IDS[d],
                &self.group_id,
                CreateCustomProposalArgs {
                    mls_fingerprint: fingerprint(IDS[d]).to_owned(),
                    custom_proposal_type: kind,
                },
            ),
        )
    }

    /// Every device with a local group except those `skip` names applies
    /// `commit`.
    fn devices_apply(&self, model: &Model, commit: &[u8], skip: impl Fn(usize) -> bool) {
        for d in 0..N {
            if model.local[d] && !skip(d) {
                let mut g = self.device_group(d);
                process_operation_message(&mut g, &self.devices[d].provider, commit)
                    .expect("device applies commit");
            }
        }
    }

    fn drop_group(&self, d: usize) {
        let mut g = self.device_group(d);
        delete_group(&mut g, &self.devices[d].provider).expect("drop group");
    }

    fn drop_user(&self, model: &Model, u: usize) {
        for d in devices_of(u) {
            if model.local[d] {
                self.drop_group(d);
            }
        }
    }

    fn key_package(&self, d: usize) -> Vec<u8> {
        generate_key_package(
            IDS[d],
            &self.devices[d].provider,
            DEFAULT_CIPHERSUITE,
            false,
            None,
        )
        .expect("kp")
    }

    /// `d` replaces any group it has with the one from `welcome`.
    fn take_welcome(&self, d: usize, model: &Model, welcome: &[u8]) {
        if model.local[d] {
            self.drop_group(d);
        }
        process_welcome(&self.devices[d].provider, welcome, &join_config()).expect("welcome");
    }

    fn remove_user(&self, u: usize) -> Vec<u8> {
        let ids: Vec<&str> = devices_of(u).map(|d| IDS[d]).collect();
        let mut g = self.alice_group();
        let signer = group_signer(&g, &self.alice).expect("signer");
        let removed = remove_members(&mut g, &self.alice, &signer, &ids).expect("remove");
        merge_pending_commit(&mut g, &self.alice).expect("merge");
        removed.commit
    }

    fn run(&mut self, event: Event, model: &Model) -> Vec<MlsMessage> {
        match event {
            Event::Add(d) => {
                let kp = self.key_package(d);
                let mut g = self.alice_group();
                let signer = group_signer(&g, &self.alice).expect("signer");
                let added = add_members(&mut g, &self.alice, &signer, &[kp]).expect("add");
                merge_pending_commit(&mut g, &self.alice).expect("merge");
                self.devices_apply(model, &added.commit, |x| x == d);
                self.take_welcome(d, model, &added.welcome);
                vec![self.commit(added.commit)]
            }
            Event::ReAddCommit(d) => {
                let kp = self.key_package(d);
                let mut g = self.alice_group();
                let signer = group_signer(&g, &self.alice).expect("signer");
                let readded = readd(&mut g, &self.alice, &signer, &[IDS[d]], &[kp]).expect("readd");
                merge_pending_commit(&mut g, &self.alice).expect("merge");
                self.devices_apply(model, &readded.commit, |x| x == d);
                self.take_welcome(d, model, &readded.welcome.expect("readd welcome"));
                vec![self.commit(readded.commit)]
            }
            Event::ExtJoin(d) => {
                let info = {
                    let g = self.alice_group();
                    let signer = group_signer(&g, &self.alice).expect("signer");
                    export_group_info(&g, &self.alice, &signer).expect("group info")
                };
                let joined = join_by_external_commit(
                    &self.devices[d].provider,
                    IDS[d],
                    &info,
                    DEFAULT_CIPHERSUITE,
                    &join_config(),
                    None,
                )
                .expect("external join");
                let mut own = self.device_group(d);
                merge_pending_commit(&mut own, &self.devices[d].provider).expect("own merge");
                let mut g = self.alice_group();
                process_operation_message(&mut g, &self.alice, &joined.commit)
                    .expect("alice applies join");
                self.devices_apply(model, &joined.commit, |x| x == d);
                vec![MlsMessage {
                    sender: fingerprint(IDS[d]).to_owned(),
                    ..self.commit(joined.commit)
                }]
            }
            Event::LeaveMls(d) => {
                let mut own = self.device_group(d);
                let signer = group_signer(&own, &self.devices[d].provider).expect("signer");
                let proposal = leave_group(&mut own, &self.devices[d].provider, &signer)
                    .expect("leave")
                    .proposal;
                let message = self.proposal(d, proposal);
                self.drop_user(model, OWNER[d]);
                vec![message]
            }
            Event::LeaveCustom(u) => {
                let first = devices_of(u).next().expect("device");
                let message = self.custom(first, CustomProposalType::Remove);
                self.drop_user(model, u);
                vec![message]
            }
            Event::Kick(u) | Event::Remove(u) => {
                let commit = self.remove_user(u);
                self.devices_apply(model, &commit, |x| OWNER[x] == u);
                self.drop_user(model, u);
                vec![self.commit(commit)]
            }
            Event::ReAddRequest(d) => vec![self.custom(d, CustomProposalType::ReAdd)],
            Event::Update => {
                let mut g = self.alice_group();
                let signer = group_signer(&g, &self.alice).expect("signer");
                let updated = update_leaf_node(&mut g, &self.alice, &signer).expect("update");
                merge_pending_commit(&mut g, &self.alice).expect("merge");
                self.devices_apply(model, &updated.commit, |_| false);
                vec![self.commit(updated.commit)]
            }
            Event::DeviceUpdate(d) => {
                let mut own = self.device_group(d);
                let provider = &self.devices[d].provider;
                let signer = group_signer(&own, provider).expect("signer");
                let updated = update_leaf_node(&mut own, provider, &signer).expect("update");
                merge_pending_commit(&mut own, provider).expect("own merge");
                let mut g = self.alice_group();
                process_operation_message(&mut g, &self.alice, &updated.commit)
                    .expect("alice applies update");
                self.devices_apply(model, &updated.commit, |x| x == d);
                vec![self.commit(updated.commit)]
            }
            Event::StorageLoss(d) => {
                let db = temp_path("device");
                let old = std::mem::replace(
                    &mut self.devices[d],
                    Device {
                        provider: provider(&db),
                        db,
                    },
                );
                drop(old.provider);
                remove_db(&old.db);
                Vec::new()
            }
            Event::RemoveDevice(d) => {
                let mut g = self.alice_group();
                let signer = group_signer(&g, &self.alice).expect("signer");
                let removed =
                    remove_members(&mut g, &self.alice, &signer, &[IDS[d]]).expect("remove device");
                merge_pending_commit(&mut g, &self.alice).expect("merge");
                self.devices_apply(model, &removed.commit, |x| x == d);
                // The device is gone.
                let db = temp_path("device");
                let old = std::mem::replace(
                    &mut self.devices[d],
                    Device {
                        provider: provider(&db),
                        db,
                    },
                );
                drop(old.provider);
                remove_db(&old.db);
                vec![self.commit(removed.commit)]
            }
            Event::RosterOnly(_) => Vec::new(),
        }
    }

    /// Plays `history`; returns each event's messages and alice's state after
    /// it.
    fn play(&mut self, history: &[Event]) -> Vec<(Vec<MlsMessage>, Truth)> {
        let mut model = Model::default();
        history
            .iter()
            .map(|&event| {
                let messages = self.run(event, &model);
                model = model.apply(event);
                let (truth, leaves) = self.truth();
                assert_eq!(
                    leaves, model.leaves,
                    "model disagrees with the tree after {event:?} in {history:?}"
                );
                (messages, truth)
            })
            .collect()
    }
}

impl Drop for World {
    fn drop(&mut self) {
        remove_db(&self.alice_db);
        remove_db(&self.bob_snapshot);
        for device in &self.devices {
            remove_db(&device.db);
        }
    }
}

/// Runs bob over one split; returns each batch's violations.
fn check_split(
    world: &World,
    scope: &Scope,
    steps: &[(Vec<MlsMessage>, Truth)],
    batches: &[Batch],
) -> Vec<(usize, Violation)> {
    throttle_pools();
    let bob_db = temp_path("bob-run");
    let status_db = temp_path("status");
    copy_db(&world.bob_snapshot, &bob_db);
    let bob = provider(&bob_db);
    let status = open_group_status_connection(&status_db.to_string_lossy(), &None).expect("status");

    let mut violations = Vec::new();
    for (j, batch) in batches.iter().enumerate() {
        let epoch = match group(&bob, &world.group_id, []) {
            Ok(g) => g.epoch().as_u64() as i64,
            Err(e) => {
                violations.push((j, Violation::GroupError(format!("bob has no group: {e}"))));
                break;
            }
        };
        let result = process_all_messages(
            &status,
            &bob,
            ProcessAllMessagesArgs {
                group_messages: vec![AllMessagesOfGroupArgs {
                    group_id: world.group_id.clone(),
                    messages: steps[batch.start..=batch.end]
                        .iter()
                        .flat_map(|(messages, _)| messages.clone())
                        .collect(),
                    current_epoch: epoch,
                    current_tree_hash: Vec::new(),
                    pending_epoch: epoch,
                    pending_tree_hash: Vec::new(),
                }],
            },
            &join_config(),
            None,
        )
        .expect("process_all_messages");
        let group_result = &result.group_results[0];
        let after = &steps[batch.end].1;

        if let Some(error) = &group_result.error {
            violations.push((j, Violation::GroupError(error.error_message.clone())));
        }
        let Ok(bob_group) = group(&bob, &world.group_id, []) else {
            violations.push((j, Violation::GroupError("bob's group is gone".to_owned())));
            break;
        };
        if bob_group.epoch().as_u64() != after.epoch || bob_group.tree_hash() != after.tree_hash {
            violations.push((j, Violation::CommitNotApplied));
        }

        let real = Output {
            remove: group_result
                .members_to_remove
                .iter()
                .map(|m| {
                    let jid = m.client_jid.as_deref().expect("client jid");
                    USERS.iter().position(|u| *u == jid).expect("known user")
                })
                .collect(),
            readd: group_result
                .members_to_readd
                .iter()
                .map(|m| {
                    let id = m.mls_client_id.as_deref().expect("client id");
                    IDS.iter().position(|d| *d == id).expect("known device")
                })
                .collect(),
        };
        if real != sdk(&batch.msgs, false) {
            violations.push((j, Violation::Conformance));
        }
        for &u in &scope.users {
            for v in user_violations(&batch.msgs, &real, u, true) {
                violations.push((j, v));
            }
        }
    }

    drop(status);
    drop(bob);
    remove_db(&bob_db);
    remove_db(&status_db);
    violations
}

type Report = BTreeMap<Violation, (usize, Vec<String>)>;

fn record(report: &mut Report, violation: Violation, example: String) {
    let key = match violation {
        Violation::GroupError(_) => Violation::GroupError(String::new()),
        other => other,
    };
    let entry = report.entry(key).or_default();
    entry.0 += 1;
    if entry.1.len() < 6 {
        entry.1.push(example);
    }
}

fn print_report(title: &str, report: &Report) {
    for (violation, (count, examples)) in report {
        println!("\n{title} {violation:?}: {count}");
        for example in examples {
            println!("  {example}");
        }
    }
}

#[test]
#[ignore = "exhaustive, slow; run explicitly"]
fn exhaustive_membership_histories() {
    let max_len = env_usize("KCHAT_MAX_EVENTS", 4);
    let scope = Scope::from_env();
    let all = histories(&scope, max_len);

    // Pass 1, symbolic, every history: IdealOk, RealOk on the model's SDK, and
    // that the known limitation does show (the exception is not vacuous).
    let mut ideal = Report::new();
    let mut model_real = Report::new();
    let (mut runs, mut excepted) = (0usize, 0usize);
    for history in &all {
        for split in splits(history) {
            runs += 1;
            for (j, batch) in batches(history, &split).iter().enumerate() {
                let example = || format!("batch {j}: {}", describe(history, &split));
                let (out_ideal, out_real) = (sdk(&batch.msgs, true), sdk(&batch.msgs, false));
                for &u in &scope.users {
                    for v in user_violations(&batch.msgs, &out_ideal, u, false) {
                        record(&mut ideal, v, example());
                    }
                    for v in user_violations(&batch.msgs, &out_real, u, true) {
                        record(&mut model_real, v, example());
                    }
                    excepted +=
                        usize::from(!user_violations(&batch.msgs, &out_real, u, false).is_empty());
                }
            }
        }
    }

    // Pass 2, real MLS on this shard's histories.
    let shard = std::env::var("KCHAT_SHARD").ok().and_then(|v| {
        let (i, n) = v.split_once('/')?;
        Some((i.parse::<usize>().ok()?, n.parse::<usize>().ok()?))
    });
    let mut real = Report::new();
    let mut played = 0usize;
    for (k, history) in all.iter().enumerate() {
        if let Some((i, n)) = shard
            && k % n != i
        {
            continue;
        }
        played += 1;
        let mut world = World::new();
        let steps = world.play(history);
        for split in splits(history) {
            let batches = batches(history, &split);
            for (j, violation) in check_split(&world, &scope, &steps, &batches) {
                let example = format!("batch {j}: {}", describe(history, &split));
                println!("BUG {violation:?} {example}");
                record(&mut real, violation, example);
            }
        }
    }

    println!(
        "users: {}, devices: {}, max events: {max_len}, histories: {} (played {played}), (history, split) runs: {runs}",
        scope.users.len(),
        scope.devices.len(),
        all.len()
    );
    println!("batches failing only through the known limitation (model): {excepted}");
    print_report("IDEAL", &ideal);
    print_report("MODEL-REAL", &model_real);
    print_report("REAL", &real);
    assert!(ideal.is_empty(), "the ideal SDK violates a property");
    assert!(model_real.is_empty(), "the model SDK violates RealOk");
    assert!(
        excepted > 0,
        "the known limitation never shows: exception is vacuous"
    );
    assert!(real.is_empty(), "violations found");
}
