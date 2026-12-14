//! Probe: can process_all_messages leave a member with a consumed commit secret
//! but an unchanged epoch (permanent desync)?
//!
//! Alice (creator), Bob (receiver under test), Carol. Carol proposes to leave at
//! epoch N; Alice commits it by reference (`process_operation_message`, as the
//! realtime path does), so the commit needs the proposal in Bob's store.

use std::{
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use kchat_mls::{
    AllMessagesOfGroupArgs, MessageType, MlsMessage, ProcessAllMessagesArgs,
    ProcessAllMessagesResult, open_group_status_connection, process_all_messages,
};
use openmls::group::{MlsGroupCreateConfig, MlsGroupJoinConfig};
use uq_openmls::{
    core::{
        DEFAULT_CIPHERSUITE, add_members, create_group, generate_key_package, group, group_context,
        group_signer, leave_group, merge_pending_commit, process_operation_message,
        process_welcome,
    },
    provider::SqliteProvider,
};

const ALICE: &str = "alice/Android-d1-5b2e9c4a-7f13-4d8e-a6b0-1c9f3e2d8a71";
const BOB: &str = "bob/Android-d1-c84f1a3d-2e6b-4f9c-b7d5-0a3e6c1f9b42";
const CAROL: &str = "carol/Android-d1-1e7a4b9c-3d52-4c8f-9e06-b2f5a7d3c194";

fn fp(member_id: &str) -> String {
    member_id
        .split_once('/')
        .unwrap()
        .1
        .splitn(3, '-')
        .nth(2)
        .unwrap()
        .to_owned()
}

fn db(prefix: &str) -> (PathBuf, String) {
    let n = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let p = std::env::temp_dir().join(format!("{prefix}-{}-{n}.sqlite", std::process::id()));
    let s = p.to_string_lossy().into_owned();
    (p, s)
}

fn cleanup(p: &Path) {
    let _ = fs::remove_file(p);
    let _ = fs::remove_file(format!("{}-wal", p.display()));
    let _ = fs::remove_file(format!("{}-shm", p.display()));
}

fn join_cfg() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .use_ratchet_tree_extension(true)
        .max_past_epochs(32)
        .build()
}

struct World {
    alice: SqliteProvider,
    bob: SqliteProvider,
    carol: SqliteProvider,
    paths: Vec<PathBuf>,
    status: String,
}

const G: &str = "group_desync_probe";

fn world(tag: &str) -> World {
    let (pa, a) = db(&format!("probe-{tag}-alice"));
    let (pb, b) = db(&format!("probe-{tag}-bob"));
    let (pc, c) = db(&format!("probe-{tag}-carol"));
    let (ps, s) = db(&format!("probe-{tag}-status"));
    let alice = SqliteProvider::new(&a, &None).unwrap();
    let bob = SqliteProvider::new(&b, &None).unwrap();
    let carol = SqliteProvider::new(&c, &None).unwrap();
    let cfg = MlsGroupCreateConfig::builder()
        .ciphersuite(DEFAULT_CIPHERSUITE)
        .use_ratchet_tree_extension(true)
        .max_past_epochs(32)
        .build();
    create_group(&alice, ALICE, G, DEFAULT_CIPHERSUITE, &cfg, None).unwrap();
    let kb = generate_key_package(BOB, &bob, DEFAULT_CIPHERSUITE, false, None).unwrap();
    let kc = generate_key_package(CAROL, &carol, DEFAULT_CIPHERSUITE, false, None).unwrap();
    let mut ag = group(&alice, G, []).unwrap();
    let signer = group_signer(&ag, &alice).unwrap();
    let add = add_members(&mut ag, &alice, &signer, &[kb, kc]).unwrap();
    merge_pending_commit(&mut ag, &alice).unwrap();
    process_welcome(&bob, &add.welcome, &join_cfg()).unwrap();
    process_welcome(&carol, &add.welcome, &join_cfg()).unwrap();
    World {
        alice,
        bob,
        carol,
        paths: vec![pa, pb, pc, ps],
        status: s,
    }
}

fn epoch(p: &SqliteProvider) -> u64 {
    group_context(p, G).unwrap().epoch().as_u64()
}

/// Carol's leave proposal and Alice's by-reference commit of it, both at epoch N.
fn carol_leave_committed_by_alice(w: &World) -> (MlsMessage, MlsMessage) {
    let n = epoch(&w.alice);
    let mut cg = group(&w.carol, G, []).unwrap();
    let cs = group_signer(&cg, &w.carol).unwrap();
    let proposal = leave_group(&mut cg, &w.carol, &cs).unwrap().proposal;
    let mut ag = group(&w.alice, G, [proposal.as_slice()]).unwrap();
    let commit = process_operation_message(&mut ag, &w.alice, &proposal)
        .unwrap()
        .commit
        .expect("alice commits the proposal");
    merge_pending_commit(&mut ag, &w.alice).unwrap();
    (
        MlsMessage {
            blob: proposal,
            epoch: n,
            sender: fp(CAROL),
            message_type: MessageType::Proposal,
        },
        MlsMessage {
            blob: commit,
            epoch: n,
            sender: fp(ALICE),
            message_type: MessageType::Commit,
        },
    )
}

fn run_batch(
    w: &World,
    provider: &SqliteProvider,
    msgs: Vec<MlsMessage>,
) -> ProcessAllMessagesResult {
    let conn = open_group_status_connection(&w.status, &None).unwrap();
    let ctx = group_context(provider, G).unwrap();
    let e = ctx.epoch().as_u64() as i64;
    let th = ctx.tree_hash().to_vec();
    process_all_messages(
        &conn,
        provider,
        ProcessAllMessagesArgs {
            group_messages: vec![AllMessagesOfGroupArgs {
                group_id: G.to_owned(),
                messages: msgs,
                current_epoch: e,
                current_tree_hash: th.clone(),
                pending_epoch: e,
                pending_tree_hash: th,
            }],
        },
        &join_cfg(),
        Some(&|line: String| eprintln!("  sdk: {line}")),
    )
    .unwrap()
}

#[test]
fn probe_proposal_then_by_reference_commit() {
    let w = world("ordered");
    let n = epoch(&w.bob);
    let (p, c) = carol_leave_committed_by_alice(&w);
    let r = run_batch(&w, &w.bob, vec![p, c]);
    eprintln!(
        "ordered: bob epoch {n} -> {} result {:?}",
        epoch(&w.bob),
        r.group_results
    );
    w.paths.iter().for_each(|p| cleanup(p));
}

#[test]
fn probe_commit_failure_then_later_message_persists_consumed_secret() {
    let w = world("taint");
    let n = epoch(&w.bob);
    let (p, c) = carol_leave_committed_by_alice(&w);
    // Batch where the commit comes first: it decrypts, then fails for the missing proposal.
    let r1 = run_batch(&w, &w.bob, vec![c.clone(), p.clone()]);
    eprintln!(
        "commit-first: bob epoch {n} -> {} result {:?}",
        epoch(&w.bob),
        r1.group_results
    );
    // Retry the same commit, now with the proposal before it (what a later sync would see).
    let r2 = run_batch(&w, &w.bob, vec![p, c]);
    eprintln!(
        "retry ordered: bob epoch -> {} result {:?}",
        epoch(&w.bob),
        r2.group_results
    );
    w.paths.iter().for_each(|p| cleanup(p));
}

/// Desktop incident (epoch 332 -> 333): the device runs process_all_messages
/// (group loaded once, outside any write transaction) while its own leave_group
/// runs concurrently. A later proposal in the same batch persists the stale
/// secret tree, rolling back the device's own handshake ratchet. Its next commit
/// reuses the generation of its leave proposal; any member that decrypted the
/// leave proposal can no longer decrypt the commit.
fn concurrent_leave_during_batch(inject: bool) {
    use std::sync::Mutex;
    use uq_openmls::core::{clear_pending_proposals, process_proposal_message, remove_members};
    let w = world(if inject { "race" } else { "norace" });
    // Dave: an extra member who only observes (like Android A / B).
    let (pd, d) = db("probe-dave");
    let dave = SqliteProvider::new(&d, &None).unwrap();
    const DAVE: &str = "dave/Android-d1-9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d";
    let kd = generate_key_package(DAVE, &dave, DEFAULT_CIPHERSUITE, false, None).unwrap();
    let mut ag = group(&w.alice, G, []).unwrap();
    let s = group_signer(&ag, &w.alice).unwrap();
    let add = add_members(&mut ag, &w.alice, &s, &[kd]).unwrap();
    merge_pending_commit(&mut ag, &w.alice).unwrap();
    process_welcome(&dave, &add.welcome, &join_cfg()).unwrap();
    for p in [&w.bob, &w.carol] {
        let mut g = group(p, G, [add.commit.as_slice()]).unwrap();
        process_operation_message(&mut g, p, &add.commit).unwrap();
    }
    let n = epoch(&w.alice);

    // Bob (iOS) and Carol both propose to leave at epoch n.
    let leave = |p: &SqliteProvider| {
        let mut g = group(p, G, []).unwrap();
        let s = group_signer(&g, p).unwrap();
        leave_group(&mut g, p, &s).unwrap().proposal
    };
    let pb = leave(&w.bob);
    let pc = leave(&w.carol);

    // Alice (desktop) processes both proposals in one batch; after the first
    // one, her own leave_group runs (another thread in the real app).
    let own_leave: Mutex<Option<Vec<u8>>> = Mutex::new(None);
    let conn = open_group_status_connection(&w.status, &None).unwrap();
    let ctx = group_context(&w.alice, G).unwrap();
    let th = ctx.tree_hash().to_vec();
    let msg = |b: &Vec<u8>, who: &str| MlsMessage {
        blob: b.clone(),
        epoch: n,
        sender: fp(who),
        message_type: MessageType::Proposal,
    };
    let do_leave = || {
        let mut g = group(&w.alice, G, []).unwrap();
        let s = group_signer(&g, &w.alice).unwrap();
        *own_leave.lock().unwrap() = Some(leave_group(&mut g, &w.alice, &s).unwrap().proposal);
    };
    if !inject {
        do_leave();
    }
    process_all_messages(
        &conn,
        &w.alice,
        ProcessAllMessagesArgs {
            group_messages: vec![AllMessagesOfGroupArgs {
                group_id: G.to_owned(),
                messages: vec![msg(&pb, BOB), msg(&pc, CAROL)],
                current_epoch: n as i64,
                current_tree_hash: th.clone(),
                pending_epoch: n as i64,
                pending_tree_hash: th,
            }],
        },
        &join_cfg(),
        Some(&|line: String| {
            if inject
                && line.starts_with("start process proposal")
                && own_leave.lock().unwrap().is_none()
            {
                do_leave();
            }
        }),
    )
    .unwrap();
    let own_leave = own_leave.into_inner().unwrap().expect("alice left");

    // groups:leave fails -> app clears pending proposals, then commits the
    // removal of Bob (by value), as the desktop did for commit 333.
    let mut ag = group(&w.alice, G, []).unwrap();
    clear_pending_proposals(&mut ag, &w.alice).unwrap();
    let mut ag = group(&w.alice, G, []).unwrap();
    let s = group_signer(&ag, &w.alice).unwrap();
    let commit = remove_members(&mut ag, &w.alice, &s, &[BOB])
        .unwrap()
        .commit;

    // Dave saw Alice's leave proposal in realtime, then the commit.
    let mut dg = group(&dave, G, [own_leave.as_slice()]).unwrap();
    let p = process_proposal_message(&mut dg, &dave, &own_leave);
    let mut dg = group(&dave, G, [commit.as_slice()]).unwrap();
    let c = process_operation_message(&mut dg, &dave, &commit);
    eprintln!(
        "inject={inject}: dave proposal ok={} commit={:?} dave epoch {n} -> {}",
        p.is_ok(),
        c.as_ref().map(|_| "ok").map_err(|e| e.to_string()),
        epoch(&dave)
    );
    cleanup(&pd);
    w.paths.iter().for_each(|p| cleanup(p));
}

#[test]
fn probe_own_leave_concurrent_with_batch_reuses_generation() {
    concurrent_leave_during_batch(false);
    concurrent_leave_during_batch(true);
}

/// Desktop incident as logged: leave (proposal at gen 0 of epoch n) -> server
/// confirms -> local group deleted -> reconciler still sees membership on the
/// server, replays the epoch archive (Welcome) through process_all_messages,
/// which rebuilds epoch n with fresh ratchets -> next commit reuses gen 0.
#[test]
fn probe_rebuild_after_leave_reuses_generation() {
    use uq_openmls::core::{process_proposal_message, remove_members};
    let (pa, a) = db("probe-rb-alice");
    let (pb, b) = db("probe-rb-desk");
    let (pc, c) = db("probe-rb-carol");
    let (ps, s) = db("probe-rb-status");
    let alice = SqliteProvider::new(&a, &None).unwrap();
    let desk = SqliteProvider::new(&b, &None).unwrap();
    let carol = SqliteProvider::new(&c, &None).unwrap();
    let cfg = MlsGroupCreateConfig::builder()
        .ciphersuite(DEFAULT_CIPHERSUITE)
        .use_ratchet_tree_extension(true)
        .max_past_epochs(32)
        .build();
    create_group(&alice, ALICE, G, DEFAULT_CIPHERSUITE, &cfg, None).unwrap();
    // Desktop publishes last-resort key packages.
    let kb = generate_key_package(BOB, &desk, DEFAULT_CIPHERSUITE, true, None).unwrap();
    let kc = generate_key_package(CAROL, &carol, DEFAULT_CIPHERSUITE, false, None).unwrap();
    let mut ag = group(&alice, G, []).unwrap();
    let signer = group_signer(&ag, &alice).unwrap();
    let add = add_members(&mut ag, &alice, &signer, &[kb, kc]).unwrap();
    merge_pending_commit(&mut ag, &alice).unwrap();
    process_welcome(&desk, &add.welcome, &join_cfg()).unwrap();
    process_welcome(&carol, &add.welcome, &join_cfg()).unwrap();
    let n = epoch(&alice);

    // Carol (iOS) and the desktop both leave at epoch n.
    let mut cg = group(&carol, G, []).unwrap();
    let cs = group_signer(&cg, &carol).unwrap();
    let carol_leave = leave_group(&mut cg, &carol, &cs).unwrap().proposal;
    let mut dg = group(&desk, G, []).unwrap();
    let ds = group_signer(&dg, &desk).unwrap();
    let desk_leave = leave_group(&mut dg, &desk, &ds).unwrap().proposal;
    // groups:leave SUCCESS -> deleteLocalGroupRecord.
    desk.delete_group(G).unwrap();

    // Reconciler: server still lists the desktop at epoch n -> replay archive.
    let conn = open_group_status_connection(&s, &None).unwrap();
    let r = process_all_messages(
        &conn,
        &desk,
        ProcessAllMessagesArgs {
            group_messages: vec![AllMessagesOfGroupArgs {
                group_id: G.to_owned(),
                messages: vec![
                    MlsMessage {
                        blob: add.welcome.clone(),
                        epoch: n,
                        sender: fp(ALICE),
                        message_type: MessageType::Welcome,
                    },
                    MlsMessage {
                        blob: carol_leave.clone(),
                        epoch: n,
                        sender: fp(CAROL),
                        message_type: MessageType::Proposal,
                    },
                ],
                current_epoch: n as i64,
                current_tree_hash: vec![],
                pending_epoch: n as i64,
                pending_tree_hash: vec![],
            }],
        },
        &join_cfg(),
        None,
    )
    .unwrap();
    eprintln!(
        "rebuild: desk group exists={} epoch={:?} to_remove={:?}",
        group_context(&desk, G).is_ok(),
        group_context(&desk, G).map(|c| c.epoch().as_u64()).ok(),
        r.group_results.first().map(|g| g.members_to_remove.len())
    );

    // "Received queued RemoveProposal" -> desktop commits Carol's removal.
    let mut dg = group(&desk, G, []).unwrap();
    let ds = group_signer(&dg, &desk).unwrap();
    let commit = remove_members(&mut dg, &desk, &ds, &[CAROL])
        .unwrap()
        .commit;

    // Alice saw the desktop's leave proposal in realtime, then gets the commit.
    let mut ag = group(&alice, G, [desk_leave.as_slice()]).unwrap();
    let p = process_proposal_message(&mut ag, &alice, &desk_leave);
    let mut ag = group(&alice, G, [commit.as_slice()]).unwrap();
    let c = process_operation_message(&mut ag, &alice, &commit);
    eprintln!(
        "rebuild: alice proposal ok={} commit={:?} epoch {n} -> {}",
        p.is_ok(),
        c.as_ref().map(|_| "ok").map_err(|e| e.to_string()),
        epoch(&alice)
    );
    // Control: a member that never saw the leave proposal.
    for p in [pa, pb, pc, ps] {
        cleanup(&p);
    }
}
