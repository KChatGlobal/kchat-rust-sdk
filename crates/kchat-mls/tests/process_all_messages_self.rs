//! `process_all_messages` when the receiver's own membership changes inside a
//! batch: removed, added back, re-added, or rejoining by external commit.
//! After each batch the receiver must be at alice's epoch and tree, with no
//! error, unless it is no longer a member.

use std::{
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use kchat_mls::{
    AllMessagesOfGroupArgs, GroupPendingOperation, GroupResult, GroupStatusConnection, MessageType,
    MlsMessage, ProcessAllMessagesArgs, ProcessAllMessagesResult, insert_or_update_group_status,
    open_group_status_connection, process_all_messages,
};
use openmls::group::{MlsGroupCreateConfig, MlsGroupJoinConfig};
use uq_openmls::{
    core::{
        DEFAULT_CIPHERSUITE, add_members, create_group, delete_group, export_group_info,
        generate_key_package, group, group_signer, join_by_external_commit, merge_pending_commit,
        process_welcome, readd, remove_members, update_leaf_node,
    },
    provider::SqliteProvider,
};

// Member ids use the client format `jid/<resource>-<fingerprint>`; the server
// sends only the fingerprint as a message's sender.
const ALICE: &str = "alice/Android-d1-5b2e9c4a-7f13-4d8e-a6b0-1c9f3e2d8a71";
const BOB: &str = "bob/Android-d1-c84f1a3d-2e6b-4f9c-b7d5-0a3e6c1f9b42";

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
        "kchat-self-{name}-{}-{nanos}-{n}.sqlite",
        std::process::id()
    ))
}

fn remove_db(path: &Path) {
    let _ = fs::remove_file(path);
    let _ = fs::remove_file(format!("{}-wal", path.display()));
    let _ = fs::remove_file(format!("{}-shm", path.display()));
}

fn join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .use_ratchet_tree_extension(true)
        .max_past_epochs(32)
        .build()
}

struct World {
    group_id: String,
    dbs: Vec<PathBuf>,
    alice: SqliteProvider,
    bob: SqliteProvider,
    status: GroupStatusConnection,
}

impl World {
    fn new() -> Self {
        let group_id = format!("self-{}", COUNTER.fetch_add(1, Ordering::Relaxed));
        let dbs = vec![temp_path("alice"), temp_path("bob"), temp_path("status")];
        let alice = SqliteProvider::new(&dbs[0].to_string_lossy(), &None).expect("alice");
        let bob = SqliteProvider::new(&dbs[1].to_string_lossy(), &None).expect("bob");
        let status = open_group_status_connection(&dbs[2].to_string_lossy(), &None).expect("st");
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
        .expect("create");
        let world = Self {
            group_id,
            dbs,
            alice,
            bob,
            status,
        };
        let (_, welcome) = world.alice_adds_bob();
        process_welcome(&world.bob, &welcome, &join_config()).expect("bob joins");
        world
    }

    fn alice_group(&self) -> openmls::group::MlsGroup {
        group(&self.alice, &self.group_id, []).expect("alice group")
    }

    fn alice_epoch(&self) -> u64 {
        self.alice_group().epoch().as_u64()
    }

    fn commit(&self, blob: Vec<u8>) -> MlsMessage {
        MlsMessage {
            blob,
            epoch: self.alice_epoch(),
            sender: fingerprint(ALICE).to_owned(),
            message_type: MessageType::Commit,
        }
    }

    fn welcome(&self, blob: Vec<u8>) -> MlsMessage {
        MlsMessage {
            blob,
            epoch: self.alice_epoch(),
            sender: fingerprint(ALICE).to_owned(),
            message_type: MessageType::Welcome,
        }
    }

    fn alice_adds_bob(&self) -> (MlsMessage, Vec<u8>) {
        let kp =
            generate_key_package(BOB, &self.bob, DEFAULT_CIPHERSUITE, false, None).expect("kp");
        let mut g = self.alice_group();
        let signer = group_signer(&g, &self.alice).expect("signer");
        let added = add_members(&mut g, &self.alice, &signer, &[kp]).expect("add bob");
        merge_pending_commit(&mut g, &self.alice).expect("merge");
        (self.commit(added.commit), added.welcome)
    }

    fn alice_removes_bob(&self) -> MlsMessage {
        let mut g = self.alice_group();
        let signer = group_signer(&g, &self.alice).expect("signer");
        let removed = remove_members(&mut g, &self.alice, &signer, &[BOB]).expect("remove bob");
        merge_pending_commit(&mut g, &self.alice).expect("merge");
        self.commit(removed.commit)
    }

    fn alice_updates(&self) -> MlsMessage {
        let mut g = self.alice_group();
        let signer = group_signer(&g, &self.alice).expect("signer");
        let updated = update_leaf_node(&mut g, &self.alice, &signer).expect("update");
        merge_pending_commit(&mut g, &self.alice).expect("merge");
        self.commit(updated.commit)
    }

    fn alice_readds_bob(&self) -> (MlsMessage, MlsMessage) {
        let kp =
            generate_key_package(BOB, &self.bob, DEFAULT_CIPHERSUITE, false, None).expect("kp");
        let mut g = self.alice_group();
        let signer = group_signer(&g, &self.alice).expect("signer");
        let readded = readd(&mut g, &self.alice, &signer, &[BOB], &[kp]).expect("readd");
        merge_pending_commit(&mut g, &self.alice).expect("merge");
        (
            self.commit(readded.commit),
            self.welcome(readded.welcome.expect("welcome")),
        )
    }

    fn process(&self, messages: Vec<MlsMessage>) -> ProcessAllMessagesResult {
        let epoch = group(&self.bob, &self.group_id, [])
            .map(|g| g.epoch().as_u64() as i64)
            .unwrap_or(0);
        process_all_messages(
            &self.status,
            &self.bob,
            ProcessAllMessagesArgs {
                group_messages: vec![AllMessagesOfGroupArgs {
                    group_id: self.group_id.clone(),
                    messages,
                    current_epoch: epoch,
                    current_tree_hash: Vec::new(),
                    pending_epoch: epoch,
                    pending_tree_hash: Vec::new(),
                }],
            },
            &join_config(),
            None,
        )
        .expect("process_all_messages")
    }

    /// bob is an active member at alice's epoch and tree.
    fn assert_bob_in_sync(&self, result: &GroupResult) {
        assert!(result.error.is_none(), "error: {:?}", result.error);
        let bob = group(&self.bob, &self.group_id, []).expect("bob group");
        let alice = self.alice_group();
        assert!(bob.is_active(), "bob's group is not active");
        assert_eq!(bob.epoch(), alice.epoch(), "epoch");
        assert_eq!(bob.tree_hash(), alice.tree_hash(), "tree hash");
    }
}

impl Drop for World {
    fn drop(&mut self) {
        for db in &self.dbs {
            remove_db(db);
        }
    }
}

#[test]
fn removed_then_added_back_in_same_batch() {
    let world = World::new();
    let removal = world.alice_removes_bob();
    let (_, welcome) = world.alice_adds_bob();
    let welcome = world.welcome(welcome);

    let result = world.process(vec![removal, welcome]);

    world.assert_bob_in_sync(&result.group_results[0]);
}

#[test]
fn removed_added_back_then_more_commits_in_same_batch() {
    let world = World::new();
    let removal = world.alice_removes_bob();
    let (_, welcome) = world.alice_adds_bob();
    let welcome = world.welcome(welcome);
    let update = world.alice_updates();

    let result = world.process(vec![removal, welcome, update]);

    world.assert_bob_in_sync(&result.group_results[0]);
}

#[test]
fn readded_in_batch() {
    let world = World::new();
    let (readd, welcome) = world.alice_readds_bob();

    let result = world.process(vec![readd, welcome]);

    world.assert_bob_in_sync(&result.group_results[0]);
}

#[test]
fn readded_then_more_commits_in_same_batch() {
    let world = World::new();
    let (readd, welcome) = world.alice_readds_bob();
    let update = world.alice_updates();

    let result = world.process(vec![readd, welcome, update]);

    world.assert_bob_in_sync(&result.group_results[0]);
}

#[test]
fn commits_before_readd_in_same_batch() {
    let world = World::new();
    let update = world.alice_updates();
    let (readd, welcome) = world.alice_readds_bob();

    let result = world.process(vec![update, readd, welcome]);

    world.assert_bob_in_sync(&result.group_results[0]);
}

/// bob left (dropped his group) and rejoins by external commit; the batch
/// holds his own commit and later commits.
#[test]
fn external_rejoin_then_more_commits_in_same_batch() {
    let world = World::new();
    let mut g = group(&world.bob, &world.group_id, []).expect("bob group");
    delete_group(&mut g, &world.bob).expect("bob drops group");

    let info = {
        let g = world.alice_group();
        let signer = group_signer(&g, &world.alice).expect("signer");
        export_group_info(&g, &world.alice, &signer).expect("info")
    };
    let joined = join_by_external_commit(
        &world.bob,
        BOB,
        &info,
        DEFAULT_CIPHERSUITE,
        &join_config(),
        None,
    )
    .expect("bob rejoins");
    insert_or_update_group_status(
        &world.status,
        &world.group_id,
        GroupPendingOperation::JoinByExternalCommit,
    )
    .expect("status");
    let mut g = world.alice_group();
    uq_openmls::core::process_operation_message(&mut g, &world.alice, &joined.commit)
        .expect("alice applies");
    let own = MlsMessage {
        blob: joined.commit,
        epoch: world.alice_epoch(),
        sender: fingerprint(BOB).to_owned(),
        message_type: MessageType::Commit,
    };
    let update = world.alice_updates();

    let result = world.process(vec![own, update]);

    world.assert_bob_in_sync(&result.group_results[0]);
}

impl World {
    /// bob commits a self update and leaves it pending (status UpdateTree),
    /// as a caller does until its commit is accepted. Returns his commit.
    fn bob_pending_update(&self) -> MlsMessage {
        let mut g = group(&self.bob, &self.group_id, []).expect("bob group");
        let signer = group_signer(&g, &self.bob).expect("signer");
        let updated = update_leaf_node(&mut g, &self.bob, &signer).expect("bob update");
        insert_or_update_group_status(
            &self.status,
            &self.group_id,
            GroupPendingOperation::UpdateTree,
        )
        .expect("status");
        MlsMessage {
            blob: updated.commit,
            epoch: updated.current_epoch + 1,
            sender: fingerprint(BOB).to_owned(),
            message_type: MessageType::Commit,
        }
    }

    fn alice_applies(&self, commit: &MlsMessage) {
        let mut g = self.alice_group();
        uq_openmls::core::process_operation_message(&mut g, &self.alice, &commit.blob)
            .expect("alice applies");
    }

    fn pending(&self) -> GroupPendingOperation {
        kchat_mls::get_group_pending_operation(&self.status, &self.group_id)
            .expect("status")
            .into()
    }
}

/// bob's own commit won the epoch; the batch also carries later commits.
#[test]
fn pending_update_accepted_then_more_commits() {
    let world = World::new();
    let own = world.bob_pending_update();
    world.alice_applies(&own);
    let own = MlsMessage {
        epoch: world.alice_epoch(),
        ..own
    };
    let update = world.alice_updates();

    let result = world.process(vec![own, update]);

    world.assert_bob_in_sync(&result.group_results[0]);
    assert_eq!(world.pending(), GroupPendingOperation::None);
}

/// alice's commit won the epoch; bob's pending commit must be dropped and the
/// winner applied.
#[test]
fn pending_update_lost_race() {
    let world = World::new();
    let _own = world.bob_pending_update();
    let first = world.alice_updates();
    let second = world.alice_updates();

    let result = world.process(vec![first, second]);

    world.assert_bob_in_sync(&result.group_results[0]);
    assert_eq!(world.pending(), GroupPendingOperation::None);
}

/// bob's external join lost the epoch: by design the group is deleted and
/// reported so the caller can join again.
#[test]
fn pending_external_join_lost_race_reports_deleted_group() {
    let world = World::new();
    let mut g = group(&world.bob, &world.group_id, []).expect("bob group");
    delete_group(&mut g, &world.bob).expect("bob drops group");
    let info = {
        let g = world.alice_group();
        let signer = group_signer(&g, &world.alice).expect("signer");
        export_group_info(&g, &world.alice, &signer).expect("info")
    };
    join_by_external_commit(
        &world.bob,
        BOB,
        &info,
        DEFAULT_CIPHERSUITE,
        &join_config(),
        None,
    )
    .expect("bob rejoins");
    insert_or_update_group_status(
        &world.status,
        &world.group_id,
        GroupPendingOperation::JoinByExternalCommit,
    )
    .expect("status");
    let winner = world.alice_updates();

    let result = world.process(vec![winner]);

    assert_eq!(result.deleted_groups, vec![world.group_id.clone()]);
    assert!(group(&world.bob, &world.group_id, []).is_err());
}
