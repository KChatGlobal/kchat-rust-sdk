//! Membership results of `process_all_messages` (`members_to_remove`,
//! `members_to_readd`) when a batch mixes commits and proposals.
//!
//! Rule, per user, whatever local epoch the receiver (bob) started from: a
//! leave of user `X` (an MLS Remove proposal from a device of `X`, or a custom
//! Remove naming `X`) ends up in `members_to_remove` if `X` still has a leaf in
//! the final tree and is not back in. A later external join or add of a device
//! of `X` in the batch puts `X` back in and voids the leave, except an add of a
//! device with an open re-add request (no commit since the request): that may
//! be a stale re-add, so the leave is kept. A leave also drops `X`'s re-adds.

use std::{
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use kchat_mls::{
    AllMessagesOfGroupArgs, CreateCustomProposalArgs, CustomProposalType, GroupResult,
    GroupStatusConnection, MessageType, MlsMessage, ProcessAllMessagesArgs, create_custom_proposal,
    open_group_status_connection, process_all_messages,
};
use openmls::group::{MlsGroupCreateConfig, MlsGroupJoinConfig};
use uq_openmls::{
    core::{
        DEFAULT_CIPHERSUITE, add_members, create_group, delete_group, export_group_info,
        generate_key_package, group, group_context, group_signer, join_by_external_commit,
        leave_group, merge_pending_commit, process_operation_message, process_welcome,
        update_leaf_node,
    },
    provider::SqliteProvider,
};

// Member ids use the client format `jid/<resource>-<fingerprint>`; the server
// sends only the fingerprint as a message's sender.
const ALICE: &str = "alice/Android-d1-5b2e9c4a-7f13-4d8e-a6b0-1c9f3e2d8a71";
const BOB: &str = "bob/Android-d1-c84f1a3d-2e6b-4f9c-b7d5-0a3e6c1f9b42";
const CAROL: &str = "carol/Android-d1-1e7a4b9c-3d52-4c8f-9e06-b2f5a7d3c194";
const CAROL_D2: &str = "carol/Android-d2-9d3c6e2f-8a41-4b7e-a5c9-4f1b8e6d2a07";

/// The fingerprint part of a `jid/<resource>-<fingerprint>` member id.
fn fingerprint(member_id: &str) -> &str {
    let (_, resource) = member_id.split_once('/').expect("jid/resource");
    resource
        .splitn(3, '-')
        .nth(2)
        .expect("resource-fingerprint")
}

fn temp_db_path(prefix: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before unix epoch")
        .as_nanos();
    std::env::temp_dir().join(format!("{prefix}-{}-{nanos}.sqlite", std::process::id()))
}

fn cleanup_db(path: &Path) {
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

struct Member {
    db: PathBuf,
    provider: SqliteProvider,
}

impl Member {
    fn new(prefix: &str, name: &str) -> Self {
        let db = temp_db_path(&format!("{prefix}-{name}"));
        let provider = SqliteProvider::new(&db.to_string_lossy(), &None).expect("provider");
        Self { db, provider }
    }

    fn epoch(&self, group_id: &str) -> u64 {
        group_context(&self.provider, group_id)
            .expect("group context")
            .epoch()
            .as_u64()
    }
}

/// alice and bob share a group; carol has a provider but is not a member yet.
/// bob is the receiver that runs `process_all_messages`.
struct World {
    group_id: String,
    alice: Member,
    bob: Member,
    carol: Member,
    status_db: PathBuf,
    status: GroupStatusConnection,
}

impl World {
    fn new(prefix: &str) -> Self {
        let group_id = format!("group-{prefix}");
        let alice = Member::new(prefix, "alice");
        let bob = Member::new(prefix, "bob");
        let carol = Member::new(prefix, "carol");
        let status_db = temp_db_path(&format!("{prefix}-status"));
        let status = open_group_status_connection(&status_db.to_string_lossy(), &None)
            .expect("status connection");

        create_group(
            &alice.provider,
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

        let world = Self {
            group_id,
            alice,
            bob,
            carol,
            status_db,
            status,
        };
        let (_, welcome) = world.alice_adds(&world.bob, BOB);
        process_welcome(&world.bob.provider, &welcome, &join_config()).expect("bob joins");
        world
    }

    /// alice adds `member`; returns the commit (for bob) and the welcome.
    fn alice_adds(&self, member: &Member, id: &str) -> (MlsMessage, Vec<u8>) {
        let key_package =
            generate_key_package(id, &member.provider, DEFAULT_CIPHERSUITE, false, None)
                .expect("key package");
        let mut alice_group = group(&self.alice.provider, &self.group_id, []).expect("alice group");
        let signer = group_signer(&alice_group, &self.alice.provider).expect("alice signer");
        let result = add_members(
            &mut alice_group,
            &self.alice.provider,
            &signer,
            &[key_package],
        )
        .expect("add member");
        merge_pending_commit(&mut alice_group, &self.alice.provider).expect("merge add");
        (
            self.commit(result.commit, self.alice.epoch(&self.group_id)),
            result.welcome,
        )
    }

    /// alice adds carol; carol joins. Returns the commit for bob.
    fn add_carol(&self) -> MlsMessage {
        let (commit, welcome) = self.alice_adds(&self.carol, CAROL);
        process_welcome(&self.carol.provider, &welcome, &join_config()).expect("carol joins");
        commit
    }

    /// alice commits a self update; carol (already a member) applies it.
    fn alice_updates(&self) -> MlsMessage {
        let mut alice_group = group(&self.alice.provider, &self.group_id, []).expect("alice group");
        let signer = group_signer(&alice_group, &self.alice.provider).expect("alice signer");
        let result =
            update_leaf_node(&mut alice_group, &self.alice.provider, &signer).expect("update");
        merge_pending_commit(&mut alice_group, &self.alice.provider).expect("merge update");

        let mut carol_group = group(&self.carol.provider, &self.group_id, []).expect("carol group");
        process_operation_message(&mut carol_group, &self.carol.provider, &result.commit)
            .expect("carol applies update");

        self.commit(result.commit, self.alice.epoch(&self.group_id))
    }

    /// carol sends an MLS leave (Remove of her own leaf) at her current epoch.
    fn carol_leaves(&self) -> MlsMessage {
        let mut carol_group = group(&self.carol.provider, &self.group_id, []).expect("carol group");
        let signer = group_signer(&carol_group, &self.carol.provider).expect("carol signer");
        let proposal = leave_group(&mut carol_group, &self.carol.provider, &signer)
            .expect("leave")
            .proposal;
        self.proposal(
            proposal,
            self.carol.epoch(&self.group_id) + 1,
            fingerprint(CAROL),
        )
    }

    fn custom(&self, member_id: &str, kind: CustomProposalType, epoch: u64) -> MlsMessage {
        let blob = create_custom_proposal(
            member_id,
            &self.group_id,
            CreateCustomProposalArgs {
                mls_fingerprint: fingerprint(member_id).to_owned(),
                custom_proposal_type: kind,
            },
        );
        self.proposal(blob, epoch, fingerprint(member_id))
    }

    fn commit(&self, blob: Vec<u8>, epoch: u64) -> MlsMessage {
        MlsMessage {
            blob,
            epoch,
            sender: fingerprint(ALICE).to_owned(),
            message_type: MessageType::Commit,
        }
    }

    fn proposal(&self, blob: Vec<u8>, epoch: u64, sender: &str) -> MlsMessage {
        MlsMessage {
            blob,
            epoch,
            sender: sender.to_owned(),
            message_type: MessageType::Proposal,
        }
    }

    /// bob processes one batch.
    fn bob_processes(&self, messages: Vec<MlsMessage>) -> GroupResult {
        let epoch = self.bob.epoch(&self.group_id) as i64;
        let mut result = process_all_messages(
            &self.status,
            &self.bob.provider,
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
        .expect("process_all_messages");
        let group_result = result.group_results.remove(0);
        assert!(group_result.error.is_none(), "{:?}", group_result.error);
        group_result
    }
}

impl Drop for World {
    fn drop(&mut self) {
        cleanup_db(&self.status_db);
        cleanup_db(&self.alice.db);
        cleanup_db(&self.bob.db);
        cleanup_db(&self.carol.db);
    }
}

fn removed_jids(result: &GroupResult) -> Vec<Option<&str>> {
    let mut jids: Vec<_> = result
        .members_to_remove
        .iter()
        .map(|member| member.client_jid.as_deref())
        .collect();
    jids.sort();
    jids
}

// Cases that worked before the batch-order fixes.

#[test]
fn control_mls_leave_at_local_epoch_is_reported() {
    let world = World::new("control-mls-leave");
    let add = world.add_carol();
    world.bob_processes(vec![add]);

    let leave = world.carol_leaves();
    let result = world.bob_processes(vec![leave]);

    assert_eq!(removed_jids(&result), vec![Some("carol")]);
}

#[test]
fn control_custom_remove_after_add_in_same_batch_is_reported() {
    let world = World::new("control-custom-remove");
    let add = world.add_carol();
    let remove = world.custom(CAROL, CustomProposalType::Remove, add.epoch + 1);

    let result = world.bob_processes(vec![add, remove]);

    assert_eq!(removed_jids(&result), vec![Some("carol")]);
}

#[test]
fn control_mls_leave_committed_in_same_batch_is_not_reported() {
    let world = World::new("control-leave-committed");
    let add = world.add_carol();
    world.bob_processes(vec![add]);
    let leave = world.carol_leaves();

    // alice removes carol by commit (as a caller does after members_to_remove).
    let mut alice_group = group(&world.alice.provider, &world.group_id, []).expect("alice group");
    let signer = group_signer(&alice_group, &world.alice.provider).expect("signer");
    let removal = uq_openmls::core::remove_members(
        &mut alice_group,
        &world.alice.provider,
        &signer,
        &[CAROL],
    )
    .expect("remove carol");
    merge_pending_commit(&mut alice_group, &world.alice.provider).expect("merge removal");
    let removal = world.commit(removal.commit, world.alice.epoch(&world.group_id));

    let result = world.bob_processes(vec![leave, removal]);

    assert!(result.members_to_remove.is_empty());
}

// Regressions: each case below was mishandled when proposals were checked
// against `G_0` instead of in batch order.

/// An MLS leave whose sender joined earlier in the same batch must be read
/// after that commit, not against `G_0` where carol has no leaf.
#[test]
fn mls_leave_after_add_in_same_batch_is_reported() {
    let world = World::new("mls-leave-after-add");
    let add = world.add_carol();
    let leave = world.carol_leaves();

    let result = world.bob_processes(vec![add, leave]);

    assert_eq!(removed_jids(&result), vec![Some("carol")]);
}

/// Same as above with carol already in `G_0`: an unrelated commit before the
/// leave moves the epoch past `G_0`'s.
#[test]
fn mls_leave_after_unrelated_commit_in_same_batch_is_reported() {
    let world = World::new("mls-leave-after-update");
    let add = world.add_carol();
    world.bob_processes(vec![add]);
    let update = world.alice_updates();
    let leave = world.carol_leaves();

    let result = world.bob_processes(vec![update, leave]);

    assert_eq!(removed_jids(&result), vec![Some("carol")]);
}

/// carol leaves, then rejoins by external commit before anyone removed her
/// leaf. The rejoin replaces her leaf with one of the same identity, so only
/// the external commit itself can cancel the leave.
#[test]
fn leave_then_rejoin_in_same_batch_is_not_reported() {
    let world = World::new("leave-then-rejoin");
    let add = world.add_carol();
    world.bob_processes(vec![add]);

    let leave = world.custom(
        CAROL,
        CustomProposalType::Remove,
        world.bob.epoch(&world.group_id) + 1,
    );
    let mut carol_group = group(&world.carol.provider, &world.group_id, []).expect("carol group");
    delete_group(&mut carol_group, &world.carol.provider).expect("carol drops group");

    let info = {
        let alice_group = group(&world.alice.provider, &world.group_id, []).expect("alice group");
        let signer = group_signer(&alice_group, &world.alice.provider).expect("signer");
        export_group_info(&alice_group, &world.alice.provider, &signer).expect("group info")
    };
    let rejoin = join_by_external_commit(
        &world.carol.provider,
        CAROL,
        &info,
        DEFAULT_CIPHERSUITE,
        &join_config(),
        None,
    )
    .expect("carol rejoins");
    let mut alice_group = group(&world.alice.provider, &world.group_id, []).expect("alice group");
    process_operation_message(&mut alice_group, &world.alice.provider, &rejoin.commit)
        .expect("alice applies rejoin");
    let rejoin = world.commit(rejoin.commit, world.alice.epoch(&world.group_id));

    let result = world.bob_processes(vec![leave, rejoin]);

    assert!(result.members_to_remove.is_empty());
}

/// carol asks to be re-added, then leaves: only the removal is reported, or
/// a caller would commit both, remove then re-add.
#[test]
fn readd_then_leave_in_same_batch_is_not_reported() {
    let world = World::new("readd-then-leave");
    let add = world.add_carol();
    world.bob_processes(vec![add]);
    let epoch = world.bob.epoch(&world.group_id) + 1;
    let readd = world.custom(CAROL, CustomProposalType::ReAdd, epoch);
    let leave = world.custom(CAROL, CustomProposalType::Remove, epoch);

    let result = world.bob_processes(vec![readd, leave]);

    assert_eq!(removed_jids(&result), vec![Some("carol")]);
    assert!(result.members_to_readd.is_empty());
}

/// Membership is per user: carol leaves from one device and joins again from
/// another, so she is back in and must not be reported for removal.
#[test]
fn leave_then_other_device_joins_in_same_batch_is_not_reported() {
    let world = World::new("leave-then-other-device-joins");
    let add = world.add_carol();
    world.bob_processes(vec![add]);
    let leave = world.carol_leaves();

    let carol_d2 = Member::new("leave-then-other-device-joins", "carol-d2");
    let info = {
        let alice_group = group(&world.alice.provider, &world.group_id, []).expect("alice group");
        let signer = group_signer(&alice_group, &world.alice.provider).expect("signer");
        export_group_info(&alice_group, &world.alice.provider, &signer).expect("group info")
    };
    let join = join_by_external_commit(
        &carol_d2.provider,
        CAROL_D2,
        &info,
        DEFAULT_CIPHERSUITE,
        &join_config(),
        None,
    )
    .expect("carol d2 joins");
    let mut alice_group = group(&world.alice.provider, &world.group_id, []).expect("alice group");
    process_operation_message(&mut alice_group, &world.alice.provider, &join.commit)
        .expect("alice applies join");
    let join = MlsMessage {
        sender: fingerprint(CAROL_D2).to_owned(),
        ..world.commit(join.commit, world.alice.epoch(&world.group_id))
    };

    let result = world.bob_processes(vec![leave, join]);
    cleanup_db(&carol_d2.db);

    assert!(result.members_to_remove.is_empty());
}

/// Membership is per user: a leave from one device voids the re-add request
/// of every device of that user.
#[test]
fn readd_then_other_device_leaves_in_same_batch_is_not_reported() {
    let world = World::new("readd-then-other-device-leaves");
    let add = world.add_carol();
    world.bob_processes(vec![add]);
    let readd = world.custom(
        CAROL_D2,
        CustomProposalType::ReAdd,
        world.bob.epoch(&world.group_id) + 1,
    );
    let leave = world.carol_leaves();

    let result = world.bob_processes(vec![readd, leave]);

    assert_eq!(removed_jids(&result), vec![Some("carol")]);
    assert!(result.members_to_readd.is_empty());
}

/// carol leaves, then alice adds her back before anyone removed her leaf. The
/// add replaces her leaf with one of the same identity (remove + add in one
/// commit), so carol is back in and must not be reported for removal.
#[test]
fn leave_then_added_back_in_same_batch_is_not_reported() {
    for mls_leave in [true, false] {
        let world = World::new(if mls_leave {
            "leave-mls-then-added-back"
        } else {
            "leave-custom-then-added-back"
        });
        let add = world.add_carol();
        world.bob_processes(vec![add]);

        let leave = if mls_leave {
            world.carol_leaves()
        } else {
            world.custom(
                CAROL,
                CustomProposalType::Remove,
                world.bob.epoch(&world.group_id) + 1,
            )
        };
        let mut carol_group =
            group(&world.carol.provider, &world.group_id, []).expect("carol group");
        delete_group(&mut carol_group, &world.carol.provider).expect("carol drops group");

        let add_back = world.add_carol();
        let result = world.bob_processes(vec![leave, add_back]);

        assert!(
            result.members_to_remove.is_empty(),
            "mls_leave={mls_leave}: {:?}",
            result.members_to_remove
        );
    }
}

/// A re-add is sent as a plain add, so after "carol asks to be re-added, then
/// leaves", an add of carol may be someone re-adding her from the stale
/// request. Bob cannot tell it from a real invite, and keeps the removal: a
/// user who left must not stay in, while a user who was really invited back is
/// still a member of the conversation and can join again by external commit.
#[test]
fn readd_request_leave_then_add_in_same_batch_is_reported() {
    let world = World::new("readd-leave-add");
    let add = world.add_carol();
    world.bob_processes(vec![add]);
    let epoch = world.bob.epoch(&world.group_id) + 1;
    let readd = world.custom(CAROL, CustomProposalType::ReAdd, epoch);
    let leave = world.custom(CAROL, CustomProposalType::Remove, epoch);
    let mut carol_group = group(&world.carol.provider, &world.group_id, []).expect("carol group");
    delete_group(&mut carol_group, &world.carol.provider).expect("carol drops group");
    let add_back = world.add_carol();

    let result = world.bob_processes(vec![readd, leave, add_back]);

    assert_eq!(removed_jids(&result), vec![Some("carol")]);
}
