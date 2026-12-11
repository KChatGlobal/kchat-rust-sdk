use std::{
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use kchat_mls::{
    AllMessagesOfGroupArgs, CreateCustomProposalArgs, CustomProposalType, GroupPendingOperation,
    MessageType, MlsMessage, ProcessAllMessagesArgs, create_custom_proposal,
    get_group_pending_operation, insert_or_update_group_status, open_group_status_connection,
    process_all_messages,
};
use openmls::group::{MlsGroupCreateConfig, MlsGroupJoinConfig};
use uq_openmls::{
    core::{
        DEFAULT_CIPHERSUITE, add_members, create_group, generate_key_package, group, group_context,
        group_signer, merge_pending_commit, process_welcome, update_leaf_node,
    },
    provider::SqliteProvider,
};

// Member ids use the client format `jid/<resource>-<fingerprint>`; the server
// sends only the fingerprint as a message's sender.
const SENDER_ID: &str = "alice/Android-d1-5b2e9c4a-7f13-4d8e-a6b0-1c9f3e2d8a71";
const RECEIVER_ID: &str = "bob/Android-d1-c84f1a3d-2e6b-4f9c-b7d5-0a3e6c1f9b42";
const CAROL_ID: &str = "carol/Android-d1-1e7a4b9c-3d52-4c8f-9e06-b2f5a7d3c194";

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

fn create_group_config(max_past_epochs: usize) -> MlsGroupCreateConfig {
    MlsGroupCreateConfig::builder()
        .ciphersuite(DEFAULT_CIPHERSUITE)
        .use_ratchet_tree_extension(true)
        .max_past_epochs(max_past_epochs)
        .build()
}

fn create_join_config(max_past_epochs: usize) -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .use_ratchet_tree_extension(true)
        .max_past_epochs(max_past_epochs)
        .build()
}

fn bootstrap_group(
    sender_provider: &SqliteProvider,
    receiver_provider: &SqliteProvider,
    group_id: &str,
    max_past_epochs: usize,
) {
    create_group(
        sender_provider,
        SENDER_ID,
        group_id,
        DEFAULT_CIPHERSUITE,
        &create_group_config(max_past_epochs),
        None,
    )
    .expect("should create sender group");

    let receiver_key_package = generate_key_package(
        RECEIVER_ID,
        receiver_provider,
        DEFAULT_CIPHERSUITE,
        false,
        None,
    )
    .expect("should generate receiver key package");

    let mut sender_group = group(sender_provider, group_id, []).expect("should load sender group");
    let sender_signer =
        group_signer(&sender_group, sender_provider).expect("should get sender signer");
    let add_result = add_members(
        &mut sender_group,
        sender_provider,
        &sender_signer,
        &[receiver_key_package],
    )
    .expect("should add receiver");
    merge_pending_commit(&mut sender_group, sender_provider)
        .expect("should merge pending commit on sender");

    let _ = process_welcome(
        receiver_provider,
        &add_result.welcome,
        &create_join_config(max_past_epochs),
    )
    .expect("receiver should process welcome");
}

fn build_commit_messages(
    sender_provider: &SqliteProvider,
    group_id: &str,
    count: usize,
) -> Vec<MlsMessage> {
    let mut sender_group = group(sender_provider, group_id, []).expect("should load sender group");
    let sender_signer =
        group_signer(&sender_group, sender_provider).expect("should get sender signer");

    let mut messages = Vec::with_capacity(count);
    for _ in 0..count {
        let update_result = update_leaf_node(&mut sender_group, sender_provider, &sender_signer)
            .expect("should update leaf node");
        merge_pending_commit(&mut sender_group, sender_provider)
            .expect("should merge pending commit");

        messages.push(MlsMessage {
            blob: update_result.commit,
            epoch: update_result.current_epoch,
            sender: fingerprint(SENDER_ID).to_owned(),
            message_type: MessageType::Commit,
        });
    }

    messages
}

#[test]
fn test_process_all_messages_commits_success() {
    let sender_db = temp_db_path("kchat-mls-process-all-messages-sender-success");
    let receiver_db = temp_db_path("kchat-mls-process-all-messages-receiver-success");
    let status_db = temp_db_path("kchat-mls-process-all-messages-status-success");
    let sender_db_str = sender_db.to_string_lossy().into_owned();
    let receiver_db_str = receiver_db.to_string_lossy().into_owned();
    let status_db_str = status_db.to_string_lossy().into_owned();
    let max_past_epochs = 32;
    let group_id = "group_process_all_messages_success";

    let sender_provider =
        SqliteProvider::new(&sender_db_str, &None).expect("should create sender provider");
    let receiver_provider =
        SqliteProvider::new(&receiver_db_str, &None).expect("should create receiver provider");
    let group_status_conn = open_group_status_connection(&status_db_str, &None)
        .expect("should open group status connection");

    bootstrap_group(
        &sender_provider,
        &receiver_provider,
        group_id,
        max_past_epochs,
    );
    let commits = build_commit_messages(&sender_provider, group_id, 3);

    let before_context =
        group_context(&receiver_provider, group_id).expect("should get receiver context");
    let before_epoch = before_context.epoch().as_u64() as i64;
    let before_tree_hash = before_context.tree_hash().to_vec();

    let args = ProcessAllMessagesArgs {
        group_messages: vec![AllMessagesOfGroupArgs {
            group_id: group_id.to_owned(),
            messages: commits,
            current_epoch: before_epoch,
            current_tree_hash: before_tree_hash.clone(),
            pending_epoch: before_epoch,
            pending_tree_hash: before_tree_hash,
        }],
    };

    let result = process_all_messages(
        &group_status_conn,
        &receiver_provider,
        args,
        &create_join_config(max_past_epochs),
        None,
    )
    .expect("process_all_messages should succeed");

    let after_context =
        group_context(&receiver_provider, group_id).expect("should get receiver context");
    let after_epoch = after_context.epoch().as_u64() as i64;

    assert_eq!(
        result.group_results.len(),
        1,
        "should have one group result"
    );
    assert!(
        result.group_results[0].error.is_none(),
        "group result should not contain error"
    );
    assert!(
        result.deleted_groups.is_empty(),
        "no group should be deleted in success case"
    );
    assert_eq!(
        after_epoch,
        before_epoch + 3,
        "receiver epoch should advance by number of commits"
    );

    drop(group_status_conn);
    drop(receiver_provider);
    drop(sender_provider);
    cleanup_db(&status_db);
    cleanup_db(&receiver_db);
    cleanup_db(&sender_db);
}

#[test]
fn test_process_all_messages_invalid_commit_keeps_prior_progress() {
    let sender_db = temp_db_path("kchat-mls-process-all-messages-sender-error");
    let receiver_db = temp_db_path("kchat-mls-process-all-messages-receiver-error");
    let status_db = temp_db_path("kchat-mls-process-all-messages-status-error");
    let sender_db_str = sender_db.to_string_lossy().into_owned();
    let receiver_db_str = receiver_db.to_string_lossy().into_owned();
    let status_db_str = status_db.to_string_lossy().into_owned();
    let max_past_epochs = 32;
    let group_id = "group_process_all_messages_error";

    let sender_provider =
        SqliteProvider::new(&sender_db_str, &None).expect("should create sender provider");
    let receiver_provider =
        SqliteProvider::new(&receiver_db_str, &None).expect("should create receiver provider");
    let group_status_conn = open_group_status_connection(&status_db_str, &None)
        .expect("should open group status connection");

    bootstrap_group(
        &sender_provider,
        &receiver_provider,
        group_id,
        max_past_epochs,
    );
    let mut commits = build_commit_messages(&sender_provider, group_id, 3);
    assert_eq!(
        commits.len(),
        3,
        "should have exactly three commit messages"
    );
    commits[1].blob[0] ^= 0xFF;

    let before_context =
        group_context(&receiver_provider, group_id).expect("should get receiver context");
    let before_epoch = before_context.epoch().as_u64() as i64;
    let before_tree_hash = before_context.tree_hash().to_vec();

    let args = ProcessAllMessagesArgs {
        group_messages: vec![AllMessagesOfGroupArgs {
            group_id: group_id.to_owned(),
            messages: commits,
            current_epoch: before_epoch,
            current_tree_hash: before_tree_hash.clone(),
            pending_epoch: before_epoch,
            pending_tree_hash: before_tree_hash,
        }],
    };

    let result = process_all_messages(
        &group_status_conn,
        &receiver_provider,
        args,
        &create_join_config(max_past_epochs),
        None,
    )
    .expect("process_all_messages should return result even when a group has error");

    let after_context =
        group_context(&receiver_provider, group_id).expect("should get receiver context");
    let after_epoch = after_context.epoch().as_u64() as i64;

    assert_eq!(
        result.group_results.len(),
        1,
        "should have one group result"
    );
    assert!(
        result.group_results[0].error.is_none(),
        "non-storage commit processing errors should not set group error"
    );
    assert_eq!(
        after_epoch,
        before_epoch + 1,
        "only the first valid commit should be applied when later commits cannot be processed"
    );

    drop(group_status_conn);
    drop(receiver_provider);
    drop(sender_provider);
    cleanup_db(&status_db);
    cleanup_db(&receiver_db);
    cleanup_db(&sender_db);
}

#[test]
fn test_process_all_messages_non_fatal_commit_error_keeps_processing() {
    let sender_db = temp_db_path("kchat-mls-process-all-messages-sender-non-fatal");
    let receiver_db = temp_db_path("kchat-mls-process-all-messages-receiver-non-fatal");
    let status_db = temp_db_path("kchat-mls-process-all-messages-status-non-fatal");
    let sender_db_str = sender_db.to_string_lossy().into_owned();
    let receiver_db_str = receiver_db.to_string_lossy().into_owned();
    let status_db_str = status_db.to_string_lossy().into_owned();
    let max_past_epochs = 32;
    let group_id = "group_process_all_messages_non_fatal";

    let sender_provider =
        SqliteProvider::new(&sender_db_str, &None).expect("should create sender provider");
    let receiver_provider =
        SqliteProvider::new(&receiver_db_str, &None).expect("should create receiver provider");
    let group_status_conn = open_group_status_connection(&status_db_str, &None)
        .expect("should open group status connection");

    bootstrap_group(
        &sender_provider,
        &receiver_provider,
        group_id,
        max_past_epochs,
    );

    let commits = build_commit_messages(&sender_provider, group_id, 2);
    assert_eq!(commits.len(), 2, "should have exactly two commit messages");

    let before_context =
        group_context(&receiver_provider, group_id).expect("should get receiver context");
    let before_epoch = before_context.epoch().as_u64() as i64;
    let before_tree_hash = before_context.tree_hash().to_vec();

    let args = ProcessAllMessagesArgs {
        group_messages: vec![AllMessagesOfGroupArgs {
            group_id: group_id.to_owned(),
            messages: vec![commits[0].clone(), commits[0].clone(), commits[1].clone()],
            current_epoch: before_epoch,
            current_tree_hash: before_tree_hash.clone(),
            pending_epoch: before_epoch,
            pending_tree_hash: before_tree_hash,
        }],
    };

    let result = process_all_messages(
        &group_status_conn,
        &receiver_provider,
        args,
        &create_join_config(max_past_epochs),
        None,
    )
    .expect("process_all_messages should succeed with non-fatal commit error");

    let after_context =
        group_context(&receiver_provider, group_id).expect("should get receiver context");
    let after_epoch = after_context.epoch().as_u64() as i64;

    assert_eq!(
        result.group_results.len(),
        1,
        "should have one group result"
    );
    assert!(
        result.group_results[0].error.is_none(),
        "non-fatal processing error should not set group error"
    );
    assert_eq!(
        after_epoch,
        before_epoch + 2,
        "receiver epoch should still advance past the duplicate commit error"
    );

    drop(group_status_conn);
    drop(receiver_provider);
    drop(sender_provider);
    cleanup_db(&status_db);
    cleanup_db(&receiver_db);
    cleanup_db(&sender_db);
}

#[test]
fn test_process_all_messages_empty_message_batch() {
    let sender_db = temp_db_path("kchat-mls-process-all-messages-sender-empty");
    let receiver_db = temp_db_path("kchat-mls-process-all-messages-receiver-empty");
    let status_db = temp_db_path("kchat-mls-process-all-messages-status-empty");
    let sender_db_str = sender_db.to_string_lossy().into_owned();
    let receiver_db_str = receiver_db.to_string_lossy().into_owned();
    let status_db_str = status_db.to_string_lossy().into_owned();
    let max_past_epochs = 32;
    let group_id = "group_process_all_messages_empty";

    let sender_provider =
        SqliteProvider::new(&sender_db_str, &None).expect("should create sender provider");
    let receiver_provider =
        SqliteProvider::new(&receiver_db_str, &None).expect("should create receiver provider");
    let group_status_conn = open_group_status_connection(&status_db_str, &None)
        .expect("should open group status connection");

    bootstrap_group(
        &sender_provider,
        &receiver_provider,
        group_id,
        max_past_epochs,
    );

    let before_context =
        group_context(&receiver_provider, group_id).expect("should get receiver context");
    let before_epoch = before_context.epoch().as_u64() as i64;
    let before_tree_hash = before_context.tree_hash().to_vec();

    let args = ProcessAllMessagesArgs {
        group_messages: vec![AllMessagesOfGroupArgs {
            group_id: group_id.to_owned(),
            messages: Vec::new(),
            current_epoch: before_epoch,
            current_tree_hash: before_tree_hash.clone(),
            pending_epoch: before_epoch,
            pending_tree_hash: before_tree_hash,
        }],
    };

    let result = process_all_messages(
        &group_status_conn,
        &receiver_provider,
        args,
        &create_join_config(max_past_epochs),
        None,
    )
    .expect("process_all_messages should succeed with empty message batch");

    let after_context =
        group_context(&receiver_provider, group_id).expect("should get receiver context");
    let after_epoch = after_context.epoch().as_u64() as i64;

    assert_eq!(
        result.group_results.len(),
        1,
        "should have one group result"
    );
    assert!(
        result.group_results[0].error.is_none(),
        "empty batch should not create error"
    );
    assert_eq!(
        after_epoch, before_epoch,
        "receiver epoch should not change for empty batch"
    );

    drop(group_status_conn);
    drop(receiver_provider);
    drop(sender_provider);
    cleanup_db(&status_db);
    cleanup_db(&receiver_db);
    cleanup_db(&sender_db);
}

struct PendingCommitFixture {
    sender_db: PathBuf,
    receiver_db: PathBuf,
    status_db: PathBuf,
    receiver_provider: SqliteProvider,
    group_status_conn: kchat_mls::GroupStatusConnection,
    sender_provider: SqliteProvider,
}

impl PendingCommitFixture {
    fn new(prefix: &str, group_id: &str) -> Self {
        let sender_db = temp_db_path(&format!("{prefix}-sender"));
        let receiver_db = temp_db_path(&format!("{prefix}-receiver"));
        let status_db = temp_db_path(&format!("{prefix}-status"));
        let sender_provider =
            SqliteProvider::new(&sender_db.to_string_lossy(), &None).expect("sender provider");
        let receiver_provider =
            SqliteProvider::new(&receiver_db.to_string_lossy(), &None).expect("receiver provider");
        let group_status_conn = open_group_status_connection(&status_db.to_string_lossy(), &None)
            .expect("group status connection");
        bootstrap_group(&sender_provider, &receiver_provider, group_id, 32);

        Self {
            sender_db,
            receiver_db,
            status_db,
            receiver_provider,
            group_status_conn,
            sender_provider,
        }
    }

    fn epoch(&self, group_id: &str) -> u64 {
        group_context(&self.receiver_provider, group_id)
            .expect("receiver context")
            .epoch()
            .as_u64()
    }

    /// Creates an own update commit on the receiver without merging it.
    fn create_pending_update(&self, group_id: &str) {
        let mut receiver_group =
            group(&self.receiver_provider, group_id, []).expect("receiver group");
        let signer = group_signer(&receiver_group, &self.receiver_provider).expect("signer");
        update_leaf_node(&mut receiver_group, &self.receiver_provider, &signer)
            .expect("pending update commit");
        insert_or_update_group_status(
            &self.group_status_conn,
            group_id,
            GroupPendingOperation::UpdateTree,
        )
        .expect("set pending status");
    }

    fn has_pending_commit(&self, group_id: &str) -> bool {
        group(&self.receiver_provider, group_id, [])
            .expect("receiver group")
            .pending_commit()
            .is_some()
    }

    fn pending_operation(&self, group_id: &str) -> GroupPendingOperation {
        get_group_pending_operation(&self.group_status_conn, group_id)
            .expect("pending status")
            .into()
    }

    fn process_empty(
        &self,
        group_id: &str,
        server_epoch: i64,
    ) -> kchat_mls::ProcessAllMessagesResult {
        process_all_messages(
            &self.group_status_conn,
            &self.receiver_provider,
            ProcessAllMessagesArgs {
                group_messages: vec![AllMessagesOfGroupArgs {
                    group_id: group_id.to_owned(),
                    messages: Vec::new(),
                    current_epoch: server_epoch,
                    current_tree_hash: Vec::new(),
                    pending_epoch: server_epoch,
                    pending_tree_hash: Vec::new(),
                }],
            },
            &create_join_config(32),
            None,
        )
        .expect("process_all_messages")
    }
}

impl Drop for PendingCommitFixture {
    fn drop(&mut self) {
        cleanup_db(&self.status_db);
        cleanup_db(&self.receiver_db);
        cleanup_db(&self.sender_db);
    }
}

#[test]
fn test_empty_batch_still_resolves_pending_update_commit() {
    let group_id = "group_pending_update_server_same";
    let fixture = PendingCommitFixture::new("kchat-mls-pending-update-same", group_id);
    let epoch = fixture.epoch(group_id);
    fixture.create_pending_update(group_id);

    let result = fixture.process_empty(group_id, epoch as i64);

    assert_eq!(result.group_results.len(), 1);
    assert!(!fixture.has_pending_commit(group_id));
    assert_eq!(fixture.epoch(group_id), epoch);
    assert_eq!(
        fixture.pending_operation(group_id),
        GroupPendingOperation::None
    );
}

#[test]
fn test_empty_batch_still_resolves_pending_created_group() {
    let group_id = "group_pending_create_server_same";
    let fixture = PendingCommitFixture::new("kchat-mls-pending-create-same", group_id);
    let epoch = fixture.epoch(group_id);
    insert_or_update_group_status(
        &fixture.group_status_conn,
        group_id,
        GroupPendingOperation::CreateGroup,
    )
    .expect("set pending status");

    let result = fixture.process_empty(group_id, epoch as i64);

    assert_eq!(result.deleted_groups, vec![group_id.to_owned()]);
    assert!(group_context(&fixture.receiver_provider, group_id).is_err());
}

#[test]
fn test_load_group_error_is_reported_in_group_result() {
    let group_id = "group_load_error_reported";
    let fixture = PendingCommitFixture::new("kchat-mls-load-error-reported", group_id);
    let commits = build_commit_messages(&fixture.sender_provider, group_id, 1);
    let epoch = fixture.epoch(group_id) as i64;

    let raw = rusqlite::Connection::open(&fixture.receiver_db).expect("raw receiver connection");
    let removed = raw
        .execute("DELETE FROM openmls_group_epoch_message_secrets", [])
        .expect("remove epoch message secrets");
    assert!(removed > 0, "fixture should store epoch message secrets");
    drop(raw);

    let result = process_all_messages(
        &fixture.group_status_conn,
        &fixture.receiver_provider,
        ProcessAllMessagesArgs {
            group_messages: vec![AllMessagesOfGroupArgs {
                group_id: group_id.to_owned(),
                messages: commits,
                current_epoch: epoch,
                current_tree_hash: Vec::new(),
                pending_epoch: epoch,
                pending_tree_hash: Vec::new(),
            }],
        },
        &create_join_config(32),
        None,
    )
    .expect("process_all_messages");

    assert_eq!(result.group_results.len(), 1);
    let error = result.group_results[0]
        .error
        .as_ref()
        .expect("load failure must be reported");
    assert!(error.error_message.contains("load group error"));
    assert!(result.deleted_groups.is_empty());
}

#[test]
fn test_welcome_recovers_group_that_cannot_load() {
    let group_id = "group_load_error_welcome";
    let fixture = PendingCommitFixture::new("kchat-mls-load-error-welcome", group_id);

    let key_package = generate_key_package(
        RECEIVER_ID,
        &fixture.receiver_provider,
        DEFAULT_CIPHERSUITE,
        false,
        None,
    )
    .expect("receiver key package");
    let mut sender_group = group(&fixture.sender_provider, group_id, []).expect("sender group");
    let signer = group_signer(&sender_group, &fixture.sender_provider).expect("signer");
    let added = add_members(
        &mut sender_group,
        &fixture.sender_provider,
        &signer,
        &[key_package],
    )
    .expect("re-add receiver");
    merge_pending_commit(&mut sender_group, &fixture.sender_provider).expect("merge add");
    let welcome_epoch = sender_group.epoch().as_u64() as i64;

    let raw = rusqlite::Connection::open(&fixture.receiver_db).expect("raw receiver connection");
    raw.execute("DELETE FROM openmls_group_epoch_message_secrets", [])
        .expect("remove epoch message secrets");
    drop(raw);

    let result = process_all_messages(
        &fixture.group_status_conn,
        &fixture.receiver_provider,
        ProcessAllMessagesArgs {
            group_messages: vec![AllMessagesOfGroupArgs {
                group_id: group_id.to_owned(),
                messages: vec![MlsMessage {
                    blob: added.welcome,
                    epoch: welcome_epoch as u64,
                    sender: fingerprint(SENDER_ID).to_owned(),
                    message_type: MessageType::Welcome,
                }],
                current_epoch: welcome_epoch,
                current_tree_hash: Vec::new(),
                pending_epoch: welcome_epoch,
                pending_tree_hash: Vec::new(),
            }],
        },
        &create_join_config(32),
        None,
    )
    .expect("process_all_messages");

    assert_eq!(result.group_results.len(), 1);
    assert!(result.group_results[0].error.is_none());
    assert_eq!(fixture.epoch(group_id) as i64, welcome_epoch);
}

#[test]
fn test_failed_welcome_keeps_load_group_error() {
    let group_id = "group_load_error_bad_welcome";
    let fixture = PendingCommitFixture::new("kchat-mls-load-error-bad-welcome", group_id);
    let epoch = fixture.epoch(group_id) as i64;

    let raw = rusqlite::Connection::open(&fixture.receiver_db).expect("raw receiver connection");
    raw.execute("DELETE FROM openmls_group_epoch_message_secrets", [])
        .expect("remove epoch message secrets");
    drop(raw);

    let result = process_all_messages(
        &fixture.group_status_conn,
        &fixture.receiver_provider,
        ProcessAllMessagesArgs {
            group_messages: vec![AllMessagesOfGroupArgs {
                group_id: group_id.to_owned(),
                messages: vec![MlsMessage {
                    blob: vec![0xff],
                    epoch: epoch as u64,
                    sender: fingerprint(SENDER_ID).to_owned(),
                    message_type: MessageType::Welcome,
                }],
                current_epoch: epoch,
                current_tree_hash: Vec::new(),
                pending_epoch: epoch,
                pending_tree_hash: Vec::new(),
            }],
        },
        &create_join_config(32),
        None,
    )
    .expect("process_all_messages");

    assert_eq!(result.group_results.len(), 1);
    let error = result.group_results[0]
        .error
        .as_ref()
        .expect("load failure must be reported when the Welcome fails");
    assert!(error.error_message.contains("load group error"));
}

#[test]
fn test_load_group_error_keeps_readd_proposals() {
    let group_id = "group_load_error_readd";
    let fixture = PendingCommitFixture::new("kchat-mls-load-error-readd", group_id);
    let epoch = fixture.epoch(group_id) as i64;

    let raw = rusqlite::Connection::open(&fixture.receiver_db).expect("raw receiver connection");
    raw.execute("DELETE FROM openmls_group_epoch_message_secrets", [])
        .expect("remove epoch message secrets");
    drop(raw);

    let readd = create_custom_proposal(
        CAROL_ID,
        group_id,
        CreateCustomProposalArgs {
            mls_fingerprint: fingerprint(CAROL_ID).to_owned(),
            custom_proposal_type: CustomProposalType::ReAdd,
        },
    );
    let result = process_all_messages(
        &fixture.group_status_conn,
        &fixture.receiver_provider,
        ProcessAllMessagesArgs {
            group_messages: vec![AllMessagesOfGroupArgs {
                group_id: group_id.to_owned(),
                messages: vec![MlsMessage {
                    blob: readd,
                    epoch: epoch as u64,
                    sender: fingerprint(CAROL_ID).to_owned(),
                    message_type: MessageType::Proposal,
                }],
                current_epoch: epoch,
                current_tree_hash: Vec::new(),
                pending_epoch: epoch,
                pending_tree_hash: Vec::new(),
            }],
        },
        &create_join_config(32),
        None,
    )
    .expect("process_all_messages");

    assert_eq!(result.group_results.len(), 1);
    let group_result = &result.group_results[0];
    assert!(
        group_result
            .error
            .as_ref()
            .is_some_and(|error| error.error_message.contains("load group error"))
    );
    assert_eq!(group_result.members_to_readd.len(), 1);
}

fn process_messages(
    fixture: &PendingCommitFixture,
    group_id: &str,
    epoch: i64,
    messages: Vec<MlsMessage>,
) -> kchat_mls::ProcessAllMessagesResult {
    process_all_messages(
        &fixture.group_status_conn,
        &fixture.receiver_provider,
        ProcessAllMessagesArgs {
            group_messages: vec![AllMessagesOfGroupArgs {
                group_id: group_id.to_owned(),
                messages,
                current_epoch: epoch,
                current_tree_hash: Vec::new(),
                pending_epoch: epoch,
                pending_tree_hash: Vec::new(),
            }],
        },
        &create_join_config(32),
        None,
    )
    .expect("process_all_messages")
}

fn remove_proposal(member_id: &str, group_id: &str, epoch: u64) -> MlsMessage {
    MlsMessage {
        blob: create_custom_proposal(
            member_id,
            group_id,
            CreateCustomProposalArgs {
                mls_fingerprint: fingerprint(member_id).to_owned(),
                custom_proposal_type: CustomProposalType::Remove,
            },
        ),
        epoch,
        sender: fingerprint(member_id).to_owned(),
        message_type: MessageType::Proposal,
    }
}

#[test]
fn test_remove_proposal_for_member_added_in_same_batch() {
    let group_id = "group_remove_after_add_same_batch";
    let fixture = PendingCommitFixture::new("kchat-mls-remove-after-add", group_id);
    let before_epoch = fixture.epoch(group_id) as i64;

    // The sender adds carol; the receiver has not seen that commit yet.
    let carol_key_package = generate_key_package(
        CAROL_ID,
        &fixture.sender_provider,
        DEFAULT_CIPHERSUITE,
        false,
        None,
    )
    .expect("carol key package");
    let mut sender_group = group(&fixture.sender_provider, group_id, []).expect("sender group");
    let signer = group_signer(&sender_group, &fixture.sender_provider).expect("signer");
    let add_result = add_members(
        &mut sender_group,
        &fixture.sender_provider,
        &signer,
        &[carol_key_package],
    )
    .expect("add carol");
    merge_pending_commit(&mut sender_group, &fixture.sender_provider).expect("merge add");

    let messages = vec![
        MlsMessage {
            blob: add_result.commit,
            epoch: add_result.current_epoch,
            sender: fingerprint(SENDER_ID).to_owned(),
            message_type: MessageType::Commit,
        },
        remove_proposal(CAROL_ID, group_id, add_result.current_epoch + 1),
    ];
    let result = process_messages(&fixture, group_id, before_epoch, messages);

    let group_result = &result.group_results[0];
    assert!(group_result.error.is_none());
    assert_eq!(fixture.epoch(group_id) as i64, before_epoch + 1);
    assert_eq!(group_result.members_to_remove.len(), 1);
    assert_eq!(
        group_result.members_to_remove[0].client_jid.as_deref(),
        Some("carol")
    );
}

#[test]
fn test_remove_proposal_for_non_member_is_ignored() {
    let group_id = "group_remove_non_member";
    let fixture = PendingCommitFixture::new("kchat-mls-remove-non-member", group_id);
    let epoch = fixture.epoch(group_id);

    let result = process_messages(
        &fixture,
        group_id,
        epoch as i64,
        vec![remove_proposal(CAROL_ID, group_id, epoch + 1)],
    );

    let group_result = &result.group_results[0];
    assert!(group_result.error.is_none());
    assert!(group_result.members_to_remove.is_empty());
}
