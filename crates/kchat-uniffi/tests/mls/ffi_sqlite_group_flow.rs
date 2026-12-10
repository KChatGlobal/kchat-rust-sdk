use std::{
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

use kchat_mobile_sdk_rs::{
    mls::error::Error,
    mls::{
        AddMembersResult, MlsCiphersuite, ProcessMessagesCallback, RemoveMembersResult,
        UpdateLeafNodeResult, UqMls,
    },
};

static TEST_COUNTER: AtomicUsize = AtomicUsize::new(0);

const MAX_PAST_EPOCHS: u16 = 10;
const DECRYPTED_MESSAGE_TTL_HOURS: u64 = 48;
const OUT_OF_ORDER_TOLERANCE: u32 = 5;
const MAXIMUM_FORWARD_DISTANCE: u32 = 10;

#[derive(Clone)]
struct TestClientConfig {
    client_id: String,
    storage_path: String,
    group_storage_path: String,
    decrypted_message_ttl_hours: u64,
}

struct TestClient {
    config: TestClientConfig,
    api: UqMls,
}

#[derive(Default)]
struct RecordingProcessMessagesCallback {
    logs: Mutex<Vec<String>>,
}

impl ProcessMessagesCallback for RecordingProcessMessagesCallback {
    fn on_trigger(&self, log: String) {
        self.logs
            .lock()
            .expect("log mutex should not poison")
            .push(log);
    }
}

impl TestClient {
    fn new(test_name: &str, client_id: &str) -> Self {
        let unique = unique_name(test_name, client_id);
        let config = TestClientConfig {
            client_id: client_id.to_owned(),
            storage_path: db_path(&format!("{unique}-mls")),
            group_storage_path: db_path(&format!("{unique}-group-status")),
            decrypted_message_ttl_hours: DECRYPTED_MESSAGE_TTL_HOURS,
        };

        let api = UqMls::new(
            config.client_id.clone(),
            config.storage_path.clone(),
            config.group_storage_path.clone(),
            MAX_PAST_EPOCHS,
            config.decrypted_message_ttl_hours,
            None,
            OUT_OF_ORDER_TOLERANCE,
            MAXIMUM_FORWARD_DISTANCE,
            None,
        )
        .expect("should create sqlite-backed UqMls");

        Self { config, api }
    }

    fn reopen(&self) -> Self {
        let api = UqMls::new(
            self.config.client_id.clone(),
            self.config.storage_path.clone(),
            self.config.group_storage_path.clone(),
            MAX_PAST_EPOCHS,
            self.config.decrypted_message_ttl_hours,
            None,
            OUT_OF_ORDER_TOLERANCE,
            MAXIMUM_FORWARD_DISTANCE,
            None,
        )
        .expect("should reopen sqlite-backed UqMls");

        Self {
            config: self.config.clone(),
            api,
        }
    }
}

fn unique_name(test_name: &str, suffix: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before unix epoch")
        .as_nanos();
    let counter = TEST_COUNTER.fetch_add(1, Ordering::SeqCst);
    format!(
        "{test_name}-{suffix}-{}-{nanos}-{counter}",
        std::process::id()
    )
}

fn db_path(name: &str) -> String {
    let path: PathBuf = std::env::temp_dir().join(format!("{name}.sqlite"));
    path.to_string_lossy().into_owned()
}

fn sorted_members(client: &TestClient, group_id: &str) -> Vec<String> {
    let mut members = client
        .api
        .members(group_id)
        .expect("should load members from sqlite-backed FFI surface");
    members.sort();
    members
}

fn assert_group_sync(
    left: &TestClient,
    right: &TestClient,
    group_id: &str,
    expected_members: &[&str],
) {
    let left_epoch = left
        .api
        .group_epoch(group_id)
        .expect("left group_epoch should succeed");
    let right_epoch = right
        .api
        .group_epoch(group_id)
        .expect("right group_epoch should succeed");

    assert_eq!(left_epoch.err, None, "left group should be loadable");
    assert_eq!(right_epoch.err, None, "right group should be loadable");
    assert_eq!(left_epoch.epoch, right_epoch.epoch, "epochs must match");
    assert_eq!(
        left_epoch.tree_hash, right_epoch.tree_hash,
        "tree_hash must match for synchronized groups"
    );

    let mut expected_members = expected_members
        .iter()
        .map(|member| member.to_string())
        .collect::<Vec<_>>();
    expected_members.sort();

    assert_eq!(sorted_members(left, group_id), expected_members);
    assert_eq!(sorted_members(right, group_id), expected_members);
}

fn generate_one_key_package(client: &TestClient) -> Vec<u8> {
    client
        .api
        .generate_key_packages(1, false, None)
        .expect("should generate one key package")
        .key_packages
        .into_iter()
        .next()
        .expect("should return one key package")
}

fn create_two_member_group(
    test_name: &str,
    group_id: &str,
) -> (TestClient, TestClient, AddMembersResult) {
    let alice = TestClient::new(test_name, "alice");
    let bob = TestClient::new(test_name, "bob");

    let bob_key_package = generate_one_key_package(&bob);

    alice
        .api
        .create_group(group_id, None)
        .expect("alice should create group");

    let add_members_result = alice
        .api
        .add_members(group_id, &[bob_key_package])
        .expect("alice should add bob");

    alice
        .api
        .merge_pending_commit(group_id)
        .expect("alice should merge pending commit");

    bob.api
        .process_welcome(&add_members_result.welcome)
        .expect("bob should process welcome");

    assert_group_sync(&alice, &bob, group_id, &["alice", "bob"]);

    (alice, bob, add_members_result)
}

fn create_three_member_group(
    test_name: &str,
    group_id: &str,
) -> (TestClient, TestClient, TestClient, AddMembersResult) {
    let (alice, bob, _) = create_two_member_group(test_name, group_id);
    let charlie = TestClient::new(test_name, "charlie");
    let charlie_key_package = generate_one_key_package(&charlie);

    let add_members_result = alice
        .api
        .add_members(group_id, &[charlie_key_package])
        .expect("alice should add charlie");

    alice
        .api
        .merge_pending_commit(group_id)
        .expect("alice should merge pending commit for charlie");
    bob.api
        .process_operation_message(group_id, &add_members_result.commit)
        .expect("bob should process add-charlie commit");
    charlie
        .api
        .process_welcome(&add_members_result.welcome)
        .expect("charlie should process welcome");

    assert_group_sync(&alice, &bob, group_id, &["alice", "bob", "charlie"]);
    assert_group_sync(&alice, &charlie, group_id, &["alice", "bob", "charlie"]);

    (alice, bob, charlie, add_members_result)
}

#[test]
fn create_group_and_add_member_round_trip() {
    let group_id = "group-create-add";
    let (alice, bob, _) =
        create_two_member_group("create_group_and_add_member_round_trip", group_id);

    let alice_reopened = alice.reopen();
    let bob_reopened = bob.reopen();

    assert_group_sync(&alice_reopened, &bob_reopened, group_id, &["alice", "bob"]);
}

#[test]
fn commit_processed_by_other_member_keeps_state_consistent() {
    let group_id = "group-process-commit";
    let (alice, bob, charlie, _) = create_three_member_group(
        "commit_processed_by_other_member_keeps_state_consistent",
        group_id,
    );

    assert_group_sync(&alice, &bob, group_id, &["alice", "bob", "charlie"]);
    assert_group_sync(&alice, &charlie, group_id, &["alice", "bob", "charlie"]);
}

#[test]
fn remove_member_round_trip() {
    let group_id = "group-remove-member";
    let (alice, bob, _charlie, _) = create_three_member_group("remove_member_round_trip", group_id);

    let RemoveMembersResult { commit, .. } = alice
        .api
        .remove_members(group_id, &[String::from("charlie")])
        .expect("alice should remove charlie");

    alice
        .api
        .merge_pending_commit(group_id)
        .expect("alice should merge remove-members commit");
    bob.api
        .process_operation_message(group_id, &commit)
        .expect("bob should process remove-members commit");

    assert_group_sync(&alice, &bob, group_id, &["alice", "bob"]);
}

#[test]
fn update_leaf_node_round_trip() {
    let group_id = "group-update-leaf";
    let (alice, bob, _) = create_two_member_group("update_leaf_node_round_trip", group_id);

    let UpdateLeafNodeResult { commit, .. } = alice
        .api
        .update_leaf_node(group_id)
        .expect("alice should update leaf node");

    alice
        .api
        .merge_pending_commit(group_id)
        .expect("alice should merge update-leaf commit");
    bob.api
        .process_operation_message(group_id, &commit)
        .expect("bob should process update-leaf commit");

    assert_group_sync(&alice, &bob, group_id, &["alice", "bob"]);
}

#[test]
fn failed_operation_does_not_break_follow_up_valid_flow() {
    let group_id = "group-failed-then-valid";
    let (alice, bob, _) = create_two_member_group(
        "failed_operation_does_not_break_follow_up_valid_flow",
        group_id,
    );

    // Adding a key package with the committer's own identity must still fail: a
    // client cannot replace its own leaf in its own commit.
    let other_alice = TestClient::new(
        "failed_operation_does_not_break_follow_up_valid_flow",
        "alice",
    );
    let own_identity_key_package = generate_one_key_package(&other_alice);
    let duplicate_add_error = match alice.api.add_members(group_id, &[own_identity_key_package]) {
        Ok(_) => panic!("adding alice's own identity should fail"),
        Err(err) => err,
    };
    assert!(
        duplicate_add_error
            .to_string()
            .contains("Some members already existed in group"),
        "unexpected duplicate-add error: {duplicate_add_error}"
    );

    let charlie = TestClient::new(
        "failed_operation_does_not_break_follow_up_valid_flow",
        "charlie",
    );
    let charlie_key_package = generate_one_key_package(&charlie);

    let add_charlie_result = alice
        .api
        .add_members(group_id, &[charlie_key_package])
        .expect("subsequent valid add should succeed");

    alice
        .api
        .merge_pending_commit(group_id)
        .expect("alice should merge add-charlie commit");
    bob.api
        .process_operation_message(group_id, &add_charlie_result.commit)
        .expect("bob should process add-charlie commit");
    charlie
        .api
        .process_welcome(&add_charlie_result.welcome)
        .expect("charlie should process welcome");

    assert_group_sync(&alice, &bob, group_id, &["alice", "bob", "charlie"]);
    assert_group_sync(&alice, &charlie, group_id, &["alice", "bob", "charlie"]);
}

#[test]
fn wrong_message_processor_does_not_consume_the_sender_ratchet() {
    let group_id = "group-message-processor-rollback";
    let (alice, bob, _) = create_two_member_group(
        "wrong_message_processor_does_not_consume_the_sender_ratchet",
        group_id,
    );

    let application_message = alice
        .api
        .encrypt_message(group_id, b"application", None)
        .expect("alice should encrypt an application message");

    assert!(
        bob.api
            .process_proposal_message(group_id, &application_message)
            .is_err(),
        "an application message must be rejected by the proposal processor"
    );
    let decrypted = bob
        .api
        .process_application_message(group_id, &application_message)
        .expect("the rejected application message must remain processable");
    assert_eq!(decrypted.message, b"application");

    let proposal_message = alice
        .api
        .leave_group(group_id)
        .expect("alice should create a leave proposal")
        .proposal;

    assert!(
        bob.api
            .process_application_message(group_id, &proposal_message)
            .is_err(),
        "a proposal message must be rejected by the application processor"
    );
    bob.api
        .process_proposal_message(group_id, &proposal_message)
        .expect("the rejected proposal message must remain processable");
}

#[test]
fn delete_group_and_post_delete_behavior() {
    let group_id = "group-delete";
    let (alice, _bob, _) =
        create_two_member_group("delete_group_and_post_delete_behavior", group_id);

    alice
        .api
        .delete_group(group_id)
        .expect("alice should delete group");

    assert!(
        alice.api.members(group_id).is_err(),
        "deleted group should not be accessible from the current FFI object"
    );

    let deleted_epoch = alice
        .api
        .group_epoch(group_id)
        .expect("group_epoch wrapper should still return");
    assert!(
        deleted_epoch.err.is_some(),
        "deleted group should no longer be loadable from sqlite storage"
    );

    let alice_reopened = alice.reopen();
    assert!(
        alice_reopened.api.members(group_id).is_err(),
        "deleted group should remain deleted after reopening the same sqlite-backed client"
    );
    let reopened_epoch = alice_reopened
        .api
        .group_epoch(group_id)
        .expect("group_epoch wrapper should still return after reopen");
    assert!(
        reopened_epoch.err.is_some(),
        "reopened client should also observe the deleted group as missing"
    );
}

#[test]
fn constructor_rejects_zero_decrypted_message_ttl() {
    let unique = unique_name("constructor_rejects_zero_decrypted_message_ttl", "alice");
    let result = UqMls::new(
        "alice".to_owned(),
        db_path(&format!("{unique}-mls")),
        db_path(&format!("{unique}-group-status")),
        MAX_PAST_EPOCHS,
        0,
        None,
        OUT_OF_ORDER_TOLERANCE,
        MAXIMUM_FORWARD_DISTANCE,
        None,
    );

    assert!(matches!(result, Err(Error::InvalidDecryptedMessageTtl)));
}

#[test]
fn client_can_explicitly_prune_decrypted_application_messages() {
    let client = TestClient::new(
        "client_can_explicitly_prune_decrypted_application_messages",
        "alice",
    );

    client
        .api
        .prune_decrypted_application_messages()
        .expect("client-controlled prune should succeed");
}

#[test]
fn wal_backed_decrypt_recovers_after_reopen_and_rejects_message_id_reuse() {
    let group_id = "group-wal-decrypt";
    let (alice, bob, _) = create_two_member_group(
        "wal_backed_decrypt_recovers_after_reopen_and_rejects_message_id_reuse",
        group_id,
    );

    let first_ciphertext = alice
        .api
        .encrypt_message(group_id, b"durable plaintext", None)
        .expect("alice should encrypt the first application message");
    let first = bob
        .api
        .process_application_message_with_wal(
            group_id,
            "server-message-42",
            &first_ciphertext,
            None,
        )
        .expect("first WAL-backed decrypt should succeed");
    assert_eq!(first.message, b"durable plaintext");

    let reopened_bob = bob.reopen();
    let recovered = reopened_bob
        .api
        .process_application_message_with_wal(
            group_id,
            "server-message-42",
            &first_ciphertext,
            None,
        )
        .expect("retry after reopen should return durable plaintext");
    assert_eq!(recovered.message, b"durable plaintext");

    let second_ciphertext = alice
        .api
        .encrypt_message(group_id, b"different plaintext", None)
        .expect("alice should encrypt a distinct application message");
    let conflict = match reopened_bob.api.process_application_message_with_wal(
        group_id,
        "server-message-42",
        &second_ciphertext,
        None,
    ) {
        Ok(_) => panic!("message ID reuse with distinct ciphertext must fail"),
        Err(error) => error,
    };
    assert!(matches!(conflict, Error::MessageIdConflict));
}

#[test]
fn wal_backed_decrypt_emits_cache_and_decrypt_logs_to_callback() {
    let group_id = "group-wal-callback";
    let (alice, bob, _) = create_two_member_group(
        "wal_backed_decrypt_emits_cache_and_decrypt_logs_to_callback",
        group_id,
    );
    let recorder = Arc::new(RecordingProcessMessagesCallback::default());
    let callback: Arc<dyn ProcessMessagesCallback> = recorder.clone();
    let ciphertext = alice
        .api
        .encrypt_message(group_id, b"callback plaintext", None)
        .expect("alice should encrypt application message");

    bob.api
        .process_application_message_with_wal(
            group_id,
            "server-message-callback",
            &ciphertext,
            Some(callback.clone()),
        )
        .expect("first WAL-backed decrypt should succeed");
    bob.api
        .process_application_message_with_wal(
            group_id,
            "server-message-callback",
            &ciphertext,
            Some(callback),
        )
        .expect("cached WAL-backed decrypt should succeed");

    let logs = recorder.logs.lock().expect("log mutex should not poison");
    assert!(logs.iter().any(|log| log.contains("cache miss")));
    assert!(logs.iter().any(|log| log.contains("decrypt success")));
    assert!(logs.iter().any(|log| log.contains("cache store success")));
    assert!(logs.iter().any(|log| log.contains("cache hit")));
}

fn new_pq_policy_client(test_name: &str, client_id: &str) -> UqMls {
    let unique = unique_name(test_name, client_id);
    UqMls::new_with_ciphersuite_policy(
        client_id.to_owned(),
        db_path(&format!("{unique}-mls")),
        db_path(&format!("{unique}-group-status")),
        MAX_PAST_EPOCHS,
        DECRYPTED_MESSAGE_TTL_HOURS,
        None,
        OUT_OF_ORDER_TOLERANCE,
        MAXIMUM_FORWARD_DISTANCE,
        MlsCiphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519,
        vec![
            MlsCiphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519,
            MlsCiphersuite::MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519,
        ],
        None,
    )
    .expect("should create UqMls with ciphersuite policy")
}

#[test]
fn xwing_group_create_add_member_and_process_welcome() {
    let test_name = "xwing_group_create_add_member_and_process_welcome";
    let xwing = MlsCiphersuite::MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519;
    let classic = MlsCiphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519;
    let alice = new_pq_policy_client(test_name, "alice");
    let bob = new_pq_policy_client(test_name, "bob");

    let bob_key_packages = bob
        .generate_key_packages_for(xwing, 2, false, None)
        .expect("bob should generate x-wing key packages");
    assert_eq!(bob_key_packages.key_packages.len(), 2);
    bob.generate_key_packages_for(xwing, 1, true, None)
        .expect("bob should generate an x-wing last-resort key package");
    bob.generate_key_packages(1, false, None)
        .expect("default key packages still work");

    let group_id = "group-xwing";
    alice
        .create_group_with_ciphersuite(group_id, xwing, None)
        .expect("alice should create x-wing group");
    assert_eq!(alice.group_ciphersuite(group_id).unwrap(), xwing);

    let add = alice
        .add_members(group_id, &[bob_key_packages.key_packages[0].clone()])
        .expect("alice should add bob from x-wing key package");
    alice
        .merge_pending_commit(group_id)
        .expect("alice should merge pending commit");
    bob.process_welcome(&add.welcome)
        .expect("bob should process x-wing welcome");
    assert_eq!(bob.group_ciphersuite(group_id).unwrap(), xwing);

    let mut members = bob.members(group_id).expect("bob should load members");
    members.sort();
    assert_eq!(members, vec!["alice".to_owned(), "bob".to_owned()]);
    assert_eq!(
        alice.group_epoch(group_id).unwrap().tree_hash,
        bob.group_epoch(group_id).unwrap().tree_hash
    );

    alice
        .create_group("group-classic", None)
        .expect("default create_group still works");
    assert_eq!(alice.group_ciphersuite("group-classic").unwrap(), classic);
}

#[test]
fn default_client_rejects_xwing() {
    let client = TestClient::new("default_client_rejects_xwing", "alice");
    let xwing = MlsCiphersuite::MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519;
    assert!(matches!(
        client.api.generate_key_packages_for(xwing, 1, false, None),
        Err(Error::UnsupportedCiphersuite(_))
    ));
    assert!(matches!(
        client
            .api
            .create_group_with_ciphersuite("group-xwing", xwing, None),
        Err(Error::UnsupportedCiphersuite(_))
    ));
}
