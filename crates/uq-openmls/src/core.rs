use std::collections::BTreeSet;

use openmls::{
    group::{
        GroupContext, GroupEpoch, GroupId, LoadOptimizeError, Member, MlsGroup,
        MlsGroupCreateConfig, MlsGroupJoinConfig, ProposalStore, PublicGroup, StagedWelcome,
    },
    messages::proposals::Proposal as MlsProposal,
    prelude::{
        BasicCredential, Capabilities, Ciphersuite, Credential, ExtensionType, KeyPackage,
        KeyPackageIn, KeyPackageVerifyError, LeafNodeIndex, LeafNodeParameters, Lifetime,
        MlsMessageBodyIn, MlsMessageBodyOut, MlsMessageIn, ProcessedMessageContent,
        Proposal as OpenMlsProposal, ProtocolMessage, ProtocolVersion, RatchetTreeIn, Sender,
        group_info::VerifiableGroupInfo,
        tls_codec::{Deserialize as _, Serialize as _},
    },
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::{
    OpenMlsProvider, crypto::OpenMlsCrypto, public_storage::PublicStorageProvider,
};

use crate::{
    ciphersuite::ensure_supported_ciphersuite as ensure_sdk_ciphersuite_supported,
    error::Error,
    util::{
        find_members_by_identity, get_credential_with_key, get_identity_from_key_packages,
        get_own_signature_key_from_group,
    },
};

pub const DEFAULT_CIPHERSUITE: Ciphersuite =
    Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519;

fn protocol_message(message: &[u8]) -> Result<ProtocolMessage, Error> {
    Ok(MlsMessageIn::tls_deserialize_exact(message)?.try_into_protocol_message()?)
}

const MLS_PROTOCOL_VERSION_BYTES: [u8; 2] = [0x00, 0x01];
const MLS_WELCOME_WIRE_FORMAT_BYTES: [u8; 2] = [0x00, 0x03];
const MLS_MESSAGE_HEADER_LEN: usize = 4;
const MLS_CIPHERSUITE_LEN: usize = 2;

fn decode_welcome_ciphersuite_header(welcome: &[u8]) -> Result<Ciphersuite, Error> {
    let header_len = MLS_MESSAGE_HEADER_LEN + MLS_CIPHERSUITE_LEN;
    if welcome.len() < header_len
        || welcome[..2] != MLS_PROTOCOL_VERSION_BYTES
        || welcome[2..4] != MLS_WELCOME_WIRE_FORMAT_BYTES
    {
        return Err(Error::InvalidWelcomeMessage);
    }

    let value = u16::from_be_bytes([welcome[4], welcome[5]]);
    Ciphersuite::try_from(value).map_err(|err| Error::UnsupportedCiphersuite(err.to_string()))
}

/// Returns the ciphersuite carried in the public header of a Welcome message.
///
/// The full MLS message is deserialized first so callers cannot route local
/// onboarding configuration based on a truncated or non-Welcome artifact.
pub fn welcome_ciphersuite(welcome: &[u8]) -> Result<Ciphersuite, Error> {
    let message = MlsMessageIn::tls_deserialize_exact(welcome)?;
    if !matches!(message.extract(), MlsMessageBodyIn::Welcome(_)) {
        return Err(Error::InvalidWelcomeMessage);
    }

    let ciphersuite = decode_welcome_ciphersuite_header(welcome)?;
    ensure_sdk_ciphersuite_supported(ciphersuite)?;
    Ok(ciphersuite)
}

/// Returns the ciphersuite of a GroupInfo artifact, accepting either its bare
/// TLS form or an MLSMessage wrapper.
pub fn group_info_ciphersuite(group_info: &[u8]) -> Result<Ciphersuite, Error> {
    let group_info = if let Ok(group_info) = VerifiableGroupInfo::tls_deserialize_exact(group_info)
    {
        group_info
    } else if let Ok(message) = MlsMessageIn::tls_deserialize_exact(group_info) {
        let MlsMessageBodyIn::GroupInfo(group_info) = message.extract() else {
            return Err(Error::InvalidGroupInfo);
        };
        group_info
    } else {
        return Err(Error::InvalidGroupInfo);
    };

    let ciphersuite = group_info.ciphersuite();
    ensure_sdk_ciphersuite_supported(ciphersuite)?;
    Ok(ciphersuite)
}

fn protocol_message_epochs<'a, Messages>(messages: Messages) -> Result<Vec<GroupEpoch>, Error>
where
    Messages: IntoIterator<Item = &'a [u8]>,
{
    let mut epochs = BTreeSet::new();
    for message in messages {
        epochs.insert(protocol_message(message)?.epoch().as_u64());
    }

    Ok(epochs.into_iter().map(Into::into).collect())
}

/// Get the own signature key pair from a group.
///
/// Retrieves the [`SignatureKeyPair`] associated with the group's own leaf node.
/// Callers should obtain the signer once and pass it to subsequent core functions
/// that require signing, rather than each function looking it up independently.
pub fn group_signer<Provider: OpenMlsProvider>(
    group: &MlsGroup,
    provider: &Provider,
) -> Result<SignatureKeyPair, Error> {
    get_own_signature_key_from_group(group, provider)
}

pub fn ensure_ciphersuite_supported<Provider: OpenMlsProvider>(
    provider: &Provider,
    ciphersuite: Ciphersuite,
) -> Result<(), Error> {
    provider
        .crypto()
        .supports(ciphersuite)
        .map_err(|_| Error::UnsupportedCiphersuite(format!("{ciphersuite:?}")))
}

/// Generate a new signature keypair.
pub fn generate_signature_key<Provider: OpenMlsProvider>(
    provider: &Provider,
    ciphersuite: Ciphersuite,
) -> Result<SignatureKeyPair, Error> {
    ensure_ciphersuite_supported(provider, ciphersuite)?;

    let signer = SignatureKeyPair::new(ciphersuite.signature_algorithm())?;
    signer
        .store(provider.storage())
        .map_err(|e| Error::Storage(e.to_string()))?;

    Ok(signer)
}

/// This value is used as the default lifetime if no default  lifetime is configured.
/// The value is in seconds and amounts to 36 * 28 Days, i.e. about 36 months.
const DEFAULT_KEY_PACKAGE_LIFETIME_SECONDS: u64 = 60 * 60 * 24 * 28 * 36;

/// Generate new key package for the given identity.
pub fn generate_key_package<Provider: OpenMlsProvider>(
    user_id: &str,
    provider: &Provider,
    ciphersuite: Ciphersuite,
    last_resort: bool,
    public_key: Option<Vec<u8>>,
) -> Result<Vec<u8>, Error> {
    ensure_ciphersuite_supported(provider, ciphersuite)?;

    let (credential_with_key, signer) =
        get_credential_with_key(user_id, provider, ciphersuite, public_key)?;

    let mut key_package_builder = KeyPackage::builder().leaf_node_capabilities(Capabilities::new(
        None,
        Some(&[ciphersuite]),
        None,
        None,
        None,
    ));

    if last_resort {
        key_package_builder = key_package_builder
            .leaf_node_capabilities(Capabilities::new(
                None,
                Some(&[ciphersuite]),
                Some(&[ExtensionType::LastResort]),
                None,
                None,
            ))
            .key_package_lifetime(Lifetime::new(DEFAULT_KEY_PACKAGE_LIFETIME_SECONDS))
            .mark_as_last_resort();
    }

    let key_package = key_package_builder
        .build(ciphersuite, provider, &signer, credential_with_key)?
        .key_package()
        .clone();

    Ok(key_package.tls_serialize_detached()?)
}

/// Creates a new group with a given group ID with the creator as the only
/// member.
pub fn create_group<Provider: OpenMlsProvider>(
    provider: &Provider,
    creator_id: &str,
    group_id: &str,
    ciphersuite: Ciphersuite,
    config: &MlsGroupCreateConfig,
    public_key: Option<Vec<u8>>,
) -> Result<MlsGroup, Error> {
    ensure_ciphersuite_supported(provider, ciphersuite)?;

    let (creator_credential, signer) =
        get_credential_with_key(creator_id, provider, ciphersuite, public_key)?;

    Ok(MlsGroup::new_with_group_id(
        provider,
        &signer,
        config,
        GroupId::from_slice(group_id.as_bytes()),
        creator_credential,
    )?)
}

#[derive(Debug)]
pub struct AddMembersResult {
    pub welcome: Vec<u8>,
    pub commit: Vec<u8>,
    pub group_info: Option<Vec<u8>>,
    pub current_epoch: u64,
    pub pre_tree_hash: Vec<u8>,
}

/// Adds members to the group.
///
/// New members are added by providing a [`KeyPackage`] for each member.
///
/// This operation results in a Commit with a `path`, i.e. it includes an
/// update of the committer's leaf [`KeyPackage`].
///
/// If successful, it returns serialized MLS messages, where the first contains
/// the commit and the second contains the welcome message.
pub fn add_members<Provider: OpenMlsProvider>(
    group: &mut MlsGroup,
    provider: &Provider,
    signer: &SignatureKeyPair,
    key_package_ins: &[Vec<u8>],
) -> Result<AddMembersResult, Error> {
    let mut key_packages = Vec::new();
    for bytes in key_package_ins {
        match KeyPackageIn::tls_deserialize_exact(bytes)?
            .validate(provider.crypto(), ProtocolVersion::default())
        {
            Ok(key_package) => {
                key_packages.push(key_package);
            }
            Err(err) => {
                if matches!(&err, KeyPackageVerifyError::LifetimeError(_)) {
                    continue;
                }
                return Err(err.into());
            }
        }
    }

    if key_packages.is_empty() {
        return Err(Error::AddMembers(
            "The lifetime of the all leaf node is not valid.".to_owned(),
        ));
    }

    let identities = get_identity_from_key_packages(&key_packages);
    let identities: Vec<&[u8]> = identities.iter().map(|id| id.as_slice()).collect();
    let members = group.members().collect::<Vec<Member>>();
    let replaced_leaves: Vec<LeafNodeIndex> = find_members_by_identity(&members, &identities)
        .into_iter()
        .map(|member| member.index)
        .collect();
    // A client cannot remove its own leaf in its own commit.
    if replaced_leaves.contains(&group.own_leaf_index()) {
        return Err(Error::SomeMembersAlreadyExistedInGroup);
    }

    let pre_tree_hash = group.tree_hash().to_owned();
    if replaced_leaves.is_empty() {
        let (commit, welcome, group_info) = group.add_members(provider, signer, &key_packages)?;
        let group_info = if let Some(group_info) = group_info {
            Some(group_info.tls_serialize_detached()?)
        } else {
            None
        };

        return Ok(AddMembersResult {
            welcome: welcome.tls_serialize_detached()?,
            commit: commit.tls_serialize_detached()?,
            group_info,
            current_epoch: group.epoch().as_u64(),
            pre_tree_hash,
        });
    }

    // A device that left deleted its local group, so a leaf with the same identity
    // is replaced: the old leaf is removed and the device rejoins through the
    // Welcome of the same commit. A device that is still active recovers by
    // processing that Welcome, which replaces its old group.
    let (commit, welcome, group_info) = group
        .commit_builder()
        .propose_removals(replaced_leaves)
        .propose_adds(key_packages)
        .load_psks(provider.storage())?
        .build(provider.rand(), provider.crypto(), signer, |_| true)?
        .stage_commit(provider)?
        .into_messages();
    let welcome = welcome.ok_or_else(|| {
        Error::AddMembers("Replacing existing members produced no Welcome".to_owned())
    })?;
    let group_info = match group_info.as_ref().map(|message| message.body()) {
        Some(MlsMessageBodyOut::GroupInfo(group_info)) => {
            Some(group_info.tls_serialize_detached()?)
        }
        _ => None,
    };

    Ok(AddMembersResult {
        welcome: welcome.tls_serialize_detached()?,
        commit: commit.tls_serialize_detached()?,
        group_info,
        current_epoch: group.epoch().as_u64(),
        pre_tree_hash,
    })
}

/// Processes welcome message
///
/// Creates a new staged welcome from a welcome message. Returns an error
/// (`WelcomeError::NoMatchingKeyPackage`) if no [`KeyPackage`]
/// can be found.
/// Then consumes the [`StagedWelcome`] and returns the respective [`MlsGroup`].
pub fn process_welcome<Provider: OpenMlsProvider>(
    provider: &Provider,
    welcome: &[u8],
    config: &MlsGroupJoinConfig,
) -> Result<MlsGroup, Error> {
    let welcome = MlsMessageIn::tls_deserialize_exact(welcome)?;
    let MlsMessageBodyIn::Welcome(welcome) = welcome.extract() else {
        return Err(Error::InvalidWelcomeMessage);
    };

    let staged_welcome = StagedWelcome::build_from_welcome(provider, config, welcome)?
        .replace_old_group()
        .skip_lifetime_validation()
        .build()?;

    Ok(staged_welcome.into_group(provider)?)
}

pub fn process_welcome_with_ratchet_tree<Provider: OpenMlsProvider>(
    provider: &Provider,
    welcome: &[u8],
    config: &MlsGroupJoinConfig,
    ratchet_tree: &[u8],
) -> Result<MlsGroup, Error> {
    let welcome = MlsMessageIn::tls_deserialize_exact(welcome)?;
    let MlsMessageBodyIn::Welcome(welcome) = welcome.extract() else {
        return Err(Error::InvalidWelcomeMessage);
    };
    let ratchet_tree = RatchetTreeIn::tls_deserialize_exact(ratchet_tree)?;

    let staged_welcome = StagedWelcome::build_from_welcome(provider, config, welcome)?
        .with_ratchet_tree(ratchet_tree)
        .replace_old_group()
        .skip_lifetime_validation()
        .build()?;

    Ok(staged_welcome.into_group(provider)?)
}

pub fn export_ratchet_tree(group: &MlsGroup) -> Result<Vec<u8>, Error> {
    let ratchet_tree: RatchetTreeIn = group.export_ratchet_tree().into();

    Ok(ratchet_tree.tls_serialize_detached()?)
}

#[derive(Debug)]
pub struct ProcessApplicationMessageResult {
    pub message: Vec<u8>,
}

/// Processes application message.
///
/// - If the message is application message, then return message.
/// - Else return InvalidApplicationMessage error.
pub fn process_application_message<Provider: OpenMlsProvider>(
    group: &mut MlsGroup,
    provider: &Provider,
    message: &[u8],
) -> Result<ProcessApplicationMessageResult, Error> {
    let message = MlsMessageIn::tls_deserialize_exact(message)?;
    let protocol_message = message.try_into_protocol_message()?;
    let processed_message = group.process_message(provider, protocol_message)?;

    match processed_message.into_content() {
        ProcessedMessageContent::ApplicationMessage(message) => {
            Ok(ProcessApplicationMessageResult {
                message: message.into_bytes(),
            })
        }
        _ => Err(Error::InvalidApplicationMessage),
    }
}

/// Processes an application message after loading only the message epoch secrets
/// when epoch-based storage is available.
pub fn process_application_message_for_group<Provider: OpenMlsProvider>(
    provider: &Provider,
    group_id: &str,
    message: &[u8],
) -> Result<ProcessApplicationMessageResult, Error> {
    let mut group = group(provider, group_id, [message])?;
    process_application_message(&mut group, provider, message)
}

#[derive(Debug, Default)]
pub struct ProcessOperationMessageResult {
    pub commit: Option<Vec<u8>>,
    pub group_info: Option<Vec<u8>>,
}

/// Processes operation message.
///
/// - If the message is commit message, then merge the staged commit into the group after inspection.
///   As this advances the epoch of the group, it also clears any pending commits.
/// - If the message is proposal message, then creates a Commit message that covers the pending proposals.
pub fn process_operation_message<Provider: OpenMlsProvider>(
    group: &mut MlsGroup,
    provider: &Provider,
    message: &[u8],
) -> Result<ProcessOperationMessageResult, Error> {
    let message = MlsMessageIn::tls_deserialize_exact(message)?;
    let protocol_message = message.try_into_protocol_message()?;

    let processed_message = group.process_message(provider, protocol_message)?;

    match processed_message.into_content() {
        ProcessedMessageContent::StagedCommitMessage(staged_commit) => {
            group.merge_staged_commit(provider, *staged_commit)?;

            Ok(ProcessOperationMessageResult::default())
        }
        ProcessedMessageContent::ProposalMessage(staged_proposal)
        | ProcessedMessageContent::ExternalJoinProposalMessage(staged_proposal) => {
            let signer = group_signer(group, provider)?;
            group
                .store_pending_proposal(provider.storage(), *staged_proposal)
                .map_err(|e| Error::Storage(e.to_string()))?;
            let (commit, _, group_info) = group.commit_to_pending_proposals(provider, &signer)?;

            Ok(ProcessOperationMessageResult {
                commit: Some(commit.tls_serialize_detached()?),
                group_info: if let Some(group_info) = group_info {
                    Some(group_info.tls_serialize_detached()?)
                } else {
                    None
                },
            })
        }
        _ => Err(Error::InvalidOperationMessage),
    }
}

/// A member that got a new leaf from a commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinedMember {
    pub id: String,
    /// Joined by its own external commit. Otherwise it was added by a member
    /// (an add, or a re-add, which is sent the same way).
    pub external: bool,
}

/// Processes a commit message and merges it.
///
/// Returns the members that got a new leaf from it: those its Add proposals
/// add, and the joiner of an external commit.
pub fn process_commit_message<Provider: OpenMlsProvider>(
    group: &mut MlsGroup,
    provider: &Provider,
    message: &[u8],
) -> Result<Vec<JoinedMember>, Error> {
    let protocol_message = protocol_message(message)?;
    let external = protocol_message.is_external();
    let ProcessedMessageContent::StagedCommitMessage(staged_commit) = group
        .process_message(provider, protocol_message)?
        .into_content()
    else {
        return Err(Error::InvalidOperationMessage);
    };

    let id = |credential: &Credential| {
        BasicCredential::try_from(credential.clone())
            .ok()
            .and_then(|credential| String::from_utf8(credential.identity().to_vec()).ok())
    };
    let mut joined: Vec<JoinedMember> = staged_commit
        .add_proposals()
        .filter_map(|add| id(add.add_proposal().key_package().leaf_node().credential()))
        .map(|id| JoinedMember {
            id,
            external: false,
        })
        .collect();
    if external
        && let Some(id) = staged_commit
            .update_path_leaf_node()
            .and_then(|leaf| id(leaf.credential()))
    {
        joined.push(JoinedMember { id, external: true });
    }

    group.merge_staged_commit(provider, *staged_commit)?;
    Ok(joined)
}

/// Processes an operation message after loading only the message epoch secrets
/// when epoch-based storage is available.
pub fn process_operation_message_for_group<Provider: OpenMlsProvider>(
    provider: &Provider,
    group_id: &str,
    message: &[u8],
) -> Result<ProcessOperationMessageResult, Error> {
    let mut group = group(provider, group_id, [message])?;
    process_operation_message(&mut group, provider, message)
}

#[derive(Debug, Default)]
pub struct ProcessManyOperationMessagesResult {
    pub current_epoch: u64,
}

/// Process many operation message
pub fn process_many_operation_messages<Provider: OpenMlsProvider>(
    group: &mut MlsGroup,
    provider: &Provider,
    messages: &[Vec<u8>],
    log: Option<&dyn Fn(String)>,
) -> Result<ProcessManyOperationMessagesResult, Error> {
    let emit = |msg: String| {
        if let Some(cb) = &log {
            cb(msg);
        }
    };

    emit(format!("processing {} operation messages", messages.len()));

    let mut current_epoch = group.epoch();
    let mut signer: Option<SignatureKeyPair> = None;
    for (i, message) in messages.iter().enumerate() {
        emit(format!(
            "processing message {}/{}, epoch {}",
            i + 1,
            messages.len(),
            current_epoch.as_u64()
        ));
        let message = MlsMessageIn::tls_deserialize_exact(message)?;
        let protocol_message = message.try_into_protocol_message()?;
        let processed_message = group.process_message(provider, protocol_message)?;

        match processed_message.into_content() {
            ProcessedMessageContent::StagedCommitMessage(staged_commit) => {
                emit("merging staged commit".to_owned());
                group.merge_staged_commit(provider, *staged_commit)?;
            }
            ProcessedMessageContent::ProposalMessage(staged_proposal)
            | ProcessedMessageContent::ExternalJoinProposalMessage(staged_proposal) => {
                emit("storing and committing pending proposal".to_owned());
                if signer.is_none() {
                    signer = Some(group_signer(group, provider)?);
                }
                group
                    .store_pending_proposal(provider.storage(), *staged_proposal)
                    .map_err(|e| Error::Storage(e.to_string()))?;
                group.commit_to_pending_proposals(
                    provider,
                    signer.as_ref().ok_or(Error::MissingSignatureKeyPair)?,
                )?;
            }
            _ => (),
        }

        current_epoch = group.epoch();
    }

    emit(format!(
        "finished processing, final epoch {}",
        current_epoch.as_u64()
    ));

    Ok(ProcessManyOperationMessagesResult {
        current_epoch: current_epoch.as_u64(),
    })
}

/// Processes operation messages after loading only the epochs referenced by the
/// batch when epoch-based storage is available.
pub fn process_many_operation_messages_for_group<Provider: OpenMlsProvider>(
    provider: &Provider,
    group_id: &str,
    messages: &[Vec<u8>],
    log: Option<&dyn Fn(String)>,
) -> Result<ProcessManyOperationMessagesResult, Error> {
    let mut group = group(provider, group_id, messages.iter().map(Vec::as_slice))?;
    process_many_operation_messages(&mut group, provider, messages, log)
}

pub struct QueuedProposal {
    pub group_id: String,
    pub proposal: Proposal,
    pub sender: String,
    pub epoch: u64,
}

/// Decrypt proposal message and return `QueuedProposal` data.
pub fn process_proposal_message<Provider: OpenMlsProvider>(
    group: &mut MlsGroup,
    provider: &Provider,
    message: &[u8],
) -> Result<QueuedProposal, Error> {
    let message = MlsMessageIn::tls_deserialize_exact(message)?;
    let protocol_message = message.try_into_protocol_message()?;
    let processed_message = group.process_message(provider, protocol_message)?;
    let epoch = processed_message.epoch().as_u64();
    let group_id = String::from_utf8_lossy(processed_message.group_id().as_slice()).to_string();

    if let ProcessedMessageContent::ProposalMessage(staged_proposal) =
        processed_message.into_content()
    {
        let proposal: Proposal = staged_proposal.proposal().into();
        if let Sender::Member(member_leaf_node) = staged_proposal.sender()
            && let Some(queued_proposal) = group
                .member(*member_leaf_node)
                .and_then(|credential| BasicCredential::try_from(credential.to_owned()).ok())
                .and_then(|credential| String::from_utf8(credential.identity().to_vec()).ok())
                .map(|identity| QueuedProposal {
                    group_id,
                    proposal,
                    sender: identity,
                    epoch,
                })
        {
            return Ok(queued_proposal);
        }
    }

    Err(Error::InvalidProposalMessage)
}

/// Decrypts a proposal message after loading only the message epoch secrets when
/// epoch-based storage is available.
pub fn process_proposal_message_for_group<Provider: OpenMlsProvider>(
    provider: &Provider,
    group_id: &str,
    message: &[u8],
) -> Result<QueuedProposal, Error> {
    let mut group = group(provider, group_id, [message])?;
    process_proposal_message(&mut group, provider, message)
}

/// Encrypt message, return MlsMessageOut.
pub fn encrypt_message<Provider: OpenMlsProvider>(
    group: &mut MlsGroup,
    provider: &Provider,
    signer: &SignatureKeyPair,
    message: &[u8],
) -> Result<Vec<u8>, Error> {
    let mls_message_out = group.create_message(provider, signer, message)?;

    Ok(mls_message_out.tls_serialize_detached()?)
}

/// Encrypts a message after loading the current epoch secrets only when
/// epoch-based storage is available.
pub fn encrypt_message_for_group<Provider: OpenMlsProvider>(
    provider: &Provider,
    group_id: &str,
    message: &[u8],
) -> Result<Vec<u8>, Error> {
    let mut group = group_current_epoch_message_secrets(provider, group_id)?;
    let signer = group_signer(&group, provider)?;
    encrypt_message(&mut group, provider, &signer, message)
}

/// Export group info
pub fn export_group_info<Provider: OpenMlsProvider>(
    group: &MlsGroup,
    provider: &Provider,
    signer: &SignatureKeyPair,
) -> Result<Vec<u8>, Error> {
    let group_info = group.export_group_info(provider.crypto(), signer, true)?;

    if let MlsMessageBodyOut::GroupInfo(group_info) = group_info.body() {
        Ok(group_info.tls_serialize_detached()?)
    } else {
        Err(Error::ExportGroupInfoInvalidExportType)
    }
}

#[derive(Debug)]
pub struct JoinByExternalCommitResult {
    pub commit: Vec<u8>,
    pub group_info: Option<Vec<u8>>,
    pub current_epoch: u64,
    pub pre_tree_hash: Vec<u8>,
}

/// Looks up the signature key of a leaf this client left behind in the tree.
///
/// Leaving deletes the local group, but the leaf stays until someone commits its
/// removal. Such a leaf only counts as stale when this client has no local group;
/// while one exists (or cannot be read) rejoining is refused.
///
/// Returns the key when it is still stored, so the external commit can reuse it
/// and OpenMLS removes the old leaf in the same commit. Returns `None` when the
/// key is gone (local MLS storage was lost): the join then uses a new key and the
/// old leaf stays in the tree next to the new one.
fn stale_leaf_signature_key<Provider: OpenMlsProvider>(
    provider: &Provider,
    group_id: &GroupId,
    existing: &[&Member],
    ciphersuite: Ciphersuite,
) -> Result<Option<Vec<u8>>, Error> {
    match MlsGroup::load(provider.storage(), group_id) {
        Ok(None) => {}
        Ok(Some(_)) | Err(_) => return Err(Error::CredentialIsExisted),
    }

    Ok(existing
        .iter()
        .map(|member| member.signature_key.as_slice())
        .find(|signature_key| {
            SignatureKeyPair::read(
                provider.storage(),
                signature_key,
                ciphersuite.signature_algorithm(),
            )
            .is_some()
        })
        .map(<[u8]>::to_vec))
}

/// Join an existing group through an External Commit.
///
/// If a member with the same identity as this user is already in the group:
/// - with a local group (or one that cannot be read), it returns
///   [`Error::CredentialIsExisted`];
/// - otherwise the leaf is stale. When its signature key is still stored the
///   join reuses it and replaces the leaf; when the key is gone the join uses a
///   new key and the stale leaf remains.
pub fn join_by_external_commit<Provider: OpenMlsProvider>(
    provider: &Provider,
    user_id: &str,
    group_info: &[u8],
    ciphersuite: Ciphersuite,
    config: &MlsGroupJoinConfig,
    public_key: Option<Vec<u8>>,
) -> Result<JoinByExternalCommitResult, Error> {
    let verifiable_group_info = if let Ok(verifiable_group_info) =
        VerifiableGroupInfo::tls_deserialize_exact(group_info)
    {
        verifiable_group_info
    } else if let Ok(mls_message_in) = MlsMessageIn::tls_deserialize_exact(group_info) {
        let MlsMessageBodyIn::GroupInfo(verifiable_group_info) = mls_message_in.extract() else {
            return Err(Error::InvalidGroupInfo);
        };
        verifiable_group_info
    } else {
        return Err(Error::InvalidGroupInfo);
    };

    let Some(ratchet_tree_extension) = verifiable_group_info.extensions().ratchet_tree() else {
        return Err(Error::MissingRatchetTree);
    };

    let full_bytes = verifiable_group_info.tls_serialize_detached()?;

    // The TLS structure of VerifiableGroupInfo is:
    // GroupInfoTBS (payload) || Signature
    // GroupInfoTBS structure is:
    // GroupContext || Extensions || ConfirmationTag || LeafNodeIndex
    //
    // We need to parse just the GroupContext from the beginning
    let mut cursor = full_bytes.as_slice();
    let group_context = GroupContext::tls_deserialize(&mut cursor)?;
    let pre_tree_hash = group_context.tree_hash().to_owned();

    // Check if user is already a member (use PublicGroup if available, skip if it fails)
    let mut public_key = public_key;
    if let Ok((public_group, _)) = PublicGroup::from_external(
        provider.crypto(),
        provider.storage(),
        ratchet_tree_extension.ratchet_tree().to_owned(),
        verifiable_group_info.clone(),
        ProposalStore::new(),
    ) {
        let members = public_group.members().collect::<Vec<Member>>();
        let existing = find_members_by_identity(&members, &[user_id.as_bytes()]);
        if !existing.is_empty()
            && let Some(stale_key) = stale_leaf_signature_key(
                provider,
                group_context.group_id(),
                &existing,
                ciphersuite,
            )?
        {
            public_key = Some(stale_key);
        }
    }

    let (credential_with_key, signer) =
        get_credential_with_key(user_id, provider, ciphersuite, public_key)?;

    let builder = MlsGroup::external_commit_builder()
        .skip_lifetime_validation()
        .with_config(config.clone());
    let (group, commit_bundle) = builder
        .build_group(provider, verifiable_group_info, credential_with_key)?
        .load_psks(provider.storage())?
        .build(provider.rand(), provider.crypto(), &signer, |_| true)?
        .finalize(provider)?;

    let group_info = if let Some(group_info) = commit_bundle.group_info() {
        Some(group_info.tls_serialize_detached()?)
    } else {
        None
    };

    let commit = commit_bundle.into_commit();

    Ok(JoinByExternalCommitResult {
        commit: commit.tls_serialize_detached()?,
        group_info,
        current_epoch: group.epoch().as_u64() - 1,
        pre_tree_hash,
    })
}

#[derive(Debug)]
pub struct RemoveMembersResult {
    pub commit: Vec<u8>,
    pub group_info: Option<Vec<u8>>,
    pub current_epoch: u64,
    pub pre_tree_hash: Vec<u8>,
}

/// Removes members from the group.
///
/// Return commit and group_info
pub fn remove_members<Provider: OpenMlsProvider>(
    group: &mut MlsGroup,
    provider: &Provider,
    signer: &SignatureKeyPair,
    member_ids: &[&str],
) -> Result<RemoveMembersResult, Error> {
    let member_identities: Vec<&[u8]> = member_ids.iter().map(|id| id.as_bytes()).collect();
    let member_leaf_node_indices = find_members_by_identity(
        &group.members().collect::<Vec<Member>>(),
        &member_identities,
    )
    .into_iter()
    .map(|member| member.index)
    .collect::<Vec<LeafNodeIndex>>();

    let pre_tree_hash = group.tree_hash().to_owned();
    let (commit, _, group_info) =
        group.remove_members(provider, signer, &member_leaf_node_indices)?;
    let group_info = if let Some(group_info) = group_info {
        Some(group_info.tls_serialize_detached()?)
    } else {
        None
    };

    Ok(RemoveMembersResult {
        commit: commit.tls_serialize_detached()?,
        group_info,
        current_epoch: group.epoch().as_u64(),
        pre_tree_hash,
    })
}

#[derive(Debug)]
pub struct LeaveGroupResult {
    pub proposal: Vec<u8>,
}

/// Leave group.
///
/// Return leave proposal. The member can't create a Commit message that covers this proposal,
/// as that would violate the Post-compromise Security guarantees of MLS
/// because the member would know the epoch secrets of the next epoch
pub fn leave_group<Provider: OpenMlsProvider>(
    group: &mut MlsGroup,
    provider: &Provider,
    signer: &SignatureKeyPair,
) -> Result<LeaveGroupResult, Error> {
    let proposal = group.leave_group(provider, signer)?;

    Ok(LeaveGroupResult {
        proposal: proposal.tls_serialize_detached()?,
    })
}

pub struct UpdateLeafNodeResult {
    pub commit: Vec<u8>,
    pub group_info: Option<Vec<u8>>,
    pub current_epoch: u64,
    pub pre_tree_hash: Vec<u8>,
}

/// Updates the own leaf node.
pub fn update_leaf_node<Provider: OpenMlsProvider>(
    group: &mut MlsGroup,
    provider: &Provider,
    signer: &SignatureKeyPair,
) -> Result<UpdateLeafNodeResult, Error> {
    let pre_tree_hash = group.tree_hash().to_owned();
    let commit_bundle = group.self_update(provider, signer, LeafNodeParameters::default())?;

    Ok(UpdateLeafNodeResult {
        commit: commit_bundle.commit().tls_serialize_detached()?,
        group_info: if let Some(group_info) = commit_bundle.group_info() {
            Some(group_info.tls_serialize_detached()?)
        } else {
            None
        },
        current_epoch: group.epoch().as_u64(),
        pre_tree_hash,
    })
}

/// Merge pending commit of group.
pub fn merge_pending_commit<Provider: OpenMlsProvider>(
    group: &mut MlsGroup,
    provider: &Provider,
) -> Result<(), Error> {
    group.merge_pending_commit(provider)?;

    Ok(())
}

/// Clear pending commit of group.
pub fn clear_pending_commit<Provider: OpenMlsProvider>(
    group: &mut MlsGroup,
    provider: &Provider,
) -> Result<(), Error> {
    group
        .clear_pending_commit(provider.storage())
        .map_err(|e| Error::Storage(e.to_string()))?;

    Ok(())
}

/// Clear pending proposals of group.
pub fn clear_pending_proposals<Provider: OpenMlsProvider>(
    group: &mut MlsGroup,
    provider: &Provider,
) -> Result<(), Error> {
    group
        .clear_pending_proposals(provider.storage())
        .map_err(|e| Error::Storage(e.to_string()))?;

    Ok(())
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Proposal {
    Add,
    Update,
    Remove,
    PreSharedKey,
    ReInit,
    ExternalInit,
    GroupContextExtensions,
    AppAck,
    SelfRemove,
    Custom,
}

impl From<&MlsProposal> for Proposal {
    fn from(value: &MlsProposal) -> Self {
        match value {
            OpenMlsProposal::Add(_) => Self::Add,
            OpenMlsProposal::Update(_) => Self::Update,
            OpenMlsProposal::Remove(_) => Self::Remove,
            OpenMlsProposal::PreSharedKey(_) => Self::PreSharedKey,
            OpenMlsProposal::ReInit(_) => Self::ReInit,
            OpenMlsProposal::ExternalInit(_) => Self::ExternalInit,
            OpenMlsProposal::GroupContextExtensions(_) => Self::GroupContextExtensions,
            #[cfg(feature = "extensions-draft")]
            OpenMlsProposal::AppDataUpdate(_) => Self::Custom,
            OpenMlsProposal::SelfRemove => Self::SelfRemove,
            #[cfg(feature = "extensions-draft")]
            OpenMlsProposal::AppEphemeral(_) => Self::Custom,
            OpenMlsProposal::Custom(_) => Self::Custom,
        }
    }
}

#[derive(Debug)]
pub struct PendingCommitResult {
    pub proposal_queue: Vec<Proposal>,
}

/// Get group pending commit
pub fn pending_commit(group: &MlsGroup) -> Option<PendingCommitResult> {
    group
        .pending_commit()
        .map(|staged_commit| PendingCommitResult {
            proposal_queue: staged_commit
                .queued_proposals()
                .map(|proposal| proposal.proposal().into())
                .collect(),
        })
}

pub struct PendingProposalsResult {
    pub proposal_queue: Vec<Proposal>,
}

/// Get group pending commit
pub fn pending_proposals(group: &MlsGroup) -> PendingProposalsResult {
    PendingProposalsResult {
        proposal_queue: group
            .pending_proposals()
            .map(|p| p.proposal().into())
            .collect(),
    }
}

/// Get MLS group.
///
/// Pass the MLS messages that will be processed next to preload their exact
/// epoch message secrets during group load. Use an empty iterator for
/// current-only flows.
pub fn group<'a, Provider, Messages>(
    provider: &Provider,
    group_id: &str,
    messages: Messages,
) -> Result<MlsGroup, Error>
where
    Provider: OpenMlsProvider,
    Messages: IntoIterator<Item = &'a [u8]>,
{
    let group_id = GroupId::from_slice(group_id.as_bytes());
    let epochs = protocol_message_epochs(messages)?;
    let group = if openmls_traits::storage::StorageProvider::supports_epoch_message_secrets(
        provider.storage(),
    ) {
        match MlsGroup::load_optimize(provider.storage(), &group_id, epochs) {
            Ok(Some(group)) => group,
            Ok(None) | Err(LoadOptimizeError::MissingGroupEpochMessageSecretsMetadata) => {
                let Some(group) = MlsGroup::load(provider.storage(), &group_id)
                    .map_err(|e| Error::Storage(e.to_string()))?
                else {
                    return Err(Error::GroupIsNotExisted);
                };
                group
            }
            Err(err) => return Err(Error::Storage(err.to_string())),
        }
    } else {
        let Some(group) = MlsGroup::load(provider.storage(), &group_id)
            .map_err(|e| Error::Storage(e.to_string()))?
        else {
            return Err(Error::GroupIsNotExisted);
        };
        group
    };

    Ok(group)
}

/// Get MLS group with current epoch message secrets only when epoch-based
/// storage is available.
pub fn group_current_epoch_message_secrets<Provider: OpenMlsProvider>(
    provider: &Provider,
    group_id: &str,
) -> Result<MlsGroup, Error> {
    group(provider, group_id, std::iter::empty())
}

/// Get MLS group with the current epoch and selected past epoch message secrets
/// when epoch-based storage is available.
pub fn group_with_epoch_message_secrets<Provider, Epochs>(
    provider: &Provider,
    group_id: &str,
    epochs: Epochs,
) -> Result<MlsGroup, Error>
where
    Provider: OpenMlsProvider,
    Epochs: IntoIterator<Item = GroupEpoch>,
{
    let openmls_group_id = GroupId::from_slice(group_id.as_bytes());
    match MlsGroup::load_optimize(provider.storage(), &openmls_group_id, epochs) {
        Ok(Some(group)) => Ok(group),
        Ok(None) => Err(Error::GroupIsNotExisted),
        Err(LoadOptimizeError::MissingGroupEpochMessageSecretsMetadata) => {
            group(provider, group_id, std::iter::empty())
        }
        Err(err) => Err(Error::Storage(err.to_string())),
    }
}

pub fn group_context<Provider: OpenMlsProvider>(
    provider: &Provider,
    group_id: &str,
) -> Result<GroupContext, Error> {
    provider
        .storage()
        .group_context(&GroupId::from_slice(group_id.as_bytes()))
        .map_err(|e| Error::Storage(e.to_string()))?
        .ok_or(Error::GroupIsNotExisted)
}

/// Update local MLS group runtime configuration.
///
/// This persists client-local configuration such as past epoch retention.
/// It does not create an MLS commit or change group state visible to other
/// members.
pub fn update_group_config<Provider: OpenMlsProvider>(
    provider: &Provider,
    group_id: &str,
    config: &MlsGroupJoinConfig,
) -> Result<(), Error> {
    let mut group = group_current_epoch_message_secrets(provider, group_id)?;
    group
        .set_configuration(provider.storage(), config)
        .map_err(|e| Error::Storage(e.to_string()))
}

/// Delete group
pub fn delete_group<Provider: OpenMlsProvider>(
    group: &mut MlsGroup,
    provider: &Provider,
) -> Result<(), Error> {
    group
        .delete(provider.storage())
        .map_err(|e| Error::Storage(e.to_string()))
}

#[derive(Debug)]
pub struct ReAddResult {
    pub welcome: Option<Vec<u8>>,
    pub commit: Vec<u8>,
    pub group_info: Option<Vec<u8>>,
    pub current_epoch: u64,
    pub pre_tree_hash: Vec<u8>,
}

/// Re-add
pub fn readd<Provider: OpenMlsProvider>(
    group: &mut MlsGroup,
    provider: &Provider,
    signer: &SignatureKeyPair,
    member_ids: &[&str],
    key_package_ins: &[Vec<u8>],
) -> Result<ReAddResult, Error> {
    let member_identities: Vec<&[u8]> = member_ids.iter().map(|id| id.as_bytes()).collect();
    let member_leaf_node_indices = find_members_by_identity(
        &group.members().collect::<Vec<Member>>(),
        &member_identities,
    )
    .into_iter()
    .map(|member| member.index.u32())
    .collect::<Vec<u32>>();

    let pre_tree_hash = group.tree_hash().to_owned();

    let mut our_partition = Vec::new();
    for member in group.members() {
        if !member_leaf_node_indices.contains(&member.index.u32()) {
            our_partition.push(member.index);
        }
    }

    let builder = group
        .recover_fork_by_readding(&our_partition)
        .map_err(|e| Error::ReAdd(e.to_string()))?;

    let mut key_packages = Vec::new();
    for bytes in key_package_ins {
        let key_package = KeyPackageIn::tls_deserialize_exact(bytes)?
            .validate(provider.crypto(), ProtocolVersion::default())?;
        key_packages.push(key_package);
    }

    let readd_messages = builder
        .provide_key_packages(key_packages)
        .load_psks(provider.storage())?
        .build(provider.rand(), provider.crypto(), signer, |_| true)?
        .stage_commit(provider)?;

    let (commit, welcome, group_info) = readd_messages.clone().into_messages();
    let welcome = if let Some(welcome) = welcome {
        Some(welcome.tls_serialize_detached()?)
    } else {
        None
    };
    let group_info = if let Some(group_info) = group_info {
        if let MlsMessageBodyOut::GroupInfo(group_info) = group_info.body() {
            Some(group_info.tls_serialize_detached()?)
        } else {
            None
        }
    } else {
        None
    };

    Ok(ReAddResult {
        welcome,
        commit: commit.tls_serialize_detached()?,
        group_info,
        current_epoch: group.epoch().as_u64(),
        pre_tree_hash,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_public_ciphersuite_from_welcome_wire_header() {
        let welcome = [0x00, 0x01, 0x00, 0x03, 0x00, 0x4d];

        assert_eq!(
            decode_welcome_ciphersuite_header(&welcome).unwrap(),
            Ciphersuite::MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519
        );
    }
}
