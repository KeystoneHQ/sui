// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use alloc::{boxed::Box, collections::BTreeMap, string::String, vec::Vec};
use serde::{Deserialize, Serialize};

use crate::address::SuiAddress;
use crate::digest::{ChainIdentifier, ConsensusCommitDigest, SequenceNumber, TransactionDigest};
use crate::gas::{ObjectID, ObjectRef};

/// Type input for Move calls. Variant order must match `sui-types::type_input::TypeInput`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum TypeInput {
    #[serde(rename = "bool", alias = "Bool")]
    Bool,
    #[serde(rename = "u8", alias = "U8")]
    U8,
    #[serde(rename = "u64", alias = "U64")]
    U64,
    #[serde(rename = "u128", alias = "U128")]
    U128,
    #[serde(rename = "address", alias = "Address")]
    Address,
    #[serde(rename = "signer", alias = "Signer")]
    Signer,
    #[serde(rename = "vector", alias = "Vector")]
    Vector(Box<TypeInput>),
    #[serde(rename = "struct", alias = "Struct")]
    Struct(Box<StructInput>),
    #[serde(rename = "u16", alias = "U16")]
    U16,
    #[serde(rename = "u32", alias = "U32")]
    U32,
    #[serde(rename = "u256", alias = "U256")]
    U256,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct StructInput {
    pub address: SuiAddress,
    pub module: String,
    pub name: String,
    #[serde(rename = "type_args", alias = "type_params")]
    pub type_params: Vec<TypeInput>,
}

/// Minimal `move_core_types::language_storage::TypeTag` mirror for BCS compatibility.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum TypeTag {
    Bool,
    U8,
    U64,
    U128,
    Address,
    Signer,
    Vector(Box<TypeTag>),
    Struct(Box<StructTag>),
    U16,
    U32,
    U256,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct StructTag {
    pub address: SuiAddress,
    pub module: String,
    pub name: String,
    pub type_params: Vec<TypeTag>,
}

#[derive(Debug, PartialEq, Eq, Hash, Clone, Serialize, Deserialize)]
pub enum CallArg {
    Pure(Vec<u8>),
    Object(ObjectArg),
    FundsWithdrawal(FundsWithdrawalArg),
}

#[derive(Debug, PartialEq, Eq, Hash, Clone, Copy, Serialize, Deserialize)]
pub enum ObjectArg {
    ImmOrOwnedObject(ObjectRef),
    SharedObject {
        id: ObjectID,
        initial_shared_version: SequenceNumber,
        mutability: SharedObjectMutability,
    },
    Receiving(ObjectRef),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum SharedObjectMutability {
    Immutable,
    Mutable,
    NonExclusiveWrite,
}

#[derive(Debug, PartialEq, Eq, Hash, Clone, Serialize, Deserialize)]
pub enum Reservation {
    MaxAmountU64(u64),
}

#[derive(Debug, PartialEq, Eq, Hash, Clone, Serialize, Deserialize)]
pub enum WithdrawalTypeArg {
    Balance(TypeTag),
}

#[derive(Debug, PartialEq, Eq, Hash, Clone, Serialize, Deserialize)]
pub enum WithdrawFrom {
    Sender,
    Sponsor,
}

#[derive(Debug, PartialEq, Eq, Hash, Clone, Serialize, Deserialize)]
pub struct FundsWithdrawalArg {
    pub reservation: Reservation,
    pub type_arg: WithdrawalTypeArg,
    pub withdraw_from: WithdrawFrom,
}

/// A programmable transaction.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProgrammableTransaction {
    pub inputs: Vec<CallArg>,
    pub commands: Vec<Command>,
}

impl ProgrammableTransaction {
    pub fn new(inputs: Vec<CallArg>, commands: Vec<Command>) -> Self {
        Self { inputs, commands }
    }

    pub fn empty() -> Self {
        Self {
            inputs: Vec::new(),
            commands: Vec::new(),
        }
    }

    pub fn inputs(&self) -> &[CallArg] {
        &self.inputs
    }

    pub fn commands(&self) -> &[Command] {
        &self.commands
    }
}

/// A single command in a programmable transaction. Variant order must match Sui wire format.
#[derive(Debug, PartialEq, Eq, Hash, Clone, Serialize, Deserialize)]
pub enum Command {
    MoveCall(Box<ProgrammableMoveCall>),
    TransferObjects(Vec<Argument>, Argument),
    SplitCoins(Argument, Vec<Argument>),
    MergeCoins(Argument, Vec<Argument>),
    Publish(Vec<Vec<u8>>, Vec<ObjectID>),
    MakeMoveVec(Option<TypeInput>, Vec<Argument>),
    Upgrade(Vec<Vec<u8>>, Vec<ObjectID>, ObjectID, Argument),
}

/// An argument to a programmable transaction command. Variant order must match Sui wire format.
#[derive(Debug, PartialEq, Eq, Hash, Clone, Copy, Serialize, Deserialize)]
pub enum Argument {
    GasCoin,
    Input(u16),
    Result(u16),
    NestedResult(u16, u16),
}

#[derive(Debug, PartialEq, Eq, Hash, Clone, Serialize, Deserialize)]
pub struct ProgrammableMoveCall {
    pub package: ObjectID,
    pub module: String,
    pub function: String,
    pub type_arguments: Vec<TypeInput>,
    pub arguments: Vec<Argument>,
}

/// Transaction kind. User PTBs are fully BCS-compatible; system variants are shaped for common
/// prologue decoding without pulling in the entire Sui object model.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TransactionKind {
    ProgrammableTransaction(ProgrammableTransaction),
    ChangeEpoch(ChangeEpoch),
    Genesis(GenesisTransaction),
    ConsensusCommitPrologue(ConsensusCommitPrologue),
    AuthenticatorStateUpdate(AuthenticatorStateUpdate),
    EndOfEpochTransaction(Vec<EndOfEpochTransactionKind>),
    RandomnessStateUpdate(RandomnessStateUpdate),
    ConsensusCommitPrologueV2(ConsensusCommitPrologueV2),
    ConsensusCommitPrologueV3(ConsensusCommitPrologueV3),
    ConsensusCommitPrologueV4(ConsensusCommitPrologueV4),
    ProgrammableSystemTransaction(ProgrammableTransaction),
}

impl TransactionKind {
    pub fn empty_programmable() -> Self {
        TransactionKind::ProgrammableTransaction(ProgrammableTransaction::empty())
    }

    pub fn new_programmable(inputs: Vec<CallArg>, commands: Vec<Command>) -> Self {
        TransactionKind::ProgrammableTransaction(ProgrammableTransaction::new(inputs, commands))
    }

    pub fn is_programmable_tx(&self) -> bool {
        matches!(
            self,
            TransactionKind::ProgrammableTransaction(_)
                | TransactionKind::ProgrammableSystemTransaction(_)
        )
    }

    pub fn is_system_tx(&self) -> bool {
        !matches!(self, TransactionKind::ProgrammableTransaction(_))
    }

    pub fn as_programmable_tx(&self) -> Option<&ProgrammableTransaction> {
        match self {
            TransactionKind::ProgrammableTransaction(ptx)
            | TransactionKind::ProgrammableSystemTransaction(ptx) => Some(ptx),
            _ => None,
        }
    }
}

#[derive(Debug, PartialEq, Eq, Hash, Clone, Serialize, Deserialize)]
pub struct ChangeEpoch {
    pub epoch: u64,
    pub protocol_version: u64,
    pub storage_charge: u64,
    pub computation_charge: u64,
    pub storage_rebate: u64,
    pub non_refundable_storage_fee: u64,
    pub epoch_start_timestamp_ms: u64,
    pub system_packages: Vec<(SequenceNumber, Vec<Vec<u8>>, Vec<ObjectID>)>,
}

#[derive(Debug, PartialEq, Eq, Hash, Clone, Serialize, Deserialize)]
pub struct GenesisTransaction {
    pub objects: Vec<GenesisObject>,
}

/// Genesis object. Variant/field order must match `sui_types::transaction::GenesisObject`.
#[derive(Debug, PartialEq, Eq, Hash, Clone, Serialize, Deserialize)]
pub enum GenesisObject {
    RawObject { data: Data, owner: Owner },
}

// ---------------------------------------------------------------------------
// Object model types (minimal replicas for BCS compatibility)
// ---------------------------------------------------------------------------

/// Object data. Variant order must match `sui_types::object::Data`.
#[derive(Debug, PartialEq, Eq, Hash, Clone, Serialize, Deserialize)]
pub enum Data {
    Move(MoveObject),
    Package(MovePackage),
}

/// A Move object stored on-chain. Field order must match `sui_types::object::MoveObject`.
#[derive(Debug, PartialEq, Eq, Hash, Clone, Serialize, Deserialize)]
pub struct MoveObject {
    pub type_: MoveObjectType,
    pub has_public_transfer: bool,
    pub version: SequenceNumber,
    pub contents: Vec<u8>,
}

/// Wrapper matching `sui_types::base_types::MoveObjectType(MoveObjectType_)`.
#[derive(Debug, PartialEq, Eq, Hash, Clone, Serialize, Deserialize)]
pub struct MoveObjectType(pub MoveObjectType_);

/// Inner enum. Variant order must match `sui_types::base_types::MoveObjectType_`.
#[derive(Debug, PartialEq, Eq, Hash, Clone, Serialize, Deserialize)]
pub enum MoveObjectType_ {
    Other(StructTag),
    GasCoin,
    StakedSui,
    Coin(TypeTag),
    SuiBalanceAccumulatorField,
    BalanceAccumulatorField(TypeTag),
}

/// A Move package. Field order must match `sui_types::move_package::MovePackage`.
#[derive(Debug, PartialEq, Eq, Hash, Clone, Serialize, Deserialize)]
pub struct MovePackage {
    pub id: ObjectID,
    pub version: SequenceNumber,
    pub module_map: BTreeMap<String, Vec<u8>>,
    pub type_origin_table: Vec<TypeOrigin>,
    pub linkage_table: BTreeMap<ObjectID, UpgradeInfo>,
}

/// Type origin entry. Field order must match `sui_types::move_package::TypeOrigin`.
#[derive(Debug, PartialEq, Eq, Hash, Clone, Serialize, Deserialize)]
pub struct TypeOrigin {
    pub module_name: String,
    #[serde(alias = "struct_name")]
    pub datatype_name: String,
    pub package: ObjectID,
}

/// Upgrade info for the linkage table. Matches `sui_types::move_package::UpgradeInfo`.
#[derive(Debug, PartialEq, Eq, Hash, Clone, Serialize, Deserialize)]
pub struct UpgradeInfo {
    pub upgraded_id: ObjectID,
    pub upgraded_version: SequenceNumber,
}

/// Object ownership. Variant order must match `sui_types::object::Owner`.
#[derive(Debug, PartialEq, Eq, Hash, Clone, Serialize, Deserialize)]
pub enum Owner {
    AddressOwner(SuiAddress),
    ObjectOwner(SuiAddress),
    Shared {
        initial_shared_version: SequenceNumber,
    },
    Immutable,
    ConsensusAddressOwner {
        start_version: SequenceNumber,
        owner: SuiAddress,
    },
}

#[derive(Debug, Hash, PartialEq, Eq, Clone, Serialize, Deserialize)]
pub struct AuthenticatorStateUpdate {
    pub epoch: u64,
    pub round: u64,
    pub new_active_jwks: Vec<ActiveJwk>,
    pub authenticator_obj_initial_shared_version: SequenceNumber,
}

#[derive(Debug, Hash, PartialEq, Eq, Clone, Serialize, Deserialize)]
pub struct ActiveJwk {
    pub id: JwkId,
    pub jwk: JWK,
    pub epoch: u64,
}

#[derive(Debug, Hash, PartialEq, Eq, Clone, Serialize, Deserialize)]
pub struct JwkId {
    pub iss: String,
    pub kid: String,
}

#[derive(Debug, Hash, PartialEq, Eq, Clone, Serialize, Deserialize)]
pub struct JWK {
    pub kty: String,
    pub e: String,
    pub n: String,
    pub alg: String,
}

#[derive(Debug, Hash, PartialEq, Eq, Clone, Serialize, Deserialize)]
pub struct RandomnessStateUpdate {
    pub epoch: u64,
    pub randomness_round: u64,
    pub random_bytes: Vec<u8>,
    pub randomness_obj_initial_shared_version: SequenceNumber,
}

#[derive(Debug, PartialEq, Eq, Hash, Clone, Serialize, Deserialize)]
pub struct ConsensusCommitPrologue {
    pub epoch: u64,
    pub round: u64,
    pub commit_timestamp_ms: u64,
}

#[derive(Debug, PartialEq, Eq, Hash, Clone, Serialize, Deserialize)]
pub struct ConsensusCommitPrologueV2 {
    pub epoch: u64,
    pub round: u64,
    pub commit_timestamp_ms: u64,
    pub consensus_commit_digest: ConsensusCommitDigest,
}

#[derive(Debug, PartialEq, Eq, Hash, Clone, Serialize, Deserialize)]
pub struct ConsensusCommitPrologueV3 {
    pub epoch: u64,
    pub round: u64,
    pub sub_dag_index: Option<u64>,
    pub commit_timestamp_ms: u64,
    pub consensus_commit_digest: ConsensusCommitDigest,
    pub consensus_determined_version_assignments: ConsensusDeterminedVersionAssignments,
}

#[derive(Debug, PartialEq, Eq, Hash, Clone, Serialize, Deserialize)]
pub struct ConsensusCommitPrologueV4 {
    pub epoch: u64,
    pub round: u64,
    pub sub_dag_index: Option<u64>,
    pub commit_timestamp_ms: u64,
    pub consensus_commit_digest: ConsensusCommitDigest,
    pub consensus_determined_version_assignments: ConsensusDeterminedVersionAssignments,
    pub additional_state_digest: AdditionalConsensusStateDigest,
}

/// Consensus-determined version assignments for cancelled transactions.
///
/// Variant order must match `sui_types::messages_consensus::ConsensusDeterminedVersionAssignments`.
#[derive(Debug, PartialEq, Eq, Hash, Clone, Serialize, Deserialize)]
pub enum ConsensusDeterminedVersionAssignments {
    CancelledTransactions(Vec<(TransactionDigest, Vec<(ObjectID, SequenceNumber)>)>),
    CancelledTransactionsV2(
        Vec<(TransactionDigest, Vec<(ConsensusObjectSequenceKey, SequenceNumber)>)>,
    ),
}

/// Type alias matching `sui_types::base_types::ConsensusObjectSequenceKey`.
pub type ConsensusObjectSequenceKey = (ObjectID, SequenceNumber);

#[derive(Debug, PartialEq, Eq, Hash, Clone, Serialize, Deserialize)]
pub enum EndOfEpochTransactionKind {
    ChangeEpoch(ChangeEpoch),
    AuthenticatorStateCreate,
    AuthenticatorStateExpire(AuthenticatorStateExpire),
    RandomnessStateCreate,
    DenyListStateCreate,
    BridgeStateCreate(ChainIdentifier),
    BridgeCommitteeInit(SequenceNumber),
    StoreExecutionTimeObservations(StoredExecutionTimeObservations),
    AccumulatorRootCreate,
    CoinRegistryCreate,
    DisplayRegistryCreate,
    AddressAliasStateCreate,
    WriteAccumulatorStorageCost(WriteAccumulatorStorageCost),
}

#[derive(Debug, Hash, PartialEq, Eq, Clone, Serialize, Deserialize)]
pub struct AuthenticatorStateExpire {
    pub min_epoch: u64,
    pub authenticator_obj_initial_shared_version: SequenceNumber,
}

#[derive(Debug, Hash, PartialEq, Eq, Clone, Serialize, Deserialize)]
pub enum StoredExecutionTimeObservations {
    V1(Vec<(ExecutionTimeObservationKey, Vec<(AuthorityName, Duration)>)>),
}

/// Execution time observation key. Variant order must match
/// `sui_types::execution::ExecutionTimeObservationKey`.
#[derive(Debug, Hash, PartialEq, Eq, Clone, Serialize, Deserialize)]
pub enum ExecutionTimeObservationKey {
    MoveEntryPoint {
        package: ObjectID,
        module: String,
        function: String,
        type_arguments: Vec<TypeInput>,
    },
    TransferObjects,
    SplitCoins,
    MergeCoins,
    Publish,
    MakeMoveVec,
    Upgrade,
}

/// Authority name is a BLS12381 min-sig public key (96 bytes).
/// Wraps `[u8; 96]` with custom serde because serde doesn't support arrays > 32 by default.
#[derive(Debug, Hash, PartialEq, Eq, Clone, Copy)]
pub struct AuthorityName(pub [u8; 96]);

impl Serialize for AuthorityName {
    fn serialize<S>(&self, serializer: S) -> core::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for AuthorityName {
    fn deserialize<D>(deserializer: D) -> core::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct AuthNameVisitor;

        impl<'de> serde::de::Visitor<'de> for AuthNameVisitor {
            type Value = AuthorityName;

            fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                write!(f, "96 bytes for BLS12381 public key")
            }

            fn visit_bytes<E: serde::de::Error>(
                self,
                v: &[u8],
            ) -> core::result::Result<AuthorityName, E> {
                if v.len() != 96 {
                    return Err(E::custom("invalid AuthorityName length"));
                }
                let mut buf = [0u8; 96];
                buf.copy_from_slice(v);
                Ok(AuthorityName(buf))
            }

            fn visit_byte_buf<E: serde::de::Error>(
                self,
                v: Vec<u8>,
            ) -> core::result::Result<AuthorityName, E> {
                self.visit_bytes(&v)
            }
        }

        deserializer.deserialize_bytes(AuthNameVisitor)
    }
}

#[derive(Debug, Hash, PartialEq, Eq, Clone, Copy, Serialize, Deserialize)]
pub struct Duration {
    pub secs: u64,
    pub nanos: u32,
}

#[derive(Debug, Hash, PartialEq, Eq, Clone, Serialize, Deserialize)]
pub struct WriteAccumulatorStorageCost {
    pub storage_cost: u64,
}

pub type AdditionalConsensusStateDigest = ConsensusCommitDigest;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_empty_programmable() {
        let kind = TransactionKind::empty_programmable();
        assert!(kind.is_programmable_tx());
        assert!(!kind.is_system_tx());
    }

    #[test]
    fn test_programmable_transaction() {
        let ptx = ProgrammableTransaction::empty();
        assert!(ptx.inputs().is_empty());
        assert!(ptx.commands().is_empty());
    }
}
