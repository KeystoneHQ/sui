// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Core transaction types for Sui, optimized for no_std + alloc environments.
//!
//! This crate provides minimal, lightweight transaction data structures suitable for
//! embedded environments like firmware, edge devices, and other resource-constrained systems.
//!
//! # Features
//! - `std` (default): Full standard library support
//! - `alloc`: no_std with allocator support (for heap allocation)
//!
//! # Example
//! ```ignore
//! // In Cargo.toml for embedded environments:
//! [dependencies]
//! sui-transaction-types-core = { version = "0.1", default-features = false, features = ["alloc"] }
//! ```

#![cfg_attr(not(feature = "std"), no_std)]
#![warn(
    future_incompatible,
    nonstandard_style,
    rust_2018_idioms,
    rust_2021_compatibility
)]

extern crate alloc;

use serde::{Deserialize, Serialize};

pub mod address;
pub mod digest;
pub mod gas;
pub mod transaction_data;
pub mod transaction_kind;

// Re-export commonly used types
pub use address::SuiAddress;
pub use digest::{
    ChainIdentifier, CheckpointDigest, ConsensusCommitDigest, DIGEST_LENGTH, ObjectDigest,
    SequenceNumber, TransactionDigest,
};
pub use gas::{GasData, ObjectID, ObjectRef, object_ref};
pub use transaction_data::{TransactionData, TransactionDataV1, TransactionExpiration};
pub use transaction_kind::{
    Argument, CallArg, Command, ConsensusObjectSequenceKey, Data, ExecutionTimeObservationKey,
    MoveObject, MoveObjectType, MoveObjectType_, MovePackage, ObjectArg, Owner,
    ProgrammableMoveCall, ProgrammableTransaction, SharedObjectMutability, StructInput, StructTag,
    TransactionKind, TypeInput, TypeTag, TypeOrigin, UpgradeInfo,
};

/// Error type for this crate
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Error {
    /// Serialization/deserialization error
    SerdeError(alloc::string::String),
    /// Invalid input
    InvalidInput(alloc::string::String),
    /// Other errors
    Other(alloc::string::String),
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::SerdeError(msg) => write!(f, "Serde error: {}", msg),
            Error::InvalidInput(msg) => write!(f, "Invalid input: {}", msg),
            Error::Other(msg) => write!(f, "Error: {}", msg),
        }
    }
}

pub type Result<T> = core::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_error_display() {
        let err = Error::InvalidInput("test".into());
        let rendered = alloc::format!("{}", err);
        assert_eq!(rendered, "Invalid input: test");
    }
}
