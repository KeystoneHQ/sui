// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use crate::address::SuiAddress;
use crate::digest::{ObjectDigest, SequenceNumber};
use serde::{Deserialize, Serialize};

pub type ObjectID = SuiAddress;
pub type ObjectRef = (ObjectID, SequenceNumber, ObjectDigest);

pub fn object_ref(object_id: ObjectID, version: SequenceNumber, digest: ObjectDigest) -> ObjectRef {
    (object_id, version, digest)
}

/// Gas data for a transaction
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GasData {
    /// The list of gas payment objects
    #[serde(default)]
    pub payment: alloc::vec::Vec<ObjectRef>,
    /// The owner (sponsor) of the gas object
    pub owner: SuiAddress,
    /// The price unit for this transaction (in MIST)
    pub price: u64,
    /// The gas budget for this transaction (in units)
    pub budget: u64,
}

impl GasData {
    pub fn new(
        payment: alloc::vec::Vec<ObjectRef>,
        owner: SuiAddress,
        price: u64,
        budget: u64,
    ) -> Self {
        Self {
            payment,
            owner,
            price,
            budget,
        }
    }

    /// Create a new GasData with a single payment object
    pub fn new_with_single_payment(
        payment: ObjectRef,
        owner: SuiAddress,
        price: u64,
        budget: u64,
    ) -> Self {
        let payments = alloc::vec![payment];
        Self {
            payment: payments,
            owner,
            price,
            budget,
        }
    }

    /// Get the gas owner
    pub fn owner(&self) -> SuiAddress {
        self.owner
    }

    /// Get the gas price
    pub fn price(&self) -> u64 {
        self.price
    }

    /// Get the gas budget
    pub fn budget(&self) -> u64 {
        self.budget
    }

    /// Get the payment objects
    pub fn payment(&self) -> &[ObjectRef] {
        &self.payment
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_gas_data_creation() {
        let owner = SuiAddress::ZERO;
        let payment = object_ref(SuiAddress::ZERO, SequenceNumber::new(1), ObjectDigest::MIN);
        let gas_data = GasData::new_with_single_payment(payment, owner, 100, 1_000_000);

        assert_eq!(gas_data.price(), 100);
        assert_eq!(gas_data.owner(), owner);
        assert_eq!(gas_data.budget(), 1_000_000);
        assert_eq!(gas_data.payment().len(), 1);
    }
}
