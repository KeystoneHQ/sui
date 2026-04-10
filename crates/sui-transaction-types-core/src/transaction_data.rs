// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use crate::address::SuiAddress;
use crate::digest::ChainIdentifier;
use crate::gas::GasData;
use crate::transaction_kind::TransactionKind;
use serde::{Deserialize, Serialize};

/// Transaction expiration time specification
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum TransactionExpiration {
    /// No expiration, transaction can be executed at any time
    #[default]
    None,
    /// Transaction expires at this epoch (exclusive)
    Epoch(u64),
    /// Transaction is valid only within the specified chain/epoch window.
    ValidDuring {
        min_epoch: Option<u64>,
        max_epoch: Option<u64>,
        min_timestamp: Option<u64>,
        max_timestamp: Option<u64>,
        chain: ChainIdentifier,
        nonce: u32,
    },
}

impl TransactionExpiration {
    pub fn is_expired(&self, current_epoch: u64) -> bool {
        match self {
            TransactionExpiration::None => false,
            TransactionExpiration::Epoch(epoch) => current_epoch >= *epoch,
            TransactionExpiration::ValidDuring {
                min_epoch,
                max_epoch,
                ..
            } => {
                min_epoch.is_some_and(|epoch| current_epoch < epoch)
                    || max_epoch.is_some_and(|epoch| current_epoch > epoch)
            }
        }
    }
}

/// Versioned transaction data
#[derive(Debug, PartialEq, Eq, Clone, Serialize, Deserialize)]
pub enum TransactionData {
    /// Version 1 of transaction data
    V1(TransactionDataV1),
}

impl TransactionData {
    /// Get the V1 representation
    pub fn as_v1(&self) -> &TransactionDataV1 {
        match self {
            TransactionData::V1(v1) => v1,
        }
    }

    /// Create a new transaction
    pub fn new(
        kind: TransactionKind,
        sender: SuiAddress,
        gas_data: GasData,
        expiration: TransactionExpiration,
    ) -> Self {
        TransactionData::V1(TransactionDataV1 {
            kind,
            sender,
            gas_data,
            expiration,
        })
    }

    /// Get the sender
    pub fn sender(&self) -> SuiAddress {
        self.as_v1().sender
    }

    /// Get the gas data
    pub fn gas_data(&self) -> &GasData {
        &self.as_v1().gas_data
    }

    /// Get the transaction kind
    pub fn kind(&self) -> &TransactionKind {
        &self.as_v1().kind
    }

    /// Get the expiration
    pub fn expiration(&self) -> &TransactionExpiration {
        &self.as_v1().expiration
    }
}

/// Transaction data V1
#[derive(Debug, PartialEq, Eq, Clone, Serialize, Deserialize)]
pub struct TransactionDataV1 {
    /// The transaction kind (e.g., ProgrammableTransaction, ChangeEpoch, etc.)
    pub kind: TransactionKind,
    /// The address of the sender
    pub sender: SuiAddress,
    /// The gas data
    pub gas_data: GasData,
    /// The transaction expiration
    pub expiration: TransactionExpiration,
}

impl TransactionDataV1 {
    pub fn new(
        kind: TransactionKind,
        sender: SuiAddress,
        gas_data: GasData,
        expiration: TransactionExpiration,
    ) -> Self {
        Self {
            kind,
            sender,
            gas_data,
            expiration,
        }
    }

    pub fn sender(&self) -> SuiAddress {
        self.sender
    }

    pub fn gas_owner(&self) -> SuiAddress {
        self.gas_data.owner()
    }

    pub fn gas_price(&self) -> u64 {
        self.gas_data.price()
    }

    pub fn gas_budget(&self) -> u64 {
        self.gas_data.budget()
    }

    pub fn kind(&self) -> &TransactionKind {
        &self.kind
    }

    pub fn expiration(&self) -> &TransactionExpiration {
        &self.expiration
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::digest::{ObjectDigest, SequenceNumber};
    use crate::gas::object_ref;
    use crate::transaction_kind::{CallArg, TransactionKind};
    use alloc::vec::Vec;

    #[derive(Debug, Deserialize)]
    struct IntentMessage<T> {
        intent: [u8; 3],
        value: T,
    }

    #[test]
    fn test_transaction_expiration_none() {
        let exp = TransactionExpiration::None;
        assert!(!exp.is_expired(0));
        assert!(!exp.is_expired(100));
    }

    #[test]
    fn test_transaction_expiration_epoch() {
        let exp = TransactionExpiration::Epoch(10);
        assert!(!exp.is_expired(9));
        assert!(exp.is_expired(10));
        assert!(exp.is_expired(11));
    }

    #[test]
    fn test_transaction_data_creation() {
        let sender = SuiAddress::ZERO;
        let owner = SuiAddress::ZERO;
        let payment = object_ref(SuiAddress::ZERO, SequenceNumber::new(1), ObjectDigest::MIN);
        let gas_data = GasData::new_with_single_payment(payment, owner, 100, 1_000_000);
        let kind = TransactionKind::empty_programmable();

        let tx = TransactionData::new(kind, sender, gas_data, TransactionExpiration::None);
        assert_eq!(tx.sender(), sender);
        assert_eq!(tx.gas_data().price(), 100);
    }

    #[test]
    fn test_parse_valid_during_intent_message() {
        let bytes = decode_hex(
            "00000000000100203834b40abc2ec8d6822a7bcc1bba08c9a05f071a80603a1dde978c2aeafe2dad010101000100002bfcba587d296b747dca3e7e42a2ed6686cfe435b4e399bc2f4b96eb8b1c78ba028c6b3ae412eaae7326b259f1a2b53b6def4d3316a4381ccbfa47c5ff21f801a0f1c188230000000020c0d2ab0e7c117370305783826bbdd4460e47268cf9f48fadb4e6bcb26f5b28b7328d5e9ff8ebad9574f6aa65aa6e60a469efd2c8bc0525e1f272418a164bb836f2c188230000000020ff4799b923f01f5fa1a2add3827e72df9b02cff1344881f4a1de90437a6895d12bfcba587d296b747dca3e7e42a2ed6686cfe435b4e399bc2f4b96eb8b1c78ba2d02000000000000f0122000000000000201420400000000000001430400000000000000002035834a8ac17ca48fb14ac8f99c17c98747e95dd07294ae41a46b382246a4499bc520ad24",
        );

        let parsed = bcs::from_bytes::<IntentMessage<TransactionData>>(&bytes)
            .expect("latest Sui ValidDuring intent bytes should parse");
        assert_eq!(parsed.intent, [0, 0, 0]);

        let TransactionData::V1(v1) = parsed.value;
        let TransactionKind::ProgrammableTransaction(ptb) = v1.kind else {
            panic!("expected programmable transaction");
        };
        assert_eq!(ptb.inputs.len(), 1);
        assert!(matches!(ptb.inputs[0], CallArg::Pure(_)));
        assert!(matches!(
            v1.expiration,
            TransactionExpiration::ValidDuring {
                min_epoch: Some(1090),
                max_epoch: Some(1091),
                nonce: 615_325_893,
                ..
            }
        ));
    }

    #[test]
    fn test_parse_transfer_objects_intent_message() {
        let bytes = decode_hex(
            "000000000002002086ac6179ca6ad9a7b1ccb47202d06ae09a131e66309944922af9c73d3c203b660100d833a8eabc697a0b2e23740aca7be9b0b9e1560a39d2f390cf2534e94429f91ced0c00000000000020190ca0d64215ac63f50dbffa47563404182304e0c10ea30b5e4d671b7173a34c0101010101000100000e4d9313fb5b3f166bb6f2aea587edbe21fb1c094472ccd002f34b9d0633c71901280f4809b93ed87cc06f3397cd42a800a1034316e80d05443bce08e810817a96f50c0000000000002051c8eb5d437fb66c8d296e1cdf446c91be29fbc89f8430a2407acb0179a503880e4d9313fb5b3f166bb6f2aea587edbe21fb1c094472ccd002f34b9d0633c719e803000000000000d00700000000000000",
        );

        let parsed = bcs::from_bytes::<IntentMessage<TransactionData>>(&bytes)
            .expect("TransferObjects intent should parse");
        assert_eq!(parsed.intent, [0, 0, 0]);

        let TransactionData::V1(v1) = parsed.value;
        let TransactionKind::ProgrammableTransaction(ptb) = v1.kind else {
            panic!("expected programmable transaction");
        };
        assert_eq!(ptb.inputs.len(), 2);
        assert!(matches!(ptb.inputs[0], CallArg::Pure(_)));
        assert!(matches!(
            ptb.inputs[1],
            CallArg::Object(crate::transaction_kind::ObjectArg::ImmOrOwnedObject(_))
        ));
        assert_eq!(ptb.commands.len(), 1);
        assert!(matches!(
            ptb.commands[0],
            crate::transaction_kind::Command::TransferObjects(_, _)
        ));
        assert_eq!(v1.gas_data.budget(), 2000);
        assert_eq!(v1.gas_data.price(), 1000);
        assert!(matches!(v1.expiration, TransactionExpiration::None));
    }

    #[test]
    fn test_parse_move_call_intent_message() {
        let bytes = decode_hex(
            "0000000000020100d833a8eabc697a0b2e23740aca7be9b0b9e1560a39d2f390cf2534e94429f91ced0c00000000000020190ca0d64215ac63f50dbffa47563404182304e0c10ea30b5e4d671b7173a34c00090140420f000000000001000000000000000000000000000000000000000000000000000000000000000002037061790973706c69745f76656301070000000000000000000000000000000000000000000000000000000000000002037375690353554900020100000101000e4d9313fb5b3f166bb6f2aea587edbe21fb1c094472ccd002f34b9d0633c71901280f4809b93ed87cc06f3397cd42a800a1034316e80d05443bce08e810817a96f50c0000000000002051c8eb5d437fb66c8d296e1cdf446c91be29fbc89f8430a2407acb0179a503880e4d9313fb5b3f166bb6f2aea587edbe21fb1c094472ccd002f34b9d0633c719e803000000000000e80300000000000000",
        );

        let parsed = bcs::from_bytes::<IntentMessage<TransactionData>>(&bytes)
            .expect("MoveCall intent should parse");
        assert_eq!(parsed.intent, [0, 0, 0]);

        let TransactionData::V1(v1) = parsed.value;
        let TransactionKind::ProgrammableTransaction(ptb) = v1.kind else {
            panic!("expected programmable transaction");
        };
        assert_eq!(ptb.inputs.len(), 2);
        assert_eq!(ptb.commands.len(), 1);
        match &ptb.commands[0] {
            crate::transaction_kind::Command::MoveCall(call) => {
                assert_eq!(call.module, "pay");
                assert_eq!(call.function, "split_vec");
                assert_eq!(call.type_arguments.len(), 1);
            }
            other => panic!("expected MoveCall, got {:?}", other),
        }
        assert_eq!(v1.gas_data.budget(), 1000);
        assert_eq!(v1.gas_data.price(), 1000);
    }

    #[test]
    fn test_parse_split_coins_intent_message() {
        let bytes = decode_hex(
            "00000000000200201ff915a5e9e32fdbe0135535b6c69a00a9809aaf7f7c0275d3239ca79db20d6400081027000000000000020200010101000101020000010000ebe623e33b7307f1350f8934beb3fb16baef0fc1b3f1b92868eec3944093886901a2e3e42930675d9571a467eb5d4b22553c93ccb84e9097972e02c490b4e7a22ab73200000000000020176c4727433105da34209f04ac3f22e192a2573d7948cb2fabde7d13a7f4f149ebe623e33b7307f1350f8934beb3fb16baef0fc1b3f1b92868eec39440938869e803000000000000640000000000000000",
        );

        let parsed = bcs::from_bytes::<IntentMessage<TransactionData>>(&bytes)
            .expect("SplitCoins intent should parse");
        assert_eq!(parsed.intent, [0, 0, 0]);

        let TransactionData::V1(v1) = parsed.value;
        let TransactionKind::ProgrammableTransaction(ptb) = v1.kind else {
            panic!("expected programmable transaction");
        };
        assert_eq!(ptb.inputs.len(), 2);
        assert_eq!(ptb.commands.len(), 2);
        assert!(matches!(
            ptb.commands[0],
            crate::transaction_kind::Command::SplitCoins(
                crate::transaction_kind::Argument::GasCoin,
                _
            )
        ));
        assert!(matches!(
            ptb.commands[1],
            crate::transaction_kind::Command::TransferObjects(_, _)
        ));
        assert_eq!(v1.gas_data.budget(), 100);
        assert_eq!(v1.gas_data.price(), 1000);
    }

    fn decode_hex(hex: &str) -> Vec<u8> {
        assert_eq!(hex.len() % 2, 0);
        hex.as_bytes()
            .chunks_exact(2)
            .map(|chunk| (hex_nibble(chunk[0]) << 4) | hex_nibble(chunk[1]))
            .collect()
    }

    fn hex_nibble(byte: u8) -> u8 {
        match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'f' => byte - b'a' + 10,
            b'A'..=b'F' => byte - b'A' + 10,
            _ => panic!("invalid hex byte"),
        }
    }
}
