// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use core::fmt;
use serde::de::{Error as DeError, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Length of a transaction digest in bytes (SHA256 = 32 bytes)
pub const DIGEST_LENGTH: usize = 32;

/// A transaction digest uniquely identifies a transaction
#[derive(Eq, PartialEq, Ord, PartialOrd, Clone, Copy, Hash, Default, Debug)]
pub struct TransactionDigest([u8; DIGEST_LENGTH]);

impl TransactionDigest {
    /// Create a zero digest
    pub const ZERO: Self = Self([0u8; DIGEST_LENGTH]);

    /// Create a digest from bytes
    pub const fn new(bytes: [u8; DIGEST_LENGTH]) -> Self {
        Self(bytes)
    }

    /// Get the inner byte array
    pub fn inner(&self) -> &[u8; DIGEST_LENGTH] {
        &self.0
    }

    /// Convert into the inner byte array
    pub fn into_inner(self) -> [u8; DIGEST_LENGTH] {
        self.0
    }

    /// Get as a slice
    pub fn as_slice(&self) -> &[u8] {
        &self.0[..]
    }

    /// Try to create from a byte slice
    pub fn from_bytes(bytes: &[u8]) -> crate::Result<Self> {
        if bytes.len() != DIGEST_LENGTH {
            return Err(crate::Error::InvalidInput(alloc::format!(
                "Invalid digest length: expected {}, got {}",
                DIGEST_LENGTH,
                bytes.len()
            )));
        }
        let mut arr = [0u8; DIGEST_LENGTH];
        arr.copy_from_slice(bytes);
        Ok(Self(arr))
    }
}

/// Object digest
#[derive(Eq, PartialEq, Ord, PartialOrd, Clone, Copy, Hash, Default, Debug)]
pub struct ObjectDigest([u8; DIGEST_LENGTH]);

impl ObjectDigest {
    /// Special digest value for the minimum valid object digest
    pub const MIN: Self = Self([0u8; DIGEST_LENGTH]);

    /// Create an object digest from bytes
    pub const fn new(bytes: [u8; DIGEST_LENGTH]) -> Self {
        Self(bytes)
    }

    pub fn inner(&self) -> &[u8; DIGEST_LENGTH] {
        &self.0
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.0[..]
    }

    pub fn from_bytes(bytes: &[u8]) -> crate::Result<Self> {
        if bytes.len() != DIGEST_LENGTH {
            return Err(crate::Error::InvalidInput(alloc::format!(
                "Invalid digest length: expected {}, got {}",
                DIGEST_LENGTH,
                bytes.len()
            )));
        }
        let mut arr = [0u8; DIGEST_LENGTH];
        arr.copy_from_slice(bytes);
        Ok(Self(arr))
    }
}

/// Checkpoint digest used inside chain identifiers.
#[derive(Eq, PartialEq, Ord, PartialOrd, Clone, Hash, Default, Debug)]
pub struct CheckpointDigest([u8; DIGEST_LENGTH]);

impl CheckpointDigest {
    pub const ZERO: Self = Self([0u8; DIGEST_LENGTH]);

    pub const fn new(bytes: [u8; DIGEST_LENGTH]) -> Self {
        Self(bytes)
    }

    pub fn inner(&self) -> &[u8; DIGEST_LENGTH] {
        &self.0
    }
}

/// Network identifier carried by `TransactionExpiration::ValidDuring`.
#[derive(Eq, PartialEq, Ord, PartialOrd, Clone, Hash, Default, Debug, Serialize, Deserialize)]
pub struct ChainIdentifier(CheckpointDigest);

impl ChainIdentifier {
    pub fn new(digest: CheckpointDigest) -> Self {
        Self(digest)
    }

    pub fn inner(&self) -> &CheckpointDigest {
        &self.0
    }
}

pub type ConsensusCommitDigest = TransactionDigest;

macro_rules! impl_digest_serde {
    ($name:ident) => {
        impl Serialize for $name {
            fn serialize<S>(&self, serializer: S) -> core::result::Result<S::Ok, S::Error>
            where
                S: Serializer,
            {
                if serializer.is_human_readable() {
                    let encoded = base58_encode(&self.0);
                    serializer.serialize_str(&encoded)
                } else {
                    serializer.serialize_bytes(&self.0)
                }
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D>(deserializer: D) -> core::result::Result<Self, D::Error>
            where
                D: Deserializer<'de>,
            {
                if deserializer.is_human_readable() {
                    let s = <&str>::deserialize(deserializer)?;
                    let bytes = base58_decode(s).map_err(DeError::custom)?;
                    digest_from_bytes(&bytes).map(Self).map_err(DeError::custom)
                } else {
                    struct DigestVisitor;

                    impl<'de> Visitor<'de> for DigestVisitor {
                        type Value = [u8; DIGEST_LENGTH];

                        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                            write!(formatter, "a {DIGEST_LENGTH}-byte digest")
                        }

                        fn visit_bytes<E>(
                            self,
                            value: &[u8],
                        ) -> core::result::Result<Self::Value, E>
                        where
                            E: DeError,
                        {
                            digest_from_bytes(value).map_err(E::custom)
                        }

                        fn visit_byte_buf<E>(
                            self,
                            value: alloc::vec::Vec<u8>,
                        ) -> core::result::Result<Self::Value, E>
                        where
                            E: DeError,
                        {
                            digest_from_bytes(&value).map_err(E::custom)
                        }
                    }

                    deserializer.deserialize_bytes(DigestVisitor).map(Self)
                }
            }
        }
    };
}

fn digest_from_bytes(bytes: &[u8]) -> core::result::Result<[u8; DIGEST_LENGTH], &'static str> {
    if bytes.len() != DIGEST_LENGTH {
        return Err("invalid digest length");
    }
    let mut digest = [0u8; DIGEST_LENGTH];
    digest.copy_from_slice(bytes);
    Ok(digest)
}

// --- Base58 encoding/decoding (Bitcoin alphabet) ---

const BASE58_ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

fn base58_encode(input: &[u8]) -> alloc::string::String {
    let leading_zeros = input.iter().take_while(|&&b| b == 0).count();

    let mut digits: alloc::vec::Vec<u8> = alloc::vec::Vec::new();
    for &byte in input {
        let mut carry = byte as u32;
        for d in &mut digits {
            carry += (*d as u32) << 8;
            *d = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }

    let mut result = alloc::vec::Vec::with_capacity(leading_zeros + digits.len());
    for _ in 0..leading_zeros {
        result.push(b'1');
    }
    for &d in digits.iter().rev() {
        result.push(BASE58_ALPHABET[d as usize]);
    }

    // Safety: all characters are ASCII
    unsafe { alloc::string::String::from_utf8_unchecked(result) }
}

fn base58_decode(input: &str) -> core::result::Result<alloc::vec::Vec<u8>, &'static str> {
    let leading_ones = input.bytes().take_while(|&b| b == b'1').count();

    let mut digits: alloc::vec::Vec<u8> = alloc::vec::Vec::new();
    for byte in input.bytes() {
        let value = BASE58_ALPHABET
            .iter()
            .position(|&c| c == byte)
            .ok_or("invalid base58 character")? as u32;
        let mut carry = value;
        for d in &mut digits {
            carry += (*d as u32) * 58;
            *d = (carry & 0xff) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            digits.push((carry & 0xff) as u8);
            carry >>= 8;
        }
    }

    let mut result = alloc::vec::Vec::with_capacity(leading_ones + digits.len());
    for _ in 0..leading_ones {
        result.push(0);
    }
    for &d in digits.iter().rev() {
        result.push(d);
    }

    Ok(result)
}

impl_digest_serde!(TransactionDigest);
impl_digest_serde!(ObjectDigest);
impl_digest_serde!(CheckpointDigest);

/// Sequence number (version)
#[derive(
    Eq, PartialEq, Ord, PartialOrd, Clone, Copy, Hash, Default, Debug, Serialize, Deserialize,
)]
pub struct SequenceNumber(u64);

impl SequenceNumber {
    pub const fn new(seq: u64) -> Self {
        Self(seq)
    }

    pub fn inner(&self) -> u64 {
        self.0
    }

    pub fn next(&self) -> Self {
        Self(self.0 + 1)
    }

    pub fn saturating_sub(&self, other: u64) -> Self {
        Self(self.0.saturating_sub(other))
    }
}

#[cfg(feature = "std")]
impl core::fmt::Display for SequenceNumber {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{:#x}", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_transaction_digest_zero() {
        assert_eq!(TransactionDigest::ZERO.as_slice(), &[0u8; DIGEST_LENGTH]);
    }

    #[test]
    fn test_object_digest_from_bytes() {
        let bytes = [42u8; DIGEST_LENGTH];
        let digest = ObjectDigest::from_bytes(&bytes).unwrap();
        assert_eq!(digest.as_slice(), &bytes);
    }

    #[test]
    fn test_sequence_number_next() {
        let seq = SequenceNumber::new(5);
        assert_eq!(seq.next().inner(), 6);
    }
}
