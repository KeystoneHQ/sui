// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use core::fmt;
use serde::de::{Error as DeError, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Length of a Sui address in bytes
pub const SUI_ADDRESS_LENGTH: usize = 32;

/// A Sui address is a 32-byte value
#[derive(Eq, PartialEq, Ord, PartialOrd, Clone, Copy, Hash, Default, Debug)]
pub struct SuiAddress([u8; SUI_ADDRESS_LENGTH]);

impl Serialize for SuiAddress {
    fn serialize<S>(&self, serializer: S) -> core::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        if serializer.is_human_readable() {
            let mut hex_str = alloc::string::String::with_capacity(66);
            hex_str.push_str("0x");
            const HEX_CHARS: &[u8] = b"0123456789abcdef";
            for byte in self.0 {
                hex_str.push(HEX_CHARS[(byte >> 4) as usize] as char);
                hex_str.push(HEX_CHARS[(byte & 0x0f) as usize] as char);
            }
            serializer.serialize_str(&hex_str)
        } else {
            self.0.serialize(serializer)
        }
    }
}

impl<'de> Deserialize<'de> for SuiAddress {
    fn deserialize<D>(deserializer: D) -> core::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        if deserializer.is_human_readable() {
            struct HexVisitor;

            impl Visitor<'_> for HexVisitor {
                type Value = SuiAddress;

                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    write!(f, "a hex-encoded Sui address with optional 0x prefix")
                }

                fn visit_str<E: DeError>(self, v: &str) -> core::result::Result<SuiAddress, E> {
                    let v = v.strip_prefix("0x").unwrap_or(v);
                    if v.len() != SUI_ADDRESS_LENGTH * 2 {
                        return Err(E::custom("invalid address hex length"));
                    }
                    let mut bytes = [0u8; SUI_ADDRESS_LENGTH];
                    for (i, chunk) in v.as_bytes().chunks_exact(2).enumerate() {
                        bytes[i] = hex_nibble(chunk[0]).map_err(E::custom)? << 4
                            | hex_nibble(chunk[1]).map_err(E::custom)?;
                    }
                    Ok(SuiAddress(bytes))
                }
            }

            deserializer.deserialize_str(HexVisitor)
        } else {
            let bytes = <[u8; SUI_ADDRESS_LENGTH]>::deserialize(deserializer)?;
            Ok(SuiAddress(bytes))
        }
    }
}

fn hex_nibble(byte: u8) -> core::result::Result<u8, &'static str> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err("invalid hex character"),
    }
}

impl SuiAddress {
    /// Create a zero address
    pub const ZERO: Self = Self([0u8; SUI_ADDRESS_LENGTH]);

    /// Create a SuiAddress from a byte array
    pub const fn new(bytes: [u8; SUI_ADDRESS_LENGTH]) -> Self {
        Self(bytes)
    }

    /// Get the inner byte array
    pub fn inner(&self) -> &[u8; SUI_ADDRESS_LENGTH] {
        &self.0
    }

    /// Convert into the inner byte array
    pub fn into_inner(self) -> [u8; SUI_ADDRESS_LENGTH] {
        self.0
    }

    /// Get as a slice
    pub fn as_slice(&self) -> &[u8] {
        &self.0[..]
    }

    /// Try to create from a byte slice
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, crate::Error> {
        if bytes.len() != SUI_ADDRESS_LENGTH {
            return Err(crate::Error::InvalidInput(alloc::format!(
                "Invalid address length: expected {}, got {}",
                SUI_ADDRESS_LENGTH,
                bytes.len()
            )));
        }
        let mut arr = [0u8; SUI_ADDRESS_LENGTH];
        arr.copy_from_slice(bytes);
        Ok(Self(arr))
    }

    #[cfg(not(feature = "std"))]
    /// Get hex string representation (no_std version with fixed buffer)
    pub fn to_hex_string(&self) -> [u8; SUI_ADDRESS_LENGTH * 2] {
        const HEX_CHARS: &[u8] = b"0123456789abcdef";
        let mut result = [0u8; SUI_ADDRESS_LENGTH * 2];
        for (i, &byte) in self.0.iter().enumerate() {
            result[2 * i] = HEX_CHARS[(byte >> 4) as usize];
            result[2 * i + 1] = HEX_CHARS[(byte & 0x0f) as usize];
        }
        result
    }

    #[cfg(feature = "std")]
    /// Get hex string representation (std version)
    pub fn to_hex_string(&self) -> alloc::string::String {
        let mut result = alloc::string::String::with_capacity(SUI_ADDRESS_LENGTH * 2);
        const HEX_CHARS: &[u8] = b"0123456789abcdef";
        for byte in self.0 {
            result.push(HEX_CHARS[(byte >> 4) as usize] as char);
            result.push(HEX_CHARS[(byte & 0x0f) as usize] as char);
        }
        result
    }
}

#[cfg(feature = "std")]
impl core::fmt::Display for SuiAddress {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self.to_hex_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sui_address_zero() {
        assert_eq!(SuiAddress::ZERO.as_slice(), &[0u8; SUI_ADDRESS_LENGTH]);
    }

    #[test]
    fn test_sui_address_from_bytes() {
        let bytes = [42u8; SUI_ADDRESS_LENGTH];
        let addr = SuiAddress::from_bytes(&bytes).unwrap();
        assert_eq!(addr.as_slice(), &bytes);
    }

    #[test]
    fn test_sui_address_invalid_length() {
        let bytes = [42u8; 10];
        assert!(SuiAddress::from_bytes(&bytes).is_err());
    }
}
