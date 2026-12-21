//! Dynamic value representation for the bounded ZCP Lua subset.

use alloc::collections::BTreeMap;
use alloc::string::String;
use core::fmt;

/// Overhead charged per table entry for memory-limit accounting.
pub const ZCP_TABLE_ENTRY_OVERHEAD: usize = 64;
/// Base overhead charged for a `ZcpValue` slot.
pub const ZCP_VALUE_BASE_BYTES: usize = 32;

/// Ordered key allowed inside a ZCP Lua table.
///
/// Using `BTreeMap` guarantees deterministic iteration order and eliminates
/// hash-collision DoS vectors inside kernel execution.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ZcpKey {
    /// Boolean table key.
    Bool(bool),
    /// 64-bit signed integer table key (1-based for array sequences).
    Int(i64),
    /// UTF-8 string table key.
    Str(String),
}

impl ZcpKey {
    /// Convert this key back into a [`ZcpValue`].
    pub fn to_value(&self) -> ZcpValue {
        match self {
            Self::Bool(b) => ZcpValue::Bool(*b),
            Self::Int(i) => ZcpValue::Int(*i),
            Self::Str(s) => ZcpValue::Str(s.clone()),
        }
    }

    /// Approximate heap bytes owned by this key.
    pub fn approx_bytes(&self) -> usize {
        match self {
            Self::Bool(_) | Self::Int(_) => ZCP_VALUE_BASE_BYTES,
            Self::Str(s) => ZCP_VALUE_BASE_BYTES.saturating_add(s.len()),
        }
    }
}

/// Runtime value in the ZCP Lua 5.2 subset.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ZcpValue {
    /// Lua `nil`.
    Nil,
    /// Lua boolean.
    Bool(bool),
    /// Signed 64-bit integer (OpenZFS ZCP operates on integer arithmetic).
    Int(i64),
    /// UTF-8 string value.
    Str(String),
    /// Ordered associative table / sequence.
    Table(BTreeMap<ZcpKey, ZcpValue>),
    /// Handle to a compiled closure/function stored in the evaluator's table.
    Function(usize),
}

impl ZcpValue {
    /// Create an empty Lua table.
    #[inline]
    pub const fn empty_table() -> Self {
        Self::Table(BTreeMap::new())
    }

    /// Lua truthiness: only `nil` and `false` are falsy (`0` and `""` are truthy).
    #[inline]
    pub const fn is_truthy(&self) -> bool {
        !matches!(self, Self::Nil | Self::Bool(false))
    }

    /// Lua `type(v)` string.
    #[inline]
    pub const fn type_name(&self) -> &'static str {
        match self {
            Self::Nil => "nil",
            Self::Bool(_) => "boolean",
            Self::Int(_) => "number",
            Self::Str(_) => "string",
            Self::Table(_) => "table",
            Self::Function(_) => "function",
        }
    }

    /// Try converting this value into a valid table key (`nil` is rejected).
    pub fn to_key(&self) -> Option<ZcpKey> {
        match self {
            Self::Bool(b) => Some(ZcpKey::Bool(*b)),
            Self::Int(i) => Some(ZcpKey::Int(*i)),
            Self::Str(s) => Some(ZcpKey::Str(s.clone())),
            Self::Nil | Self::Table(_) | Self::Function(_) => None,
        }
    }

    /// Compute the Lua sequence length `#t` for tables or byte length for strings.
    pub fn lua_len(&self) -> Option<i64> {
        match self {
            Self::Str(s) => i64::try_from(s.len()).ok(),
            Self::Table(map) => {
                let mut n = 0i64;
                while let Some(next) = n.checked_add(1) {
                    if map.contains_key(&ZcpKey::Int(next)) {
                        n = next;
                    } else {
                        break;
                    }
                }
                Some(n)
            }
            _ => None,
        }
    }

    /// Conservative tracked memory estimate for quota charging.
    pub fn approx_bytes(&self) -> usize {
        match self {
            Self::Nil | Self::Bool(_) | Self::Int(_) | Self::Function(_) => ZCP_VALUE_BASE_BYTES,
            Self::Str(s) => ZCP_VALUE_BASE_BYTES.saturating_add(s.len()),
            Self::Table(map) => {
                let mut total = ZCP_VALUE_BASE_BYTES;
                for (k, v) in map {
                    total = total
                        .saturating_add(ZCP_TABLE_ENTRY_OVERHEAD)
                        .saturating_add(k.approx_bytes())
                        .saturating_add(v.approx_bytes());
                }
                total
            }
        }
    }
}

impl fmt::Display for ZcpValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Nil => write!(f, "nil"),
            Self::Bool(b) => write!(f, "{b}"),
            Self::Int(i) => write!(f, "{i}"),
            Self::Str(s) => write!(f, "{s}"),
            Self::Table(map) => write!(f, "table({})", map.len()),
            Self::Function(id) => write!(f, "function({id})"),
        }
    }
}
