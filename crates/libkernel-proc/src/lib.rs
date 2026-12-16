//! Process identity and capability types.
//!
//! This module provides the fundamental types for process credentials:
//! user/group identifiers ([`ids`]) and Linux-compatible capabilities
//! ([`caps`]).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod caps;
pub mod ids;
