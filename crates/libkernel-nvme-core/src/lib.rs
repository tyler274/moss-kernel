#![no_std]
#![forbid(unsafe_code)]

//! Pure-safe `no_std` NVMe core parsers and protocol state machines:
//!
//! - [`gpt`]: protective MBR (`0xEE`) and GUID Partition Table (GPT) parsing,
//!   header/array CRC32 validation, backup fallback, and overflow-free
//!   partition I/O bounds resolution.
//! - [`hmb`]: Host Memory Buffer (HMB) Identify Controller capability parsing,
//!   size negotiation, descriptor list encoding, and Admin Set Features
//!   (`FID = 0x0D`) command encoding.

extern crate alloc;

pub mod gpt;
pub mod hmb;
