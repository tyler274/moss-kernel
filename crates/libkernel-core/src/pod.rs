//! Plain Old Data trait, derive macro, blanket implementations, and safe
//! byte-conversion helpers.
//!
//! Types that implement [`Pod`] can be safely created from or viewed as raw
//! byte slices. This is useful for reading on-disk structures from block
//! devices and parsing fixed-layout binary headers.

use core::{mem, ptr, slice};

pub use moss_macros::Pod;

/// An unsafe trait indicating that a type is "Plain Old Data".
///
/// A type is `Pod` if it is a simple collection of bytes with no padding, no
/// invalid bit patterns, and no interior mutability. It can therefore be safely
/// copied from arbitrary initialized bytes and safely viewed as a byte slice.
///
/// Prefer `#[derive(Pod)]` for concrete structs; it verifies layout, field
/// bounds, and absence of padding at compile time.
///
/// # Safety
///
/// The implementor of this trait MUST guarantee that:
/// 1. The type has a fixed, known layout (`#[repr(C)]`, `#[repr(transparent)]`,
///    or `#[repr(C, packed)]`). The default Rust ABI is unstable.
/// 2. The type contains **no padding bytes**: every byte in `0..size_of::<Self>()`
///    is initialized for every valid instance of `Self`.
/// 3. All possible bit patterns for the type's size are valid instances of the
///    type. For example, `bool` is NOT `Pod` because only `0x00` and `0x01` are
///    valid.
/// 4. The type contains no interior mutability (`UnsafeCell` or wrappers over
///    it), so `&T -> &[u8]` cannot race or observe unsynchronized mutation.
pub unsafe trait Pod: Sized {}

// Blanket implementations for primitive types that are definitely Pod.
// SAFETY: ZST has zero bytes, no padding, no invalid bit patterns, and no
// interior mutability.
unsafe impl Pod for () {}
// SAFETY: Fixed-width integers have no padding, no interior mutability, and
// every bit pattern is valid.
unsafe impl Pod for u8 {}
unsafe impl Pod for u16 {}
unsafe impl Pod for u32 {}
unsafe impl Pod for u64 {}
unsafe impl Pod for u128 {}
unsafe impl Pod for usize {}
unsafe impl Pod for i8 {}
unsafe impl Pod for i16 {}
unsafe impl Pod for i32 {}
unsafe impl Pod for i64 {}
unsafe impl Pod for i128 {}
// SAFETY: `[T; N]` stores `N` contiguous `T` elements with no padding between
// elements; since `T: Pod`, all bytes are initialized, every bit pattern is
// valid, and there is no interior mutability.
unsafe impl<T: Pod, const N: usize> Pod for [T; N] {}

/// Returns a zero-initialized value of type `T`.
#[inline]
pub fn zeroed<T: Pod>() -> T {
    if mem::size_of::<T>() == 0 {
        // SAFETY: `T` is zero-sized, so reading 0 bytes from a properly aligned
        // dangling pointer does not access memory; `T: Pod` guarantees the
        // zero-sized value is valid.
        return unsafe { ptr::NonNull::<T>::dangling().read() };
    }
    // SAFETY: `T: Pod` guarantees the all-zero bit pattern is valid and fully
    // initializes all bytes of `T`.
    unsafe { mem::zeroed() }
}

/// Decodes a `T` from an exact-length byte slice, returning `None` if
/// `bytes.len() != size_of::<T>()`.
///
/// Handles arbitrary slice alignment safely via an unaligned copy.
#[inline]
pub fn from_bytes<T: Pod>(bytes: &[u8]) -> Option<T> {
    if bytes.len() != mem::size_of::<T>() {
        return None;
    }
    // SAFETY: `bytes.len() == size_of::<T>()`, so reading `size_of::<T>()`
    // initialized bytes from `bytes.as_ptr()` is in bounds (including when
    // `size_of::<T>() == 0`, since slice pointers are always non-null and
    // aligned to 1). `read_unaligned` places no alignment requirement on
    // `bytes`, and `T: Pod` guarantees every bit pattern is a valid `T`.
    Some(unsafe { ptr::read_unaligned(bytes.as_ptr().cast::<T>()) })
}

/// Decodes a `T` from the start of `bytes`, returning the decoded value and the
/// remaining unread tail slice. Returns `None` if `bytes.len() < size_of::<T>()`.
///
/// Handles arbitrary slice alignment safely via an unaligned copy.
#[inline]
pub fn read_from_prefix<T: Pod>(bytes: &[u8]) -> Option<(T, &[u8])> {
    let size = mem::size_of::<T>();
    if bytes.len() < size {
        return None;
    }
    let (head, tail) = bytes.split_at(size);
    // SAFETY: `head.len() == size_of::<T>()`, so reading `size_of::<T>()`
    // initialized bytes from `head.as_ptr()` is in bounds. `read_unaligned`
    // places no alignment requirement on `head`, and `T: Pod` guarantees every
    // bit pattern is a valid `T`.
    let value = unsafe { ptr::read_unaligned(head.as_ptr().cast::<T>()) };
    Some((value, tail))
}

/// Views a `Pod` value as an immutable byte slice of length `size_of::<T>()`.
#[inline]
pub fn as_bytes<T: Pod>(value: &T) -> &[u8] {
    let len = mem::size_of::<T>();
    // SAFETY: `value` is a valid, live reference to `size_of::<T>()` bytes.
    // `T: Pod` guarantees there are no uninitialized padding bytes and no
    // interior mutability, so exposing `&[u8]` tied to the lifetime of `value`
    // is sound.
    unsafe { slice::from_raw_parts(ptr::from_ref(value).cast::<u8>(), len) }
}

/// Views a `Pod` value as a mutable byte slice of length `size_of::<T>()`.
#[inline]
pub fn as_bytes_mut<T: Pod>(value: &mut T) -> &mut [u8] {
    let len = mem::size_of::<T>();
    // SAFETY: `value` is an exclusive, live mutable reference to
    // `size_of::<T>()` bytes. `T: Pod` guarantees no uninitialized padding
    // bytes, no interior mutability, and that writing any bit pattern back into
    // `value` leaves it valid.
    unsafe { slice::from_raw_parts_mut(ptr::from_mut(value).cast::<u8>(), len) }
}

/// Encodes `value` into an exact-length output slice, returning `None` if
/// `out.len() != size_of::<T>()`.
#[inline]
pub fn write_to_bytes<T: Pod>(value: &T, out: &mut [u8]) -> Option<()> {
    let src = as_bytes(value);
    if out.len() != src.len() {
        return None;
    }
    out.copy_from_slice(src);
    Some(())
}

/// Encodes `value` into the start of `out`, returning the remaining unwritten
/// tail slice. Returns `None` if `out.len() < size_of::<T>()`.
#[inline]
pub fn write_to_prefix<'a, T: Pod>(value: &T, out: &'a mut [u8]) -> Option<&'a mut [u8]> {
    let src = as_bytes(value);
    if out.len() < src.len() {
        return None;
    }
    let (head, tail) = out.split_at_mut(src.len());
    head.copy_from_slice(src);
    Some(tail)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[repr(C)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Pod)]
    #[pod(crate = crate)]
    struct Header {
        magic: u32,
        version: u16,
        flags: u16,
    }

    #[repr(transparent)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Pod)]
    #[pod(crate = crate)]
    struct Tag(u32);

    #[repr(C, packed)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Pod)]
    #[pod(crate = crate)]
    struct Packed {
        kind: u8,
        value: u32,
    }

    #[test]
    fn roundtrip_primitives_and_arrays() {
        assert_eq!(zeroed::<u32>(), 0);
        assert_eq!(zeroed::<()>(), ());
        assert_eq!(from_bytes::<()>(&[]), Some(()));
        assert_eq!(from_bytes::<()>(&[1]), None);

        let v: u32 = 0x1234_5678;
        let bytes = as_bytes(&v);
        assert_eq!(from_bytes::<u32>(bytes), Some(v));
        assert_eq!(from_bytes::<u32>(&bytes[..3]), None);
        assert_eq!(from_bytes::<u32>(&[0; 5]), None);

        let arr = [0x1122u16, 0x3344, 0x5566];
        let mut out = [0u8; 6];
        assert_eq!(write_to_bytes(&arr, &mut out), Some(()));
        assert_eq!(from_bytes::<[u16; 3]>(&out), Some(arr));
        assert_eq!(write_to_bytes(&arr, &mut out[..5]), None);
    }

    #[test]
    fn prefix_and_unaligned_reads() {
        let mut buf = [0u8; 16];
        let hdr = Header {
            magic: 0xDEAD_BEEF,
            version: 2,
            flags: 0x55AA,
        };
        let rest = write_to_prefix(&hdr, &mut buf[1..]).expect("prefix write fits");
        assert_eq!(rest.len(), 7);
        let (decoded, tail) = read_from_prefix::<Header>(&buf[1..]).expect("prefix read fits");
        assert_eq!(decoded, hdr);
        assert_eq!(tail.len(), 7);
        assert_eq!(read_from_prefix::<Header>(&buf[10..]), None);

        let packed = Packed {
            kind: 7,
            value: 0x0102_0304,
        };
        let mut pbuf = [0u8; 5];
        assert_eq!(write_to_bytes(&packed, &mut pbuf), Some(()));
        let decoded_packed = from_bytes::<Packed>(&pbuf).expect("packed decode");
        let kind = decoded_packed.kind;
        let value = decoded_packed.value;
        assert_eq!((kind, value), (7, 0x0102_0304));

        let mut tag = Tag(0);
        as_bytes_mut(&mut tag).copy_from_slice(&0xCAFE_BABEu32.to_ne_bytes());
        assert_eq!(tag, Tag(0xCAFE_BABE));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_pod_u64_roundtrip() {
        let val: u64 = kani::any();
        let bytes = as_bytes(&val);
        assert_eq!(bytes.len(), 8);
        assert_eq!(from_bytes::<u64>(bytes), Some(val));
        let mut out = [0u8; 8];
        assert_eq!(write_to_bytes(&val, &mut out), Some(()));
        assert_eq!(from_bytes::<u64>(&out), Some(val));
    }

    #[kani::proof]
    fn kani_pod_array_roundtrip() {
        let val: [u16; 3] = kani::any();
        let bytes = as_bytes(&val);
        assert_eq!(bytes.len(), 6);
        assert_eq!(from_bytes::<[u16; 3]>(bytes), Some(val));
    }

    #[kani::proof]
    fn kani_pod_prefix_bounds_and_unaligned() {
        let buf: [u8; 10] = kani::any();
        let start_raw: u8 = kani::any();
        let start = (start_raw as usize) % (buf.len() + 1);
        let slice = &buf[start..];

        match read_from_prefix::<u32>(slice) {
            Some((v, tail)) => {
                assert!(slice.len() >= 4);
                assert_eq!(tail.len(), slice.len() - 4);
                assert_eq!(as_bytes(&v), &slice[..4]);
            }
            None => {
                assert!(slice.len() < 4);
            }
        }
    }

    #[kani::proof]
    fn kani_pod_write_prefix_bounds() {
        let val: u32 = kani::any();
        let mut buf = [0u8; 8];
        let len_raw: u8 = kani::any();
        let len = (len_raw as usize) % (buf.len() + 1);

        match write_to_prefix(&val, &mut buf[..len]) {
            Some(tail) => {
                assert!(len >= 4);
                assert_eq!(tail.len(), len - 4);
                assert_eq!(from_bytes::<u32>(&buf[..4]), Some(val));
            }
            None => {
                assert!(len < 4);
            }
        }
    }

    #[kani::proof]
    fn kani_pod_zst_roundtrip() {
        let buf: [u8; 2] = kani::any();
        assert_eq!(zeroed::<()>(), ());
        assert_eq!(as_bytes(&()).len(), 0);
        assert_eq!(from_bytes::<()>(&[]), Some(()));
        assert_eq!(from_bytes::<()>(&buf[..1]), None);
        let ((), tail) = read_from_prefix::<()>(&buf).expect("ZST prefix always succeeds");
        assert_eq!(tail.len(), buf.len());
    }
}
