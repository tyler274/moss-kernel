#[cfg(test)]
use crate::kernel::hostname::hostname;
use crate::sched::syscall_ctx::ProcessCtx;
use crate::{
    arch::{Arch, ArchImpl},
    memory::uaccess::{UserCopyable, copy_to_user},
};
use alloc::ffi::CString;
#[cfg(test)]
use core::ffi::CStr;
use core::ffi::c_char;
use core::str::FromStr;
use libkernel::{error::Result, memory::address::TUA};
use libkernel_uts::{
    DEFAULT_RELEASE as RELEASE, DEFAULT_SYSNAME as SYSNAME, UTS_FIELD_LEN, copy_bytes_to_c_char_arr,
};

///  POSIX specifies the order when using -a (equivalent to -snrvm):
///   1. sysname (-s) - OS name
///   2. nodename (-n) - hostname
///   3. release (-r) - OS release
///   4. version (-v) - OS version
///   5. machine (-m) - hardware type
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OldUtsname {
    sysname: [c_char; UTS_FIELD_LEN],
    nodename: [c_char; UTS_FIELD_LEN],
    release: [c_char; UTS_FIELD_LEN],
    version: [c_char; UTS_FIELD_LEN],
    machine: [c_char; UTS_FIELD_LEN],
}

impl Default for OldUtsname {
    fn default() -> Self {
        Self {
            sysname: [0; UTS_FIELD_LEN],
            nodename: [0; UTS_FIELD_LEN],
            release: [0; UTS_FIELD_LEN],
            version: [0; UTS_FIELD_LEN],
            machine: [0; UTS_FIELD_LEN],
        }
    }
}

unsafe impl UserCopyable for OldUtsname {}

fn copy_str_to_c_char_arr(dest: &mut [c_char], src: &[u8]) {
    copy_bytes_to_c_char_arr(dest, src);
}

/// Build an `OldUtsname` struct with the current system information, without involving the
/// kernel. This makes it easier to test.
#[cfg(test)]
fn build_utsname() -> OldUtsname {
    let nodename = hostname().lock_save_irq().clone();
    build_utsname_for(&nodename)
}

fn build_utsname_for(nodename: &str) -> OldUtsname {
    let mut uts = OldUtsname::default();

    copy_str_to_c_char_arr(&mut uts.sysname, SYSNAME.to_bytes_with_nul());

    let nodename = CString::from_str(nodename).unwrap();
    copy_str_to_c_char_arr(&mut uts.nodename, nodename.as_c_str().to_bytes_with_nul());

    copy_str_to_c_char_arr(&mut uts.release, RELEASE.to_bytes_with_nul());

    let version = CString::from_str(env!("MOSS_VERSION")).unwrap();
    copy_str_to_c_char_arr(&mut uts.version, version.as_c_str().to_bytes_with_nul());

    let machine = CString::new(ArchImpl::name()).unwrap();
    let machine = machine.to_bytes_with_nul();
    copy_str_to_c_char_arr(&mut uts.machine, machine);

    uts
}

/// Implement the uname syscall, returning 0 for success
pub async fn sys_uname(ctx: &ProcessCtx, uts_ptr: TUA<OldUtsname>) -> Result<usize> {
    let nodename = ctx
        .shared()
        .uts_hostname
        .lock_save_irq()
        .lock_save_irq()
        .clone();
    let uts = build_utsname_for(&nodename);
    copy_to_user(uts_ptr, uts).await?;
    Ok(0)
}

#[cfg(test)]
mod tests {
    use crate::kernel::uname::{SYSNAME, build_utsname};
    use core::ffi::CStr;
    use moss_macros::ktest;

    #[ktest]
    fn sysname_correct() {
        let uts = build_utsname();
        let sysname_cstr = unsafe { CStr::from_ptr(uts.sysname.as_ptr()) };
        assert_eq!(sysname_cstr, SYSNAME);
    }

    #[ktest]
    fn version_format_smp() {
        let uts = build_utsname();
        let version_cstr = unsafe { CStr::from_ptr(uts.version.as_ptr()) };
        let version = version_cstr.to_str().unwrap();

        assert!(libkernel_uts::is_valid_uts_version(
            version,
            cfg!(feature = "smp")
        ));
    }
}
