//! Minimal zero-dependency UEFI 2.x x86_64 ABI definitions for `moss-uefi`.
//!
//! Field layouts match the UEFI 2.10 Specification and are statically validated
//! with compile-time `const` size and offset assertions.

use core::ffi::c_void;
use core::mem::{offset_of, size_of};

pub type Handle = *mut c_void;
pub type Status = usize;

pub const EFI_SUCCESS: Status = 0;
pub const EFI_LOAD_ERROR: Status = (1usize << (usize::BITS - 1)) | 1;
pub const EFI_INVALID_PARAMETER: Status = (1usize << (usize::BITS - 1)) | 2;
pub const EFI_UNSUPPORTED: Status = (1usize << (usize::BITS - 1)) | 3;
pub const EFI_BUFFER_TOO_SMALL: Status = (1usize << (usize::BITS - 1)) | 5;
pub const EFI_OUT_OF_RESOURCES: Status = (1usize << (usize::BITS - 1)) | 9;

/// `EFI_ALLOCATE_TYPE`
pub const ALLOCATE_ANY_PAGES: u32 = 0;
pub const ALLOCATE_MAX_ADDRESS: u32 = 1;

/// `EFI_MEMORY_TYPE`
pub const EFI_RESERVED_MEMORY_TYPE: u32 = 0;
pub const EFI_LOADER_CODE: u32 = 1;
pub const EFI_LOADER_DATA: u32 = 2;
pub const EFI_BOOT_SERVICES_CODE: u32 = 3;
pub const EFI_BOOT_SERVICES_DATA: u32 = 4;
pub const EFI_RUNTIME_SERVICES_CODE: u32 = 5;
pub const EFI_RUNTIME_SERVICES_DATA: u32 = 6;
pub const EFI_CONVENTIONAL_MEMORY: u32 = 7;
pub const EFI_UNUSABLE_MEMORY: u32 = 8;
pub const EFI_ACPI_RECLAIM_MEMORY: u32 = 9;
pub const EFI_ACPI_MEMORY_NVS: u32 = 10;
pub const EFI_MEMORY_MAPPED_IO: u32 = 11;
pub const EFI_MEMORY_MAPPED_IO_PORT_SPACE: u32 = 12;
pub const EFI_PAL_CODE: u32 = 13;
pub const EFI_PERSISTENT_MEMORY: u32 = 14;

/// 128-bit UEFI GUID (`EFI_GUID`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Guid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

impl Guid {
    pub const fn new(data1: u32, data2: u16, data3: u16, data4: [u8; 8]) -> Self {
        Self {
            data1,
            data2,
            data3,
            data4,
        }
    }
}

/// `EFI_LOADED_IMAGE_PROTOCOL_GUID`: `5b1b31a1-9562-11d2-8e3f-00a0c969723b`
pub const LOADED_IMAGE_PROTOCOL_GUID: Guid = Guid::new(
    0x5b1b_31a1,
    0x9562,
    0x11d2,
    [0x8e, 0x3f, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b],
);

/// `EFI_GRAPHICS_OUTPUT_PROTOCOL_GUID`: `9042a9de-23dc-4a38-96fb-7aded080516a`
pub const GRAPHICS_OUTPUT_PROTOCOL_GUID: Guid = Guid::new(
    0x9042_a9de,
    0x23dc,
    0x4a38,
    [0x96, 0xfb, 0x7a, 0xde, 0xd0, 0x80, 0x51, 0x6a],
);

/// `EFI_ACPI_20_TABLE_GUID`: `8868e871-e4f1-11d3-bc22-0080c73c8881`
pub const ACPI_20_TABLE_GUID: Guid = Guid::new(
    0x8868_e871,
    0xe4f1,
    0x11d3,
    [0xbc, 0x22, 0x00, 0x80, 0xc7, 0x3c, 0x88, 0x81],
);

/// `ACPI_TABLE_GUID` (ACPI 1.0): `eb9d2d30-2d88-11d3-9a16-0090273fc14d`
pub const ACPI_10_TABLE_GUID: Guid = Guid::new(
    0xeb9d_2d30,
    0x2d88,
    0x11d3,
    [0x9a, 0x16, 0x00, 0x90, 0x27, 0x3f, 0xc1, 0x4d],
);

/// `EFI_TCG2_PROTOCOL_GUID`: `607f766c-7455-42be-930b-e4d76db2720f`
pub const TCG2_PROTOCOL_GUID: Guid = Guid::new(
    0x607f_766c,
    0x7455,
    0x42be,
    [0x93, 0x0b, 0xe4, 0xd7, 0x6d, 0xb2, 0x72, 0x0f],
);

/// `EFI_TABLE_HEADER`
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct TableHeader {
    pub signature: u64,
    pub revision: u32,
    pub header_size: u32,
    pub crc32: u32,
    pub reserved: u32,
}

/// `EFI_CONFIGURATION_TABLE`
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ConfigurationTable {
    pub vendor_guid: Guid,
    pub vendor_table: *const c_void,
}

/// `EFI_MEMORY_DESCRIPTOR`
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct MemoryDescriptor {
    pub ty: u32,
    pub pad: u32,
    pub physical_start: u64,
    pub virtual_start: u64,
    pub number_of_pages: u64,
    pub attribute: u64,
}

/// `EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL`
#[repr(C)]
pub struct SimpleTextOutputProtocol {
    pub reset: unsafe extern "efiapi" fn(*mut Self, bool) -> Status,
    pub output_string: unsafe extern "efiapi" fn(*mut Self, *const u16) -> Status,
}

/// `EFI_LOADED_IMAGE_PROTOCOL`
#[repr(C)]
pub struct LoadedImageProtocol {
    pub revision: u32,
    pub parent_handle: Handle,
    pub system_table: *mut SystemTable,
    pub device_handle: Handle,
    pub file_path: *const c_void,
    pub reserved: *const c_void,
    pub load_options_size: u32,
    pub load_options: *const c_void,
    pub image_base: *const c_void,
    pub image_size: u64,
}

/// `EFI_GRAPHICS_OUTPUT_MODE_INFORMATION`
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct GraphicsOutputModeInformation {
    pub version: u32,
    pub horizontal_resolution: u32,
    pub vertical_resolution: u32,
    pub pixel_format: u32,
    pub pixel_information: [u32; 4],
    pub pixels_per_scan_line: u32,
}

/// `EFI_GRAPHICS_OUTPUT_PROTOCOL_MODE`
#[repr(C)]
pub struct GraphicsOutputProtocolMode {
    pub max_mode: u32,
    pub mode: u32,
    pub info: *const GraphicsOutputModeInformation,
    pub size_of_info: usize,
    pub frame_buffer_base: u64,
    pub frame_buffer_size: usize,
}

/// `EFI_GRAPHICS_OUTPUT_PROTOCOL`
#[repr(C)]
pub struct GraphicsOutputProtocol {
    pub query_mode: *const c_void,
    pub set_mode: *const c_void,
    pub blt: *const c_void,
    pub mode: *const GraphicsOutputProtocolMode,
}

/// `EFI_TCG2_PROTOCOL` (TCG EFI Protocol Specification, Revision 1.01+).
#[repr(C)]
pub struct Tcg2Protocol {
    pub get_capability: *const c_void,
    pub get_event_log: *const c_void,
    pub hash_log_extend_event: *const c_void,
    pub submit_command: unsafe extern "efiapi" fn(
        this: *mut Self,
        input_parameter_block_size: u32,
        input_parameter_block: *const u8,
        output_parameter_block_size: u32,
        output_parameter_block: *mut u8,
    ) -> Status,
}

/// `EFI_BOOT_SERVICES` (64-bit x86_64 table layout).
#[repr(C)]
pub struct BootServices {
    pub header: TableHeader,

    // Task Priority Services (slots 0..2)
    pub raise_tpl: *const c_void,
    pub restore_tpl: *const c_void,

    // Memory Services (slots 2..7)
    pub allocate_pages: unsafe extern "efiapi" fn(
        alloc_ty: u32,
        mem_ty: u32,
        pages: usize,
        addr: *mut u64,
    ) -> Status,
    pub free_pages: unsafe extern "efiapi" fn(addr: u64, pages: usize) -> Status,
    pub get_memory_map: unsafe extern "efiapi" fn(
        map_size: *mut usize,
        map: *mut MemoryDescriptor,
        map_key: *mut usize,
        desc_size: *mut usize,
        desc_version: *mut u32,
    ) -> Status,
    pub allocate_pool: *const c_void,
    pub free_pool: *const c_void,

    // Event & Timer Services (slots 7..13)
    pub create_event: *const c_void,
    pub set_timer: *const c_void,
    pub wait_for_event: *const c_void,
    pub signal_event: *const c_void,
    pub close_event: *const c_void,
    pub check_event: *const c_void,

    // Protocol Handler Services (slots 13..22)
    pub install_protocol_interface: *const c_void,
    pub reinstall_protocol_interface: *const c_void,
    pub uninstall_protocol_interface: *const c_void,
    pub handle_protocol: unsafe extern "efiapi" fn(
        handle: Handle,
        protocol: *const Guid,
        out_interface: *mut *mut c_void,
    ) -> Status,
    pub reserved: *const c_void,
    pub register_protocol_notify: *const c_void,
    pub locate_handle: *const c_void,
    pub locate_device_path: *const c_void,
    pub install_configuration_table: *const c_void,

    // Image Services (slots 22..27)
    pub load_image: *const c_void,
    pub start_image: *const c_void,
    pub exit: *const c_void,
    pub unload_image: *const c_void,
    pub exit_boot_services:
        unsafe extern "efiapi" fn(image_handle: Handle, map_key: usize) -> Status,

    // Miscellaneous Services (slots 27..30)
    pub get_next_monotonic_count: *const c_void,
    pub stall: *const c_void,
    pub set_watchdog_timer: unsafe extern "efiapi" fn(
        timeout: usize,
        code: u64,
        data_size: usize,
        data: *const u16,
    ) -> Status,

    // DriverSupport Services (slots 30..32)
    pub connect_controller: *const c_void,
    pub disconnect_controller: *const c_void,

    // Open and Close Protocol Services (slots 32..35)
    pub open_protocol: *const c_void,
    pub close_protocol: *const c_void,
    pub open_protocol_information: *const c_void,

    // Library Services (slots 35..38)
    pub protocols_per_handle: *const c_void,
    pub locate_handle_buffer: *const c_void,
    pub locate_protocol: unsafe extern "efiapi" fn(
        protocol: *const Guid,
        registration: *const c_void,
        out_interface: *mut *mut c_void,
    ) -> Status,
}

/// `EFI_SYSTEM_TABLE` (64-bit x86_64 table layout).
#[repr(C)]
pub struct SystemTable {
    pub header: TableHeader,
    pub firmware_vendor: *const u16,
    pub firmware_revision: u32,
    pub console_in_handle: Handle,
    pub con_in: *mut c_void,
    pub console_out_handle: Handle,
    pub con_out: *mut SimpleTextOutputProtocol,
    pub standard_error_handle: Handle,
    pub std_err: *mut SimpleTextOutputProtocol,
    pub runtime_services: *mut c_void,
    pub boot_services: *mut BootServices,
    pub number_of_table_entries: usize,
    pub configuration_table: *const ConfigurationTable,
}

#[cfg(target_pointer_width = "64")]
const _: () = {
    assert!(size_of::<Guid>() == 16);
    assert!(size_of::<TableHeader>() == 24);
    assert!(size_of::<ConfigurationTable>() == 24);
    assert!(size_of::<MemoryDescriptor>() == 40);

    assert!(offset_of!(SystemTable, con_out) == 64);
    assert!(offset_of!(SystemTable, boot_services) == 96);
    assert!(offset_of!(SystemTable, number_of_table_entries) == 104);
    assert!(offset_of!(SystemTable, configuration_table) == 112);

    assert!(offset_of!(BootServices, allocate_pages) == 24 + 2 * 8);
    assert!(offset_of!(BootServices, get_memory_map) == 24 + 4 * 8);
    assert!(offset_of!(BootServices, handle_protocol) == 24 + 16 * 8);
    assert!(offset_of!(BootServices, exit_boot_services) == 24 + 26 * 8);
    assert!(offset_of!(BootServices, set_watchdog_timer) == 24 + 29 * 8);
    assert!(offset_of!(BootServices, locate_protocol) == 24 + 37 * 8);

    assert!(offset_of!(LoadedImageProtocol, load_options_size) == 48);
    assert!(offset_of!(LoadedImageProtocol, load_options) == 56);
    assert!(offset_of!(LoadedImageProtocol, image_base) == 64);
    assert!(offset_of!(LoadedImageProtocol, image_size) == 72);

    assert!(offset_of!(GraphicsOutputProtocol, mode) == 24);
    assert!(offset_of!(GraphicsOutputProtocolMode, frame_buffer_base) == 24);
    assert!(offset_of!(GraphicsOutputModeInformation, pixels_per_scan_line) == 32);
    assert!(offset_of!(Tcg2Protocol, submit_command) == 24);
};
