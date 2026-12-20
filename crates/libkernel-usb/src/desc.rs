//! Pure-safe USB standard descriptor parser and `GET_DESCRIPTOR` control TRB builders (`M6.8c`).
//!
//! Covers:
//! - Standard USB Device descriptor (`0x01`, 18 bytes) and Configuration header (`0x02`, 9 bytes).
//! - Allocation-free, panic-free Configuration descriptor tree scan for USB HID
//!   boot-protocol keyboards (`bInterfaceClass = 0x03`, `bInterfaceSubClass = 0x01`,
//!   `bInterfaceProtocol = 0x01`) and their Interrupt IN endpoint geometry.
//! - Control-transfer `[SetupStage, DataStage, StatusStage]` TRB builders for
//!   `GET_DESCRIPTOR(Device)` and `GET_DESCRIPTOR(Configuration)`.

use crate::xhci::{TransferType, Trb};

/// Standard USB `GET_DESCRIPTOR` request code (USB 2.0 §9.4.3).
pub const USB_REQ_GET_DESCRIPTOR: u8 = 0x06;
/// Device descriptor type (`0x01`).
pub const USB_DESC_DEVICE: u8 = 0x01;
/// Configuration descriptor type (`0x02`).
pub const USB_DESC_CONFIG: u8 = 0x02;
/// Interface descriptor type (`0x04`).
pub const USB_DESC_INTERFACE: u8 = 0x04;
/// Endpoint descriptor type (`0x05`).
pub const USB_DESC_ENDPOINT: u8 = 0x05;

/// Standard Device descriptor length in bytes.
pub const USB_DEVICE_DESC_LEN: usize = 18;
/// Standard Configuration descriptor header length in bytes.
pub const USB_CONFIG_HEADER_LEN: usize = 9;
/// Standard Interface descriptor length in bytes.
pub const USB_INTERFACE_DESC_LEN: usize = 9;
/// Standard Endpoint descriptor length in bytes.
pub const USB_ENDPOINT_DESC_LEN: usize = 7;

/// USB interface class for Human Interface Devices (HID).
pub const USB_CLASS_HID: u8 = 0x03;
/// USB HID subclass for Boot Interface devices.
pub const USB_SUBCLASS_BOOT: u8 = 0x01;
/// USB HID boot protocol code for Keyboard.
pub const USB_PROTO_KEYBOARD: u8 = 0x01;
/// USB HID boot protocol code for Mouse.
pub const USB_PROTO_MOUSE: u8 = 0x02;
/// USB interface class for vendor-specific functions (e.g., XInput gamepads).
pub const USB_CLASS_VENDOR_SPEC: u8 = 0xFF;
/// XInput gamepad interface subclass (`0x5D`).
pub const XINPUT_SUBCLASS: u8 = 0x5D;
/// XInput gamepad interface protocol (`0x01`).
pub const XINPUT_PROTO_GAMEPAD: u8 = 0x01;
/// USB endpoint transfer type mask (`bmAttributes[1:0]`).
pub const USB_EP_ATTR_TYPE_MASK: u8 = 0x03;
/// USB endpoint transfer type value for Interrupt endpoints.
pub const USB_EP_TYPE_INTERRUPT: u8 = 0x03;

/// Errors returned when parsing USB descriptors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DescError {
    /// Input buffer was shorter than the required descriptor length.
    TooShort,
    /// Descriptor type byte did not match the expected descriptor type.
    WrongType(u8),
    /// Descriptor `bLength` was smaller than the minimum valid header size.
    InvalidLength(u8),
    /// `wTotalLength` in Configuration header was smaller than `9` bytes.
    InvalidTotalLength(u16),
}

/// Parsed 18-byte USB Device Descriptor (USB 2.0 §9.6.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceDescriptor {
    /// USB specification release (`bcdUSB`, BCD).
    pub bcd_usb: u16,
    /// Device class code.
    pub device_class: u8,
    /// Device subclass code.
    pub device_subclass: u8,
    /// Device protocol code.
    pub device_protocol: u8,
    /// Maximum packet size for endpoint 0 (`8`, `16`, `32`, or `64`).
    pub max_packet_size0: u8,
    /// Vendor ID (`idVendor`).
    pub vendor_id: u16,
    /// Product ID (`idProduct`).
    pub product_id: u16,
    /// Device release number (`bcdDevice`, BCD).
    pub bcd_device: u16,
    /// Number of possible configurations (`bNumConfigurations`).
    pub num_configurations: u8,
}

/// Parse an 18-byte USB Device Descriptor from `bytes`.
pub fn parse_device_descriptor(bytes: &[u8]) -> Result<DeviceDescriptor, DescError> {
    if bytes.len() < USB_DEVICE_DESC_LEN {
        return Err(DescError::TooShort);
    }
    if bytes[0] < USB_DEVICE_DESC_LEN as u8 {
        return Err(DescError::InvalidLength(bytes[0]));
    }
    if bytes[1] != USB_DESC_DEVICE {
        return Err(DescError::WrongType(bytes[1]));
    }
    Ok(DeviceDescriptor {
        bcd_usb: u16::from_le_bytes([bytes[2], bytes[3]]),
        device_class: bytes[4],
        device_subclass: bytes[5],
        device_protocol: bytes[6],
        max_packet_size0: bytes[7],
        vendor_id: u16::from_le_bytes([bytes[8], bytes[9]]),
        product_id: u16::from_le_bytes([bytes[10], bytes[11]]),
        bcd_device: u16::from_le_bytes([bytes[12], bytes[13]]),
        num_configurations: bytes[17],
    })
}

/// Parsed 9-byte USB Configuration Descriptor header (USB 2.0 §9.6.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConfigHeader {
    /// Total length of configuration, interface, class, and endpoint descriptors.
    pub total_length: u16,
    /// Number of interfaces supported by this configuration.
    pub num_interfaces: u8,
    /// Configuration value passed to `SET_CONFIGURATION`.
    pub config_value: u8,
}

/// Parse a 9-byte USB Configuration Descriptor header from `bytes`.
pub fn parse_config_header(bytes: &[u8]) -> Result<ConfigHeader, DescError> {
    if bytes.len() < USB_CONFIG_HEADER_LEN {
        return Err(DescError::TooShort);
    }
    if bytes[0] < USB_CONFIG_HEADER_LEN as u8 {
        return Err(DescError::InvalidLength(bytes[0]));
    }
    if bytes[1] != USB_DESC_CONFIG {
        return Err(DescError::WrongType(bytes[1]));
    }
    let total_length = u16::from_le_bytes([bytes[2], bytes[3]]);
    if total_length < USB_CONFIG_HEADER_LEN as u16 {
        return Err(DescError::InvalidTotalLength(total_length));
    }
    Ok(ConfigHeader {
        total_length,
        num_interfaces: bytes[4],
        config_value: bytes[5],
    })
}

/// Classification of an enumerated USB HID / gamepad Interrupt IN interface.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HidFunctionKind {
    /// USB HID boot-protocol keyboard (`03/01/01`).
    Keyboard,
    /// USB HID boot-protocol mouse (`03/01/02`).
    Mouse,
    /// Generic HID (`03/00/00`) or XInput (`FF/5D/01`) gamepad.
    Gamepad,
}

/// Interface and Interrupt IN endpoint parameters for a keyboard, mouse, or gamepad.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HidInterfaceInfo {
    /// Functional device kind.
    pub kind: HidFunctionKind,
    /// Configuration value for `SET_CONFIGURATION`.
    pub config_value: u8,
    /// Interface number for `SET_IDLE` / `SET_PROTOCOL`.
    pub interface_num: u8,
    /// Interrupt IN endpoint number (`1..=15`).
    pub ep_num: u8,
    /// Maximum packet size reported by the endpoint (`wMaxPacketSize[10:0]`).
    pub max_packet_size: u16,
    /// Polling interval (`bInterval`).
    pub interval: u8,
}

/// Scan a USB Configuration descriptor blob for the first supported HID keyboard
/// (`03/01/01`), boot mouse (`03/01/02`), or gamepad (`03/00/00` / `FF/5D/01`)
/// interface and its Interrupt IN endpoint.
///
/// Strictly bounded (`max_iters = limit / 2`) and panic-free on arbitrary input.
pub fn find_hid_interface(config_bytes: &[u8]) -> Option<HidInterfaceInfo> {
    let hdr = parse_config_header(config_bytes).ok()?;
    let limit = config_bytes.len().min(usize::from(hdr.total_length));
    let max_iters = limit / 2;

    let mut offset = 0usize;
    let mut current_kind: Option<HidFunctionKind> = None;
    let mut current_iface_num = 0u8;

    for _ in 0..max_iters {
        if offset >= limit {
            break;
        }
        let rem = limit - offset;
        if rem < 2 {
            break;
        }
        let b_length = usize::from(config_bytes[offset]);
        let b_type = config_bytes[offset + 1];
        if b_length < 2 || b_length > rem {
            break;
        }

        if b_type == USB_DESC_INTERFACE && b_length >= USB_INTERFACE_DESC_LEN {
            let iface_num = config_bytes[offset + 2];
            let class = config_bytes[offset + 5];
            let subclass = config_bytes[offset + 6];
            let proto = config_bytes[offset + 7];
            current_kind = if class == USB_CLASS_HID
                && subclass == USB_SUBCLASS_BOOT
                && proto == USB_PROTO_KEYBOARD
            {
                Some(HidFunctionKind::Keyboard)
            } else if class == USB_CLASS_HID
                && subclass == USB_SUBCLASS_BOOT
                && proto == USB_PROTO_MOUSE
            {
                Some(HidFunctionKind::Mouse)
            } else if (class == USB_CLASS_HID && subclass == 0 && proto == 0)
                || (class == USB_CLASS_VENDOR_SPEC
                    && subclass == XINPUT_SUBCLASS
                    && proto == XINPUT_PROTO_GAMEPAD)
            {
                Some(HidFunctionKind::Gamepad)
            } else {
                None
            };
            current_iface_num = iface_num;
        } else if b_type == USB_DESC_ENDPOINT
            && b_length >= USB_ENDPOINT_DESC_LEN
            && let Some(kind) = current_kind
        {
            let ep_addr = config_bytes[offset + 2];
            let dir_in = (ep_addr & 0x80) != 0;
            let ep_num = ep_addr & 0x0f;
            let transfer_type = config_bytes[offset + 3] & USB_EP_ATTR_TYPE_MASK;
            let mps =
                u16::from_le_bytes([config_bytes[offset + 4], config_bytes[offset + 5]]) & 0x07ff;
            let interval = config_bytes[offset + 6];
            if dir_in && ep_num != 0 && transfer_type == USB_EP_TYPE_INTERRUPT && mps > 0 {
                return Some(HidInterfaceInfo {
                    kind,
                    config_value: hdr.config_value,
                    interface_num: current_iface_num,
                    ep_num,
                    max_packet_size: mps,
                    interval,
                });
            }
        }

        offset += b_length;
    }

    None
}

/// Endpoint and interface parameters discovered for a HID boot-protocol mouse.
pub type HidBootMouseInfo = HidInterfaceInfo;

/// Scan a USB Configuration descriptor blob for the first HID boot-protocol mouse
/// (`03/01/02`) and its Interrupt IN endpoint.
pub fn find_hid_boot_mouse(config_bytes: &[u8]) -> Option<HidBootMouseInfo> {
    let info = find_hid_interface(config_bytes)?;
    if info.kind == HidFunctionKind::Mouse {
        Some(info)
    } else {
        None
    }
}

/// Endpoint and interface parameters discovered for a HID boot-protocol keyboard.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HidBootKeyboardInfo {
    /// Configuration value for `SET_CONFIGURATION`.
    pub config_value: u8,
    /// Interface number for `SET_IDLE` / `SET_PROTOCOL`.
    pub interface_num: u8,
    /// Interrupt IN endpoint number (`1..=15`).
    pub ep_num: u8,
    /// Maximum packet size reported by the endpoint (`wMaxPacketSize[10:0]`).
    pub max_packet_size: u16,
    /// Polling interval (`bInterval`).
    pub interval: u8,
}

/// Scan a full USB Configuration descriptor blob for the first HID boot-protocol
/// keyboard interface (`03/01/01`) and its Interrupt IN endpoint.
///
/// Strictly bounded and panic-free on arbitrary input: stops cleanly on
/// `bLength < 2`, truncated descriptors, or invalid `wTotalLength`.
pub fn find_hid_boot_keyboard(config_bytes: &[u8]) -> Option<HidBootKeyboardInfo> {
    let hdr = parse_config_header(config_bytes).ok()?;
    let limit = config_bytes.len().min(usize::from(hdr.total_length));

    let max_iters = limit / 2;
    let mut offset = 0usize;
    let mut in_kbd_iface = false;
    let mut current_iface_num = 0u8;

    for _ in 0..max_iters {
        if offset >= limit {
            break;
        }
        let rem = limit - offset;
        if rem < 2 {
            break;
        }
        let b_length = usize::from(config_bytes[offset]);
        let b_type = config_bytes[offset + 1];
        if b_length < 2 || b_length > rem {
            break;
        }

        if b_type == USB_DESC_INTERFACE && b_length >= USB_INTERFACE_DESC_LEN {
            let iface_num = config_bytes[offset + 2];
            let class = config_bytes[offset + 5];
            let subclass = config_bytes[offset + 6];
            let proto = config_bytes[offset + 7];
            in_kbd_iface = class == USB_CLASS_HID
                && subclass == USB_SUBCLASS_BOOT
                && proto == USB_PROTO_KEYBOARD;
            current_iface_num = iface_num;
        } else if b_type == USB_DESC_ENDPOINT && b_length >= USB_ENDPOINT_DESC_LEN && in_kbd_iface {
            let ep_addr = config_bytes[offset + 2];
            let dir_in = (ep_addr & 0x80) != 0;
            let ep_num = ep_addr & 0x0f;
            let transfer_type = config_bytes[offset + 3] & USB_EP_ATTR_TYPE_MASK;
            let mps =
                u16::from_le_bytes([config_bytes[offset + 4], config_bytes[offset + 5]]) & 0x07ff;
            let interval = config_bytes[offset + 6];
            if dir_in && ep_num != 0 && transfer_type == USB_EP_TYPE_INTERRUPT && mps > 0 {
                return Some(HidBootKeyboardInfo {
                    config_value: hdr.config_value,
                    interface_num: current_iface_num,
                    ep_num,
                    max_packet_size: mps,
                    interval,
                });
            }
        }

        offset += b_length;
    }

    None
}

/// Build the `[SetupStage, DataStage, StatusStage]` TRB triple for
/// `GET_DESCRIPTOR(Device)`.
pub const fn get_device_descriptor_trbs(buf_phys: u64, len: u16, interrupter: u16) -> [Trb; 3] {
    get_descriptor_trbs(USB_DESC_DEVICE, 0, buf_phys, len, interrupter)
}

/// Build the `[SetupStage, DataStage, StatusStage]` TRB triple for
/// `GET_DESCRIPTOR(Configuration)`.
pub const fn get_config_descriptor_trbs(buf_phys: u64, len: u16, interrupter: u16) -> [Trb; 3] {
    get_descriptor_trbs(USB_DESC_CONFIG, 0, buf_phys, len, interrupter)
}

const fn get_descriptor_trbs(
    desc_type: u8,
    desc_index: u8,
    buf_phys: u64,
    len: u16,
    interrupter: u16,
) -> [Trb; 3] {
    [
        Trb::SetupStage {
            bm_request_type: 0x80, // Device-to-Host | Standard | Device
            b_request: USB_REQ_GET_DESCRIPTOR,
            w_value: ((desc_type as u16) << 8) | (desc_index as u16),
            w_index: 0,
            w_length: len,
            trt: TransferType::InData,
            interrupter,
            ioc: false,
        },
        Trb::DataStage {
            data_ptr: buf_phys,
            len: len as u32,
            td_size: 0,
            dir_in: true,
            interrupter,
            ioc: false,
            isp: true,
            chain: false,
            idt: false,
        },
        Trb::StatusStage {
            dir_in: false, // OUT status stage follows IN data stage
            interrupter,
            ioc: true,
            chain: false,
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xhci::TrbType;

    const QEMU_USB_KBD_DEV_DESC: [u8; 18] = [
        18, 0x01, // bLength, DEVICE
        0x00, 0x02, // bcdUSB 2.00
        0x00, 0x00, 0x00, // class/subclass/proto on interface
        0x08, // bMaxPacketSize0 = 8
        0x27, 0x06, // idVendor = 0x0627 (Adomax / QEMU)
        0x01, 0x00, // idProduct = 0x0001
        0x00, 0x00, // bcdDevice
        0x01, 0x02, 0x03, // strings
        0x01, // bNumConfigurations = 1
    ];

    // Composite config: iface 0 is HID mouse (03/01/02), iface 1 is HID boot kbd (03/01/01) on EP2 IN.
    const COMPOSITE_CONFIG_DESC: [u8; 50] = [
        // Configuration descriptor (9 bytes)
        9, 0x02, 50, 0x00, 2, 1, 0, 0xA0, 50, // Interface 0: HID Boot Mouse (9 bytes)
        9, 0x04, 0, 0, 1, 0x03, 0x01, 0x02, 0, // Endpoint 1 IN Interrupt (7 bytes)
        7, 0x05, 0x81, 0x03, 4, 0x00, 10, // Interface 1: HID Boot Keyboard (9 bytes)
        9, 0x04, 1, 0, 1, 0x03, 0x01, 0x01, 0,
        // HID descriptor (9 bytes, skipped generically by bLength)
        9, 0x21, 0x11, 0x01, 0, 1, 0x22, 63, 0,
        // Endpoint 2 IN Interrupt, MPS=8, interval=16 (7 bytes)
        7, 0x05, 0x82, 0x03, 8, 0x00, 16,
    ];

    #[test]
    fn parses_device_and_composite_hid_boot_keyboard_descriptor() {
        let dev = parse_device_descriptor(&QEMU_USB_KBD_DEV_DESC).unwrap();
        assert_eq!(dev.bcd_usb, 0x0200);
        assert_eq!(dev.vendor_id, 0x0627);
        assert_eq!(dev.product_id, 0x0001);
        assert_eq!(dev.max_packet_size0, 8);
        assert_eq!(dev.num_configurations, 1);

        let hdr = parse_config_header(&COMPOSITE_CONFIG_DESC).unwrap();
        assert_eq!(hdr.total_length, 50);
        assert_eq!(hdr.num_interfaces, 2);
        assert_eq!(hdr.config_value, 1);

        let kbd = find_hid_boot_keyboard(&COMPOSITE_CONFIG_DESC).expect("finds boot kbd");
        assert_eq!(
            kbd,
            HidBootKeyboardInfo {
                config_value: 1,
                interface_num: 1,
                ep_num: 2,
                max_packet_size: 8,
                interval: 16,
            }
        );
    }

    #[test]
    fn rejects_malformed_and_truncated_descriptors_without_looping() {
        assert_eq!(
            parse_device_descriptor(&[18, 0x01]),
            Err(DescError::TooShort)
        );
        let mut bad_type = QEMU_USB_KBD_DEV_DESC;
        bad_type[1] = 0x02;
        assert_eq!(
            parse_device_descriptor(&bad_type),
            Err(DescError::WrongType(0x02))
        );

        let mut zero_len_item = COMPOSITE_CONFIG_DESC;
        zero_len_item[9] = 0; // bLength = 0 must terminate cleanly, never spin!
        assert_eq!(find_hid_boot_keyboard(&zero_len_item), None);

        let mut one_len_item = COMPOSITE_CONFIG_DESC;
        one_len_item[9] = 1;
        assert_eq!(find_hid_boot_keyboard(&one_len_item), None);

        // Truncated right before endpoint descriptor.
        assert_eq!(find_hid_boot_keyboard(&COMPOSITE_CONFIG_DESC[..40]), None);
        // Invalid wTotalLength < 9.
        assert_eq!(
            parse_config_header(&[9, 0x02, 4, 0, 1, 1, 0, 0, 0]),
            Err(DescError::InvalidTotalLength(4))
        );
    }

    #[test]
    fn get_descriptor_trbs_encode_and_decode() {
        let dev_trbs = get_device_descriptor_trbs(0x80_0000, 18, 0);
        assert_eq!(
            dev_trbs[0].encode(true).unwrap().trb_type(),
            Some(TrbType::SetupStage)
        );
        assert_eq!(
            dev_trbs[1].encode(true).unwrap().trb_type(),
            Some(TrbType::DataStage)
        );
        assert_eq!(
            dev_trbs[2].encode(true).unwrap().trb_type(),
            Some(TrbType::StatusStage)
        );

        let cfg_trbs = get_config_descriptor_trbs(0x81_0000, 9, 0);
        let (decoded, cycle) = Trb::decode(&cfg_trbs[0].encode(false).unwrap()).unwrap();
        assert!(!cycle);
        assert!(matches!(
            decoded,
            Trb::SetupStage {
                bm_request_type: 0x80,
                b_request: USB_REQ_GET_DESCRIPTOR,
                w_value: 0x0200,
                w_length: 9,
                trt: TransferType::InData,
                ..
            }
        ));
    }

    #[test]
    fn parses_mouse_and_gamepad_interfaces() {
        // QEMU usb-mouse config: HID Boot Mouse (03/01/02), EP1 IN MPS=4 interval=10
        let mouse_cfg: [u8; 25] = [
            9, 0x02, 25, 0, 1, 1, 0, 0xA0, 50, 9, 0x04, 0, 0, 1, 0x03, 0x01, 0x02, 0, 7, 0x05,
            0x81, 0x03, 4, 0, 10,
        ];
        let m = find_hid_boot_mouse(&mouse_cfg).expect("finds mouse");
        assert_eq!(m.kind, HidFunctionKind::Mouse);
        assert_eq!(m.ep_num, 1);
        assert_eq!(m.max_packet_size, 4);

        // XInput gamepad (FF/5D/01), EP1 IN MPS=32 interval=4
        let xinput_cfg: [u8; 25] = [
            9, 0x02, 25, 0, 1, 1, 0, 0x80, 250, 9, 0x04, 0, 0, 1, 0xFF, 0x5D, 0x01, 0, 7, 0x05,
            0x81, 0x03, 32, 0, 4,
        ];
        let gp = find_hid_interface(&xinput_cfg).expect("finds xinput gamepad");
        assert_eq!(gp.kind, HidFunctionKind::Gamepad);
        assert_eq!(gp.max_packet_size, 32);
        assert_eq!(find_hid_boot_mouse(&xinput_cfg), None);
    }
}
