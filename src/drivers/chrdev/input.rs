use alloc::{boxed::Box, collections::BTreeMap, format, string::String, sync::Arc, vec, vec::Vec};
use async_trait::async_trait;
use core::mem::{align_of, size_of};
use core::pin::Pin;
use core::sync::atomic::{AtomicU32, Ordering};
use libkernel::driver::CharDevDescriptor;
use libkernel::error::{KernelError, Result};
use libkernel::fs::OpenFlags;
use libkernel::fs::attr::FilePermissions;
use libkernel::memory::address::{TUA, UA};
use libkernel::sync::condvar::WakeupType;

use crate::drivers::fs::dev::devfs;
use crate::drivers::init::PlatformBus;
use crate::drivers::timer::uptime;
use crate::drivers::{CharDriver, DriverManager, OpenableDevice, ReservedMajors};
use crate::fs::fops::FileOps;
use crate::fs::open_file::{FileCtx, OpenFile};
use crate::kernel_driver;
use crate::memory::uaccess::{
    copy_from_user, copy_from_user_slice, copy_to_user, copy_to_user_slice,
};
use crate::sync::{CondVar, OnceLock, SpinLock};

use libkernel_input::{
    BUS_USB, BoundedEventQueue, EV_KEY, EV_SYN, EVDEV_VERSION, EVENT_MINOR_BASE, EvdevIoctl,
    KEY_BITS_WORDS, MAX_QUEUED_EVENTS, MAX_UINPUT_DEVS, SYN_REPORT, UI_DEV_CREATE, UI_DEV_DESTROY,
    UI_DEV_SETUP, UI_SET_ABSBIT, UI_SET_EVBIT, UI_SET_KEYBIT, UI_SET_RELBIT, UINPUT_MAX_NAME_SIZE,
    decode_evdev_ioctl, encode_evbit_response, parse_c_name, set_ev_bit, set_key_bit,
    usb_keyboard_key_bits,
};

#[repr(C)]
#[derive(Clone, Copy, Default, libkernel::pod::Pod)]
#[pod(crate = libkernel)]
struct InputId {
    bustype: u16,
    vendor: u16,
    product: u16,
    version: u16,
}

#[repr(C)]
#[derive(Clone, Copy, libkernel::pod::Pod)]
#[pod(crate = libkernel)]
struct UinputUserDev {
    name: [u8; UINPUT_MAX_NAME_SIZE],
    id: InputId,
    ff_effects_max: u32,
    absmax: [i32; 64],
    absmin: [i32; 64],
    absfuzz: [i32; 64],
    absflat: [i32; 64],
}

#[repr(C)]
#[derive(Clone, Copy, libkernel::pod::Pod)]
#[pod(crate = libkernel)]
struct UinputSetup {
    id: InputId,
    name: [u8; UINPUT_MAX_NAME_SIZE],
    ff_effects_max: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default, libkernel::pod::Pod)]
#[pod(crate = libkernel)]
struct InputEvent {
    tv_sec: i64,
    tv_usec: i64,
    ev_type: u16,
    code: u16,
    value: i32,
}

const _: () = {
    assert!(size_of::<InputId>() == 8);
    assert!(size_of::<UinputUserDev>() == 1116);
    assert!(size_of::<UinputSetup>() == 92);
    assert!(size_of::<InputEvent>() == 24);
    assert!(align_of::<InputEvent>() == 8);
};

crate::impl_user_copyable_pod!(InputId, UinputUserDev, UinputSetup, InputEvent);

struct InputDeviceState {
    minor: u64,
    node_name: String,
    dev_name: String,
    id: InputId,
    ev_bits: u32,
    key_bits: Vec<u64>,
    queue: CondVar<BoundedEventQueue<InputEvent>>,
}

impl InputDeviceState {
    fn new(
        minor: u64,
        node_name: String,
        dev_name: String,
        id: InputId,
        ev_bits: u32,
        key_bits: Vec<u64>,
    ) -> Self {
        Self {
            minor,
            node_name,
            dev_name,
            id,
            ev_bits,
            key_bits,
            queue: CondVar::new(BoundedEventQueue::new(MAX_QUEUED_EVENTS)),
        }
    }

    fn push_events(&self, incoming: &[InputEvent]) {
        self.queue.update(|q| {
            if q.push_batch(incoming) {
                WakeupType::All
            } else {
                WakeupType::None
            }
        });
    }

    fn destroy(&self) {
        self.queue.update(|q| {
            q.destroy();
            WakeupType::All
        });
    }
}

static INPUT_DEVICES: OnceLock<SpinLock<BTreeMap<u64, Arc<InputDeviceState>>>> = OnceLock::new();
static NEXT_EVENT_INDEX: AtomicU32 = AtomicU32::new(0);

fn input_registry() -> &'static SpinLock<BTreeMap<u64, Arc<InputDeviceState>>> {
    INPUT_DEVICES.get_or_init(|| SpinLock::new(BTreeMap::new()))
}

/// Kernel-internal handle owning a `/dev/input/event*` node (for USB HID, etc.).
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
pub struct KernelInputHandle {
    dev: Arc<InputDeviceState>,
}

#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
impl KernelInputHandle {
    /// Registers a USB keyboard device under `/dev/input/event<N>` with `EV_SYN | EV_KEY`
    /// capabilities covering standard Linux `KEY_*` codes (`0..=255`).
    pub fn register_usb_keyboard(
        dev_name: &str,
        vendor: u16,
        product: u16,
        version: u16,
    ) -> Result<Self> {
        let key_bits = usb_keyboard_key_bits();

        let id = InputId {
            bustype: BUS_USB,
            vendor,
            product,
            version,
        };
        let (minor, node_name, dev) = {
            let mut reg = input_registry().lock_save_irq();
            if reg.len() >= MAX_UINPUT_DEVS {
                return Err(KernelError::NoMemory);
            }
            let mut chosen: Option<(u32, u64)> = None;
            for _ in 0..=MAX_UINPUT_DEVS {
                let idx = NEXT_EVENT_INDEX.fetch_add(1, Ordering::Relaxed);
                let minor = EVENT_MINOR_BASE + u64::from(idx);
                if !reg.contains_key(&minor) {
                    chosen = Some((idx, minor));
                    break;
                }
            }
            let Some((idx, minor)) = chosen else {
                return Err(KernelError::NoMemory);
            };
            let node_name = format!("event{idx}");
            let dev = Arc::new(InputDeviceState::new(
                minor,
                node_name.clone(),
                String::from(dev_name),
                id,
                (1u32 << EV_SYN) | (1u32 << EV_KEY),
                key_bits,
            ));
            reg.insert(minor, dev.clone());
            (minor, node_name, dev)
        };

        if let Err(e) = devfs().mknod_in_dir(
            "input",
            &node_name,
            CharDevDescriptor {
                major: ReservedMajors::Input as _,
                minor,
            },
            FilePermissions::from_bits_retain(0o666),
        ) {
            input_registry().lock_save_irq().remove(&minor);
            return Err(e);
        }

        Ok(Self { dev })
    }

    /// Returns the `/dev/input/<name>` node name (e.g. `"event0"`).
    pub fn node_name(&self) -> &str {
        &self.dev.node_name
    }

    /// Returns the assigned input minor number (`>= 64`).
    pub fn minor(&self) -> u64 {
        self.dev.minor
    }

    /// Injects `(linux_keycode, value)` pairs as `EV_KEY` events followed by a
    /// trailing `EV_SYN / SYN_REPORT` frame. No-op when `keys` is empty.
    pub fn inject_key_events(&self, keys: &[(u16, i32)]) {
        if keys.is_empty() {
            return;
        }
        let now = uptime();
        let tv_sec = i64::try_from(now.as_secs()).unwrap_or(i64::MAX);
        let tv_usec = i64::from(now.subsec_micros());
        let mut events = Vec::with_capacity(keys.len() + 1);
        for &(code, value) in keys {
            events.push(InputEvent {
                tv_sec,
                tv_usec,
                ev_type: EV_KEY,
                code,
                value,
            });
        }
        events.push(InputEvent {
            tv_sec,
            tv_usec,
            ev_type: EV_SYN,
            code: SYN_REPORT,
            value: 0,
        });
        self.dev.push_events(&events);
    }

    /// Registers a USB mouse device under `/dev/input/event<N>` with `EV_SYN | EV_KEY | EV_REL`
    /// capabilities (`BTN_LEFT..=BTN_TASK`).
    pub fn register_usb_mouse(
        dev_name: &str,
        vendor: u16,
        product: u16,
        version: u16,
    ) -> Result<Self> {
        const EV_REL: u16 = 0x02;
        let mut key_bits = vec![0u64; KEY_BITS_WORDS];
        // BTN_LEFT (0x110 = 272) ..= BTN_TASK (0x117 = 279) live in word 4 bits 16..=23.
        key_bits[4] = 0x00FF_0000;

        let id = InputId {
            bustype: BUS_USB,
            vendor,
            product,
            version,
        };
        let (minor, node_name, dev) = {
            let mut reg = input_registry().lock_save_irq();
            if reg.len() >= MAX_UINPUT_DEVS {
                return Err(KernelError::NoMemory);
            }
            let mut chosen: Option<(u32, u64)> = None;
            for _ in 0..=MAX_UINPUT_DEVS {
                let idx = NEXT_EVENT_INDEX.fetch_add(1, Ordering::Relaxed);
                let minor = EVENT_MINOR_BASE + u64::from(idx);
                if !reg.contains_key(&minor) {
                    chosen = Some((idx, minor));
                    break;
                }
            }
            let Some((idx, minor)) = chosen else {
                return Err(KernelError::NoMemory);
            };
            let node_name = format!("event{idx}");
            let dev = Arc::new(InputDeviceState::new(
                minor,
                node_name.clone(),
                String::from(dev_name),
                id,
                (1u32 << EV_SYN) | (1u32 << EV_KEY) | (1u32 << EV_REL),
                key_bits,
            ));
            reg.insert(minor, dev.clone());
            (minor, node_name, dev)
        };

        if let Err(e) = devfs().mknod_in_dir(
            "input",
            &node_name,
            CharDevDescriptor {
                major: ReservedMajors::Input as _,
                minor,
            },
            FilePermissions::from_bits_retain(0o666),
        ) {
            input_registry().lock_save_irq().remove(&minor);
            return Err(e);
        }

        Ok(Self { dev })
    }

    /// Injects `(ev_type, code, value)` triples followed by a trailing `EV_SYN / SYN_REPORT`.
    pub fn inject_input_events(&self, incoming: &[(u16, u16, i32)]) {
        if incoming.is_empty() {
            return;
        }
        let now = uptime();
        let tv_sec = i64::try_from(now.as_secs()).unwrap_or(i64::MAX);
        let tv_usec = i64::from(now.subsec_micros());
        let mut events = Vec::with_capacity(incoming.len() + 1);
        for &(ev_type, code, value) in incoming {
            events.push(InputEvent {
                tv_sec,
                tv_usec,
                ev_type,
                code,
                value,
            });
        }
        events.push(InputEvent {
            tv_sec,
            tv_usec,
            ev_type: EV_SYN,
            code: SYN_REPORT,
            value: 0,
        });
        self.dev.push_events(&events);
    }

    /// Unregisters the event node from `devfs` and wakes blocked readers.
    pub fn unregister(self) {
        self.dev.destroy();
        input_registry().lock_save_irq().remove(&self.dev.minor);
        devfs().unlink_in_dir("input", &self.dev.node_name);
    }
}

struct UinputFileOps {
    name: Option<String>,
    id: InputId,
    ev_bits: u32,
    key_bits: Vec<u64>,
    active: Option<Arc<InputDeviceState>>,
}

impl UinputFileOps {
    fn new() -> Self {
        Self {
            name: None,
            id: InputId::default(),
            ev_bits: 0,
            key_bits: vec![0u64; KEY_BITS_WORDS],
            active: None,
        }
    }

    fn destroy_active(&mut self) {
        if let Some(dev) = self.active.take() {
            dev.destroy();
            input_registry().lock_save_irq().remove(&dev.minor);
            devfs().unlink_in_dir("input", &dev.node_name);
        }
    }
}

#[async_trait]
impl FileOps for UinputFileOps {
    async fn readat(&mut self, _buf: UA, _count: usize, _offset: u64) -> Result<usize> {
        Err(KernelError::InvalidValue)
    }

    async fn writeat(&mut self, buf: UA, count: usize, _offset: u64) -> Result<usize> {
        if let Some(ref dev) = self.active {
            let ev_sz = size_of::<InputEvent>();
            let n_events = (count / ev_sz).min(MAX_QUEUED_EVENTS);
            if n_events == 0 {
                return Err(KernelError::InvalidValue);
            }
            let mut raw = vec![0u8; n_events * ev_sz];
            copy_from_user_slice(buf, &mut raw).await?;

            let now = uptime();
            let now_sec = i64::try_from(now.as_secs()).unwrap_or(i64::MAX);
            let now_usec = i64::from(now.subsec_micros());
            let mut events = Vec::with_capacity(n_events);
            for chunk in raw.as_chunks::<{ size_of::<InputEvent>() }>().0 {
                let mut ev = libkernel::pod::from_bytes::<InputEvent>(chunk)
                    .ok_or(KernelError::InvalidValue)?;
                if ev.tv_sec == 0 && ev.tv_usec == 0 {
                    ev.tv_sec = now_sec;
                    ev.tv_usec = now_usec;
                }
                events.push(ev);
            }
            dev.push_events(&events);
            return Ok(raw.len());
        }

        if count < size_of::<UinputUserDev>() {
            return Err(KernelError::InvalidValue);
        }
        let udev = copy_from_user(TUA::<UinputUserDev>::from_value(buf.value())).await?;
        self.name = Some(parse_c_name(&udev.name));
        self.id = udev.id;
        Ok(count)
    }

    async fn ioctl(&mut self, _ctx: &mut FileCtx, request: usize, argp: usize) -> Result<usize> {
        match request {
            UI_SET_EVBIT => {
                set_ev_bit(&mut self.ev_bits, argp).map_err(|_| KernelError::InvalidValue)?;
                Ok(0)
            }
            UI_SET_KEYBIT => {
                set_key_bit(&mut self.key_bits, argp).map_err(|_| KernelError::InvalidValue)?;
                Ok(0)
            }
            UI_SET_RELBIT | UI_SET_ABSBIT => Ok(0),
            UI_DEV_SETUP => {
                if self.active.is_some() {
                    return Err(KernelError::InvalidValue);
                }
                let setup = copy_from_user(TUA::<UinputSetup>::from_value(argp)).await?;
                self.id = setup.id;
                self.name = Some(parse_c_name(&setup.name));
                Ok(0)
            }
            UI_DEV_CREATE => {
                if self.active.is_some() {
                    return Err(KernelError::InvalidValue);
                }
                let dev_name = self
                    .name
                    .clone()
                    .unwrap_or_else(|| String::from("moss-uinput"));
                let (minor, node_name, dev) = {
                    let mut reg = input_registry().lock_save_irq();
                    if reg.len() >= MAX_UINPUT_DEVS {
                        return Err(KernelError::NoMemory);
                    }
                    let mut chosen: Option<(u32, u64)> = None;
                    for _ in 0..=MAX_UINPUT_DEVS {
                        let idx = NEXT_EVENT_INDEX.fetch_add(1, Ordering::Relaxed);
                        let minor = 64u64 + u64::from(idx);
                        if !reg.contains_key(&minor) {
                            chosen = Some((idx, minor));
                            break;
                        }
                    }
                    let Some((idx, minor)) = chosen else {
                        return Err(KernelError::NoMemory);
                    };
                    let node_name = format!("event{idx}");
                    let dev = Arc::new(InputDeviceState::new(
                        minor,
                        node_name.clone(),
                        dev_name,
                        self.id,
                        self.ev_bits,
                        self.key_bits.clone(),
                    ));
                    reg.insert(minor, dev.clone());
                    (minor, node_name, dev)
                };

                if let Err(e) = devfs().mknod_in_dir(
                    "input",
                    &node_name,
                    CharDevDescriptor {
                        major: ReservedMajors::Input as _,
                        minor,
                    },
                    FilePermissions::from_bits_retain(0o666),
                ) {
                    input_registry().lock_save_irq().remove(&minor);
                    return Err(e);
                }
                self.active = Some(dev);
                Ok(0)
            }
            UI_DEV_DESTROY => {
                self.destroy_active();
                Ok(0)
            }
            _ => Err(KernelError::NotATty),
        }
    }

    async fn release(&mut self, _ctx: &FileCtx) -> Result<()> {
        self.destroy_active();
        Ok(())
    }
}

struct EvdevFileOps {
    dev: Arc<InputDeviceState>,
}

#[async_trait]
impl FileOps for EvdevFileOps {
    async fn read(&mut self, ctx: &mut FileCtx, buf: UA, count: usize) -> Result<usize> {
        let ev_sz = size_of::<InputEvent>();
        if count < ev_sz {
            return Err(KernelError::InvalidValue);
        }
        let max_events = count / ev_sz;

        loop {
            let mut drained = Vec::new();
            let mut destroyed = false;
            self.dev.queue.update(|q| {
                let batch = q.drain_up_to(max_events);
                if !batch.is_empty() {
                    drained = batch;
                } else if q.is_destroyed() {
                    destroyed = true;
                }
                WakeupType::None
            });

            if !drained.is_empty() {
                let mut raw = Vec::with_capacity(drained.len() * ev_sz);
                for ev in drained {
                    let bytes = libkernel::pod::as_bytes(&ev);
                    raw.extend_from_slice(bytes);
                }
                copy_to_user_slice(&raw, buf).await?;
                return Ok(raw.len());
            }

            if destroyed {
                return Ok(0);
            }

            if ctx.flags.contains(OpenFlags::O_NONBLOCK) {
                return Err(KernelError::TryAgain);
            }

            self.poll_read_ready().await?;
        }
    }

    async fn readat(&mut self, _buf: UA, _count: usize, _offset: u64) -> Result<usize> {
        Err(KernelError::InvalidValue)
    }

    async fn writeat(&mut self, _buf: UA, _count: usize, _offset: u64) -> Result<usize> {
        Err(KernelError::InvalidValue)
    }

    fn poll_read_ready(&self) -> Pin<Box<dyn Future<Output = Result<()>> + Send>> {
        let dev = self.dev.clone();
        Box::pin(async move {
            dev.queue
                .wait_until(|q| (!q.is_empty() || q.is_destroyed()).then_some(()))
                .await;
            Ok(())
        })
    }

    async fn ioctl(&mut self, _ctx: &mut FileCtx, request: usize, argp: usize) -> Result<usize> {
        match decode_evdev_ioctl(request) {
            EvdevIoctl::Version => {
                copy_to_user(TUA::<i32>::from_value(argp), EVDEV_VERSION).await?;
                Ok(0)
            }
            EvdevIoctl::Id => {
                copy_to_user(TUA::<InputId>::from_value(argp), self.dev.id).await?;
                Ok(0)
            }
            EvdevIoctl::Name { len } => {
                if len == 0 {
                    return Ok(0);
                }
                let mut name_bytes = self.dev.dev_name.as_bytes().to_vec();
                name_bytes.push(0);
                let to_copy = len.min(name_bytes.len());
                copy_to_user_slice(&name_bytes[..to_copy], UA::from_value(argp)).await?;
                Ok(to_copy)
            }
            EvdevIoctl::Bits { ev_kind, len } => {
                if len == 0 {
                    return Ok(0);
                }
                let resp =
                    encode_evbit_response(self.dev.ev_bits, &self.dev.key_bits, ev_kind, len);
                copy_to_user_slice(&resp, UA::from_value(argp)).await?;
                Ok(resp.len())
            }
            EvdevIoctl::Unknown => Err(KernelError::NotATty),
        }
    }
}

struct UinputDev;

impl OpenableDevice for UinputDev {
    fn open(&self, flags: OpenFlags) -> Result<Arc<OpenFile>> {
        Ok(Arc::new(OpenFile::new(
            Box::new(UinputFileOps::new()),
            flags,
        )))
    }
}

struct UinputCharDev {
    dev: Arc<dyn OpenableDevice>,
}

impl CharDriver for UinputCharDev {
    fn get_device(&self, minor: u64) -> Option<Arc<dyn OpenableDevice>> {
        if minor == 0 {
            Some(self.dev.clone())
        } else {
            None
        }
    }
}

struct EvdevOpenable(Arc<InputDeviceState>);

impl OpenableDevice for EvdevOpenable {
    fn open(&self, flags: OpenFlags) -> Result<Arc<OpenFile>> {
        Ok(Arc::new(OpenFile::new(
            Box::new(EvdevFileOps {
                dev: self.0.clone(),
            }),
            flags,
        )))
    }
}

struct InputCharDev;

impl CharDriver for InputCharDev {
    fn get_device(&self, minor: u64) -> Option<Arc<dyn OpenableDevice>> {
        let dev = input_registry().lock_save_irq().get(&minor).cloned()?;
        Some(Arc::new(EvdevOpenable(dev)))
    }
}

pub fn input_chardev_init(_bus: &mut PlatformBus, dm: &mut DriverManager) -> Result<()> {
    devfs().mknod(
        "uinput".into(),
        CharDevDescriptor {
            major: ReservedMajors::Uinput as _,
            minor: 0,
        },
        FilePermissions::from_bits_retain(0o666),
    )?;
    dm.register_char_driver(
        ReservedMajors::Uinput as _,
        Arc::new(UinputCharDev {
            dev: Arc::new(UinputDev),
        }),
    )?;
    dm.register_char_driver(ReservedMajors::Input as _, Arc::new(InputCharDev))?;
    Ok(())
}

kernel_driver!(input_chardev_init);
