use alloc::{
    boxed::Box,
    collections::{BTreeMap, VecDeque},
    format,
    string::String,
    sync::Arc,
    vec,
    vec::Vec,
};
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
    UserCopyable, copy_from_user, copy_from_user_slice, copy_to_user, copy_to_user_slice,
};
use crate::sync::{CondVar, OnceLock, SpinLock};

const UI_DEV_CREATE: usize = 0x5501;
const UI_DEV_DESTROY: usize = 0x5502;
const UI_DEV_SETUP: usize = 0x405C_5503;
const UI_SET_EVBIT: usize = 0x4004_5564;
const UI_SET_KEYBIT: usize = 0x4004_5565;
const UI_SET_RELBIT: usize = 0x4004_5566;
const UI_SET_ABSBIT: usize = 0x4004_5567;

const EVIOCGVERSION: usize = 0x8004_4501;
const EVIOCGID: usize = 0x8008_4502;
const IOC_SIZE_MASK: usize = 0x3FFF << 16;
const EVIOCGNAME_BASE: usize = 0x8000_4506;
const EVIOCGBIT_BASE: usize = 0x8000_4520;

const MAX_UINPUT_DEVS: usize = 64;
const MAX_QUEUED_EVENTS: usize = 1024;
const UINPUT_MAX_NAME_SIZE: usize = 80;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct InputId {
    bustype: u16,
    vendor: u16,
    product: u16,
    version: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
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
#[derive(Clone, Copy)]
struct UinputSetup {
    id: InputId,
    name: [u8; UINPUT_MAX_NAME_SIZE],
    ff_effects_max: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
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

// SAFETY: Input ABI structs are plain `#[repr(C)]` `Copy` POD values.
unsafe impl UserCopyable for InputId {}
unsafe impl UserCopyable for UinputUserDev {}
unsafe impl UserCopyable for UinputSetup {}
unsafe impl UserCopyable for InputEvent {}

struct EventQueueState {
    events: VecDeque<InputEvent>,
    destroyed: bool,
}

struct InputDeviceState {
    minor: u64,
    node_name: String,
    dev_name: String,
    id: InputId,
    ev_bits: u32,
    key_bits: Vec<u64>,
    queue: CondVar<EventQueueState>,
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
            queue: CondVar::new(EventQueueState {
                events: VecDeque::new(),
                destroyed: false,
            }),
        }
    }

    fn push_events(&self, incoming: &[InputEvent]) {
        self.queue.update(|q| {
            if q.destroyed {
                return WakeupType::None;
            }
            for &ev in incoming {
                if q.events.len() >= MAX_QUEUED_EVENTS {
                    q.events.pop_front();
                }
                q.events.push_back(ev);
            }
            WakeupType::All
        });
    }

    fn destroy(&self) {
        self.queue.update(|q| {
            q.destroyed = true;
            WakeupType::All
        });
    }
}

static INPUT_DEVICES: OnceLock<SpinLock<BTreeMap<u64, Arc<InputDeviceState>>>> = OnceLock::new();
static NEXT_EVENT_INDEX: AtomicU32 = AtomicU32::new(0);

fn input_registry() -> &'static SpinLock<BTreeMap<u64, Arc<InputDeviceState>>> {
    INPUT_DEVICES.get_or_init(|| SpinLock::new(BTreeMap::new()))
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
            key_bits: vec![0u64; 12],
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

fn parse_c_name(raw: &[u8]) -> String {
    let nul = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    let s = core::str::from_utf8(&raw[..nul]).unwrap_or("moss-uinput");
    if s.is_empty() {
        String::from("moss-uinput")
    } else {
        String::from(s)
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
                // SAFETY: `chunk` is 24 bytes and `InputEvent` is `Copy` POD;
                // `read_unaligned` handles arbitrary `u8` buffer alignment.
                let mut ev = unsafe { chunk.as_ptr().cast::<InputEvent>().read_unaligned() };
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
                if argp > 31 {
                    return Err(KernelError::InvalidValue);
                }
                self.ev_bits |= 1u32 << argp;
                Ok(0)
            }
            UI_SET_KEYBIT => {
                if argp >= self.key_bits.len() * 64 {
                    return Err(KernelError::InvalidValue);
                }
                self.key_bits[argp / 64] |= 1u64 << (argp % 64);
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
                if !q.events.is_empty() {
                    let take = max_events.min(q.events.len());
                    drained = q.events.drain(..take).collect();
                } else if q.destroyed {
                    destroyed = true;
                }
                WakeupType::None
            });

            if !drained.is_empty() {
                let mut raw = Vec::with_capacity(drained.len() * ev_sz);
                for ev in drained {
                    // SAFETY: `InputEvent` is `#[repr(C)]` `Copy` POD with no padding holes.
                    let bytes =
                        unsafe { core::slice::from_raw_parts((&raw const ev).cast::<u8>(), ev_sz) };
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
                .wait_until(|q| (!q.events.is_empty() || q.destroyed).then_some(()))
                .await;
            Ok(())
        })
    }

    async fn ioctl(&mut self, _ctx: &mut FileCtx, request: usize, argp: usize) -> Result<usize> {
        if request == EVIOCGVERSION {
            copy_to_user(TUA::<i32>::from_value(argp), 0x0001_0001i32).await?;
            return Ok(0);
        }
        if request == EVIOCGID {
            copy_to_user(TUA::<InputId>::from_value(argp), self.dev.id).await?;
            return Ok(0);
        }

        let base = request & !IOC_SIZE_MASK;
        let len = (request & IOC_SIZE_MASK) >> 16;
        if base == EVIOCGNAME_BASE {
            if len == 0 {
                return Ok(0);
            }
            let mut name_bytes = self.dev.dev_name.as_bytes().to_vec();
            name_bytes.push(0);
            let to_copy = len.min(name_bytes.len());
            copy_to_user_slice(&name_bytes[..to_copy], UA::from_value(argp)).await?;
            return Ok(to_copy);
        }

        if (EVIOCGBIT_BASE..=EVIOCGBIT_BASE + 0x1F).contains(&base) {
            let ev_kind = base - EVIOCGBIT_BASE;
            if len == 0 {
                return Ok(0);
            }
            let src: Vec<u8> = match ev_kind {
                0 => self.dev.ev_bits.to_le_bytes().to_vec(),
                1 => self
                    .dev
                    .key_bits
                    .iter()
                    .flat_map(|w| w.to_le_bytes())
                    .collect(),
                _ => vec![0u8; len.min(8)],
            };
            let to_copy = len.min(src.len());
            copy_to_user_slice(&src[..to_copy], UA::from_value(argp)).await?;
            return Ok(to_copy);
        }

        Err(KernelError::NotATty)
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
