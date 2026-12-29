#[cfg(not(all(target_os = "linux", target_pointer_width = "64")))]
compile_error!("aegis-linux-shm targets 64-bit Linux only.");

use core::ffi::{c_int, c_long, c_void};
use core::mem::{align_of, size_of};
use core::ptr;
use core::sync::atomic::{AtomicI32, AtomicI64, AtomicU64};
use std::fs::{self, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};

pub use aegis_core::cbf::{CbfPolicy, CbfState, MotionCmd};
pub use aegis_core::reflex::{LifReflexDetector, ReflexSpike, SensorFrame, TinyAiPolicy};
pub use aegis_core::trading::{
    MarketReflexDetector, MarketTick, OrderProposal, RiskState, TradingRiskPolicy, SIDE_BUY,
    SIDE_FLATTEN, SIDE_HOLD, SIDE_SELL,
};
use aegis_core::shm::{
    CachePadded, ShmError, ShmMailboxLayout, ShmPod, ShmRingLayout, DOMAIN_PD_AI, DOMAIN_PD_IO,
    DOMAIN_PD_REFLEX,
};

pub type VelCmd = MotionCmd;

const PROT_READ: c_int = 0x1;
const PROT_WRITE: c_int = 0x2;
const MAP_SHARED: c_int = 0x01;
const MAP_FAILED: *mut c_void = !0usize as *mut c_void;
const CLOCK_MONOTONIC: c_int = 1;
const TIMER_ABSTIME: c_int = 1;
const EINTR: c_int = 4;

const SCHED_FIFO: c_int = 1;
const MCL_CURRENT: c_int = 1;
const MCL_FUTURE: c_int = 2;

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "riscv64"))]
pub const SIGKILL: c_int = 9;
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "riscv64"))]
pub const SIGSTOP: c_int = 19;
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "riscv64"))]
pub const SIGCONT: c_int = 18;

pub const RING_CAP: usize = 64;
pub const MAX_SPEED_MM_S: i32 = 500;
pub const MAX_ACCEL_MM_S2: i32 = 2_000;
pub const MAX_BRAKE_MM_S2: i32 = 2_000;
pub const MARGIN_MM: i64 = 50;
pub const HORIZON_NS: u64 = 30_000_000; // 30 ms freshness window
pub const CRIT_PERIOD_NS: u64 = 10_000_000; // 10 ms (100 Hz)
pub const AI_PERIOD_NS: u64 = 4_000_000; // 4 ms (250 Hz)

#[repr(C)]
struct Timespec {
    tv_sec: c_long,
    tv_nsec: c_long,
}

#[repr(C)]
struct SchedParam {
    sched_priority: c_int,
}

extern "C" {
    fn mmap(
        addr: *mut c_void,
        len: usize,
        prot: c_int,
        flags: c_int,
        fd: c_int,
        offset: i64,
    ) -> *mut c_void;
    fn munmap(addr: *mut c_void, len: usize) -> c_int;
    fn clock_gettime(clk_id: c_int, tp: *mut Timespec) -> c_int;
    fn clock_nanosleep(
        clk_id: c_int,
        flags: c_int,
        request: *const Timespec,
        remain: *mut Timespec,
    ) -> c_int;
    fn kill(pid: c_int, sig: c_int) -> c_int;
    fn sched_setscheduler(pid: c_int, policy: c_int, param: *const SchedParam) -> c_int;
    fn mlockall(flags: c_int) -> c_int;
}

pub fn now_monotonic_ns() -> u64 {
    let mut ts = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let rc = unsafe { clock_gettime(CLOCK_MONOTONIC, &mut ts) };
    assert_eq!(rc, 0, "clock_gettime(CLOCK_MONOTONIC) failed");
    (ts.tv_sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(ts.tv_nsec as u64)
}

pub fn sleep_until_ns(target_ns: u64) {
    let ts = Timespec {
        tv_sec: (target_ns / 1_000_000_000) as c_long,
        tv_nsec: (target_ns % 1_000_000_000) as c_long,
    };
    while unsafe { clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &ts, ptr::null_mut()) } == EINTR
    {
    }
}

pub fn send_signal(pid: u32, sig: c_int) -> io::Result<()> {
    if pid == 0 || pid > i32::MAX as u32 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid PID"));
    }
    let rc = unsafe { kill(pid as c_int, sig) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Best-effort real-time setup: locks current/future pages and requests `SCHED_FIFO`.
pub fn try_enable_rt(priority: c_int) -> Result<(), String> {
    if unsafe { mlockall(MCL_CURRENT | MCL_FUTURE) } != 0 {
        return Err(format!("mlockall failed: {}", io::Error::last_os_error()));
    }
    let param = SchedParam {
        sched_priority: priority,
    };
    if unsafe { sched_setscheduler(0, SCHED_FIFO, &param) } != 0 {
        return Err(format!(
            "sched_setscheduler(SCHED_FIFO, {priority}) failed: {}",
            io::Error::last_os_error()
        ));
    }
    Ok(())
}

/// Exact micrometer-resolution 1D plant eliminating integer rounding drift over long runs.
#[derive(Copy, Clone, Debug)]
pub struct KinematicPlant {
    dist_um: i128,
    pub state: CbfState,
}

impl KinematicPlant {
    pub fn new(start_dist_mm: i64, dt_ns: u64, horizon_ns: u64, max_accel_mm_s2: i32) -> Self {
        Self {
            dist_um: (start_dist_mm as i128) * 1_000,
            state: CbfState {
                dist_mm: start_dist_mm,
                vel_mm_s: 0,
                max_speed_mm_s: MAX_SPEED_MM_S,
                max_accel_mm_s2,
                max_brake_mm_s2: MAX_BRAKE_MM_S2,
                dt_ns,
                tau_ns: horizon_ns.saturating_add(dt_ns),
                margin_mm: MARGIN_MM,
            },
        }
    }

    pub fn apply(&mut self, applied_vel_mm_s: i32) {
        let disp_um = ((self.state.vel_mm_s as i128 + applied_vel_mm_s as i128)
            * self.state.dt_ns as i128)
            / 2_000_000;
        self.dist_um -= disp_um;
        self.state.dist_mm = (self.dist_um / 1_000) as i64;
        self.state.vel_mm_s = applied_vel_mm_s;
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct EventSample {
    pub kind: u32,
    pub seq: u32,
    pub value: i32,
    pub _pad: i32,
}
unsafe impl ShmPod for EventSample {}

/// Shared memory arena combining all Aegis-0 transports and `PD-Crit` telemetry.
#[repr(C, align(64))]
pub struct SharedArena {
    pub proposal_mb: ShmMailboxLayout<VelCmd>,
    pub event_ring: ShmRingLayout<EventSample, RING_CAP>,
    pub sensor_ring: ShmRingLayout<SensorFrame, RING_CAP>,
    pub reflex_ring: ShmRingLayout<ReflexSpike, RING_CAP>,
    pub reflex_mb: ShmMailboxLayout<VelCmd>,
    pub tick_ring: ShmRingLayout<MarketTick, RING_CAP>,
    pub trade_mb: ShmMailboxLayout<OrderProposal>,
    pub trade_reflex_mb: ShmMailboxLayout<OrderProposal>,
    pub crit_vel_feedback: CachePadded<AtomicI32>,
    pub crit_dist_feedback: CachePadded<AtomicI64>,
    pub reflex_frames_in: CachePadded<AtomicU64>,
    pub reflex_spikes_out: CachePadded<AtomicU64>,
    pub trade_epoch: CachePadded<AtomicU64>,
    pub latest_spread_bps: CachePadded<AtomicU64>,
    pub latest_price_micro: CachePadded<AtomicI64>,
}

impl SharedArena {
    pub fn request_stop(&self) {
        self.proposal_mb.request_stop();
        self.event_ring.request_stop();
        self.sensor_ring.request_stop();
        self.reflex_ring.request_stop();
        self.reflex_mb.request_stop();
        self.tick_ring.request_stop();
        self.trade_mb.request_stop();
        self.trade_reflex_mb.request_stop();
    }

    pub fn clear_stop(&self) {
        use core::sync::atomic::Ordering;
        self.proposal_mb.meta.stop_flag.store(0, Ordering::Release);
        self.event_ring.meta.stop_flag.store(0, Ordering::Release);
        self.sensor_ring.meta.stop_flag.store(0, Ordering::Release);
        self.reflex_ring.meta.stop_flag.store(0, Ordering::Release);
        self.reflex_mb.meta.stop_flag.store(0, Ordering::Release);
        self.tick_ring.meta.stop_flag.store(0, Ordering::Release);
        self.trade_mb.meta.stop_flag.store(0, Ordering::Release);
        self.trade_reflex_mb.meta.stop_flag.store(0, Ordering::Release);
    }

    pub fn is_stop_requested(&self) -> bool {
        self.proposal_mb.is_stop_requested()
            || self.event_ring.is_stop_requested()
            || self.sensor_ring.is_stop_requested()
            || self.reflex_ring.is_stop_requested()
            || self.reflex_mb.is_stop_requested()
            || self.tick_ring.is_stop_requested()
            || self.trade_mb.is_stop_requested()
            || self.trade_reflex_mb.is_stop_requested()
    }
}

fn shm_err_to_io(err: ShmError) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("SHM validation failed: {err:?}"),
    )
}

pub struct ShmRegion {
    ptr: *mut SharedArena,
    len: usize,
    path: PathBuf,
    owner: bool,
}

impl ShmRegion {
    pub fn create(path: impl Into<PathBuf>) -> io::Result<Self> {
        let path = path.into();
        if !path.starts_with("/dev/shm/") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "shm path must live under /dev/shm/",
            ));
        }
        let len = size_of::<SharedArena>();
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)?;
        if let Err(e) = file.set_len(len as u64) {
            let _ = fs::remove_file(&path);
            return Err(e);
        }
        let raw = unsafe {
            mmap(
                ptr::null_mut(),
                len,
                PROT_READ | PROT_WRITE,
                MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        if raw == MAP_FAILED {
            let err = io::Error::last_os_error();
            let _ = fs::remove_file(&path);
            return Err(err);
        }
        let ptr = raw as *mut SharedArena;
        if (ptr as usize) % align_of::<SharedArena>() != 0 {
            unsafe {
                munmap(raw, len);
            }
            let _ = fs::remove_file(&path);
            return Err(shm_err_to_io(ShmError::BadAlignment));
        }
        unsafe {
            if let Err(e) =
                ShmMailboxLayout::init_raw(ptr::addr_of_mut!((*ptr).proposal_mb), DOMAIN_PD_AI)
            {
                munmap(raw, len);
                let _ = fs::remove_file(&path);
                return Err(shm_err_to_io(e));
            }
            if let Err(e) =
                ShmRingLayout::init_raw(ptr::addr_of_mut!((*ptr).event_ring), DOMAIN_PD_REFLEX)
            {
                munmap(raw, len);
                let _ = fs::remove_file(&path);
                return Err(shm_err_to_io(e));
            }
            if let Err(e) =
                ShmRingLayout::init_raw(ptr::addr_of_mut!((*ptr).sensor_ring), DOMAIN_PD_IO)
            {
                munmap(raw, len);
                let _ = fs::remove_file(&path);
                return Err(shm_err_to_io(e));
            }
            if let Err(e) =
                ShmRingLayout::init_raw(ptr::addr_of_mut!((*ptr).reflex_ring), DOMAIN_PD_REFLEX)
            {
                munmap(raw, len);
                let _ = fs::remove_file(&path);
                return Err(shm_err_to_io(e));
            }
            if let Err(e) =
                ShmMailboxLayout::init_raw(ptr::addr_of_mut!((*ptr).reflex_mb), DOMAIN_PD_REFLEX)
            {
                munmap(raw, len);
                let _ = fs::remove_file(&path);
                return Err(shm_err_to_io(e));
            }
            if let Err(e) =
                ShmRingLayout::init_raw(ptr::addr_of_mut!((*ptr).tick_ring), DOMAIN_PD_IO)
            {
                munmap(raw, len);
                let _ = fs::remove_file(&path);
                return Err(shm_err_to_io(e));
            }
            if let Err(e) =
                ShmMailboxLayout::init_raw(ptr::addr_of_mut!((*ptr).trade_mb), DOMAIN_PD_AI)
            {
                munmap(raw, len);
                let _ = fs::remove_file(&path);
                return Err(shm_err_to_io(e));
            }
            if let Err(e) = ShmMailboxLayout::init_raw(
                ptr::addr_of_mut!((*ptr).trade_reflex_mb),
                DOMAIN_PD_REFLEX,
            ) {
                munmap(raw, len);
                let _ = fs::remove_file(&path);
                return Err(shm_err_to_io(e));
            }
            ptr::write(
                ptr::addr_of_mut!((*ptr).crit_vel_feedback),
                CachePadded::new(AtomicI32::new(0)),
            );
            ptr::write(
                ptr::addr_of_mut!((*ptr).crit_dist_feedback),
                CachePadded::new(AtomicI64::new(0)),
            );
            ptr::write(
                ptr::addr_of_mut!((*ptr).reflex_frames_in),
                CachePadded::new(AtomicU64::new(0)),
            );
            ptr::write(
                ptr::addr_of_mut!((*ptr).reflex_spikes_out),
                CachePadded::new(AtomicU64::new(0)),
            );
            ptr::write(
                ptr::addr_of_mut!((*ptr).trade_epoch),
                CachePadded::new(AtomicU64::new(1)),
            );
            ptr::write(
                ptr::addr_of_mut!((*ptr).latest_spread_bps),
                CachePadded::new(AtomicU64::new(0)),
            );
            ptr::write(
                ptr::addr_of_mut!((*ptr).latest_price_micro),
                CachePadded::new(AtomicI64::new(0)),
            );
        }
        Ok(Self {
            ptr,
            len,
            path,
            owner: true,
        })
    }

    pub fn open(path: &Path) -> io::Result<Self> {
        if !path.starts_with("/dev/shm/") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "shm path must live under /dev/shm/",
            ));
        }
        let len = size_of::<SharedArena>();
        let file = OpenOptions::new().read(true).write(true).open(path)?;
        if (file.metadata()?.len() as usize) < len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "shared memory file smaller than SharedArena",
            ));
        }
        let raw = unsafe {
            mmap(
                ptr::null_mut(),
                len,
                PROT_READ | PROT_WRITE,
                MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        if raw == MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let ptr = raw as *mut SharedArena;
        unsafe {
            if let Err(e) = ShmMailboxLayout::validate_raw(ptr::addr_of!((*ptr).proposal_mb)) {
                munmap(raw, len);
                return Err(shm_err_to_io(e));
            }
            if let Err(e) = ShmRingLayout::validate_raw(ptr::addr_of!((*ptr).event_ring)) {
                munmap(raw, len);
                return Err(shm_err_to_io(e));
            }
            if let Err(e) = ShmRingLayout::validate_raw(ptr::addr_of!((*ptr).sensor_ring)) {
                munmap(raw, len);
                return Err(shm_err_to_io(e));
            }
            if let Err(e) = ShmRingLayout::validate_raw(ptr::addr_of!((*ptr).reflex_ring)) {
                munmap(raw, len);
                return Err(shm_err_to_io(e));
            }
            if let Err(e) = ShmMailboxLayout::validate_raw(ptr::addr_of!((*ptr).reflex_mb)) {
                munmap(raw, len);
                return Err(shm_err_to_io(e));
            }
            if let Err(e) = ShmRingLayout::validate_raw(ptr::addr_of!((*ptr).tick_ring)) {
                munmap(raw, len);
                return Err(shm_err_to_io(e));
            }
            if let Err(e) = ShmMailboxLayout::validate_raw(ptr::addr_of!((*ptr).trade_mb)) {
                munmap(raw, len);
                return Err(shm_err_to_io(e));
            }
            if let Err(e) = ShmMailboxLayout::validate_raw(ptr::addr_of!((*ptr).trade_reflex_mb)) {
                munmap(raw, len);
                return Err(shm_err_to_io(e));
            }
        }
        Ok(Self {
            ptr,
            len,
            path: path.to_path_buf(),
            owner: false,
        })
    }

    pub fn arena(&self) -> &SharedArena {
        unsafe { &*self.ptr }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for ShmRegion {
    fn drop(&mut self) {
        unsafe {
            munmap(self.ptr as *mut c_void, self.len);
        }
        if self.owner {
            let _ = fs::remove_file(&self.path);
        }
    }
}
