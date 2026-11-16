//! Block devices, as the kernel sees them. The kernel has **no disk driver**: each disk
//! is driven by its own sandboxed `blkdrv` cell (devices::service), and this is the thin
//! kernel side that splits requests and checks bounds. Drivers for real-hardware
//! controllers (AHCI, NVMe) will be more driver cells behind the same API.
//!
//! Every request is bounds-checked against the disk size before the driver sees it, and
//! data is copied through the driver's own DMA pages, so a disk never sees kernel memory.

use super::pci;
use crate::devices::service::{self, Failure};

pub const SECTOR: usize = 512;
pub const MAX_SECTORS_PER_IO: usize = service::DATA_BYTES / SECTOR;

#[derive(Clone, Copy)]
enum Backend {
    /// A virtio disk: its own `blkdrv` service.
    Virtio,
    /// A USB stick on `port`, served by the USB driver service.
    Usb { port: u8 },
}

pub struct BlockDev {
    svc: usize,
    backend: Backend,
    /// Unplugged: every request fails cleanly.
    pub gone: bool,
    pub sectors: u64,
    pub read_only: bool,
    pub reads: u64,
    pub writes: u64,
}

#[derive(Debug)]
#[allow(dead_code)] // the status code is reported through Debug
pub enum IoError {
    OutOfRange,
    Device(u8),
    Timeout,
    ReadOnly,
    DriverGone,
}

impl From<Failure> for IoError {
    fn from(f: Failure) -> Self {
        match f {
            Failure::Device => IoError::Device(1),
            Failure::Timeout => IoError::Timeout,
            Failure::Bad => IoError::OutOfRange,
            Failure::DriverGone => IoError::DriverGone,
        }
    }
}

impl BlockDev {
    /// Start the disk driver cell for a disk controller (virtio 1.0 disk or NVMe SSD).
    pub fn init(d: &pci::Device) -> Option<BlockDev> {
        match service::start_disk(d) {
            Ok(svc) => {
                let (sectors, read_only) = service::geometry(svc);
                if sectors == 0 {
                    service::retire(svc, "no disk attached");
                    return None;
                }
                Some(BlockDev { svc, backend: Backend::Virtio, gone: false, sectors, read_only, reads: 0, writes: 0 })
            }
            Err(e) => {
                crate::klog!("storage: disk driver for {} did not start: {}", crate::devices::describe(d), e);
                None
            }
        }
    }

    /// A USB stick on `port` of the USB driver service `svc`.
    pub fn usb(svc: usize, port: u8, sectors: u64) -> BlockDev {
        BlockDev { svc, backend: Backend::Usb { port }, gone: false, sectors, read_only: false, reads: 0, writes: 0 }
    }

    pub fn usb_port(&self) -> Option<(usize, u8)> {
        match self.backend {
            Backend::Usb { port } => Some((self.svc, port)),
            Backend::Virtio => None,
        }
    }

    fn io(&self, write: bool, lba: u64, n: u32, buf: &mut [u8]) -> Result<(), IoError> {
        if self.gone {
            return Err(IoError::DriverGone);
        }
        match self.backend {
            Backend::Virtio => service::request(self.svc, write, lba, n, buf)?,
            Backend::Usb { port } => service::usb_request(self.svc, port, write, lba, n, buf)?,
        }
        Ok(())
    }

    fn check(&self, lba: u64, len: usize, write: bool) -> Result<(), IoError> {
        if len % SECTOR != 0 || lba.checked_add((len / SECTOR) as u64).map_or(true, |e| e > self.sectors) {
            return Err(IoError::OutOfRange);
        }
        if write && self.read_only {
            return Err(IoError::ReadOnly);
        }
        Ok(())
    }

    pub fn read(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), IoError> {
        self.check(lba, buf.len(), false)?;
        let mut done = 0;
        while done < buf.len() {
            let n = ((buf.len() - done) / SECTOR).min(MAX_SECTORS_PER_IO);
            self.io(false, lba + (done / SECTOR) as u64, n as u32, &mut buf[done..done + n * SECTOR])?;
            done += n * SECTOR;
            self.reads += 1;
        }
        Ok(())
    }

    pub fn write(&mut self, lba: u64, buf: &[u8]) -> Result<(), IoError> {
        self.check(lba, buf.len(), true)?;
        let mut done = 0;
        let mut tmp = alloc::vec![0u8; MAX_SECTORS_PER_IO * SECTOR];
        while done < buf.len() {
            let n = ((buf.len() - done) / SECTOR).min(MAX_SECTORS_PER_IO);
            tmp[..n * SECTOR].copy_from_slice(&buf[done..done + n * SECTOR]);
            self.io(true, lba + (done / SECTOR) as u64, n as u32, &mut tmp[..n * SECTOR])?;
            done += n * SECTOR;
            self.writes += 1;
        }
        Ok(())
    }
}
