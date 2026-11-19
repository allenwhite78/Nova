//! The network service: a virtio-net driver plus the TCP/IP stack (smoltcp, ADR-0022), as
//! one sandboxed driver cell.
//!
//! Every network packet is hostile input, so none of them is parsed in the kernel: frames
//! arrive in this cell's own DMA pages (the device reaches them through the IOMMU only),
//! and the stack that reads them runs here, in ring 3. The kernel sees only a small
//! connection interface through the mailbox:
//!
//!   op 1 poll   — run the stack (timers, received frames)
//!   op 2 open   — data: host name or dotted address, ARG1: port → RESULT: connection id
//!   op 3 send   — ARG0: id, COUNT bytes in data → RESULT: bytes taken
//!   op 4 recv   — ARG0: id, ARG1: max → COUNT bytes in data
//!   op 5 close  — ARG0: id
//!   op 6 state  — ARG0: id
//!   op 7 config — data: "dhcp", or "static <a.b.c.d>/<prefix> <gateway> <dns>" (the owner's
//!                 settings, ADR-0026); a malformed one is refused (STATUS 3) and changes nothing
//!   op 9 crash  (tests only)
//!
//! After every op: STATE = the connection's state, NEXT_POLL = microseconds until the stack
//! needs time again, the address in use (DHCP's or the owner's), its prefix and the mode.
//! Start-up input: PCI configuration space (256 bytes).

#![no_std]
#![no_main]

extern crate alloc;
use alloc::vec;
use alloc::vec::Vec;
use nova_app::*;
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{self, DeviceCapabilities, Medium};
use smoltcp::socket::{dhcpv4, dns, tcp};
use smoltcp::time::Instant;
use smoltcp::wire::{DnsQueryType, EthernetAddress, HardwareAddress, IpAddress, IpCidr, Ipv4Address};

#[global_allocator]
static HEAP: nova_app::heap::Heap = nova_app::heap::Heap::new();

const SYS_DEV_MAP: u64 = 13;
const SYS_DEV_DMA: u64 = 14;
const SYS_DEV_IRQ: u64 = 15;

// Mailbox (shared with kernel/src/devices/net.rs).
const MB_OP: u64 = 0;
const MB_ARG0: u64 = 4;
const MB_ARG1: u64 = 8;
const MB_COUNT: u64 = 16;
const MB_STATUS: u64 = 20;
const MB_IRQ: u64 = 36;
const MB_READY: u64 = 56;
const MB_RESULT: u64 = 60;
const MB_STATE: u64 = 64;
const MB_IP: u64 = 68;
const MB_GW: u64 = 72;
const MB_DNS: u64 = 76;
const MB_MAC: u64 = 80;
const MB_RXF: u64 = 88;
const MB_TXF: u64 = 96;
const MB_NEXT_POLL: u64 = 104;
const MB_IRQS: u64 = 112;
const MB_PREFIX: u64 = 120;
const MB_MODE: u64 = 124; // 0 DHCP, 1 static
const MB_REFUSED: u64 = 128; // connections refused as not public (ADR-0028)
const READY: u32 = 0x4E4E_4554; // "NNET"
const DATA_PAGES: u64 = 16;
const DATA_BYTES: usize = DATA_PAGES as usize * 4096;

const QSIZE: u16 = 16;
const AVAIL: u64 = 256;
const USED: u64 = 512;
const BUF: u64 = 2048; // one frame buffer: 12-byte virtio header + up to 1514 bytes
const HDR: usize = 12;
const MAX_CONNS: usize = 16;

// Connection states (MB_STATE).
const ST_RESOLVING: u32 = 0;
const ST_CONNECTING: u32 = 1;
const ST_OPEN: u32 = 2;
const ST_CLOSED: u32 = 3; // the other side finished and everything was read
const ST_FAILED: u32 = 4;
const ST_NONE: u32 = 5;

fn r<T: Copy>(a: u64) -> T {
    unsafe { core::ptr::read_volatile(a as *const T) }
}
fn w<T: Copy>(a: u64, v: T) {
    unsafe { core::ptr::write_volatile(a as *mut T, v) }
}
fn fence() {
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
}
fn dma(pages: u64) -> u64 {
    let va = unsafe { syscall3(SYS_DEV_DMA, pages, 0, 0) };
    if va < 0 {
        exit_with(3, "no DMA memory");
    }
    va as u64
}
fn iova(va: u64) -> u64 {
    let a = unsafe { syscall3(SYS_DEV_DMA, va & !0xFFF, 1, 0) };
    if a < 0 {
        exit_with(3, "no device address");
    }
    a as u64 + (va & 0xFFF)
}
fn bar(n: u8) -> u64 {
    let va = unsafe { syscall3(SYS_DEV_MAP, n as u64, 0, 0) };
    if va < 0 {
        exit_with(if va == -1 { 1 } else { 2 }, "could not map the network card's registers");
    }
    va as u64
}

/// virtio capabilities: common config, notify (with multiplier), device config.
fn caps(cfg: &[u8]) -> Option<((u8, u32), (u8, u32, u32), (u8, u32))> {
    let rd32 = |o: usize| cfg.get(o..o + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
    let (mut common, mut notify, mut device) = (None, None, None);
    let mut at = *cfg.get(0x34)? as usize & !3;
    for _ in 0..48 {
        if at < 0x40 || at + 20 > cfg.len() {
            break;
        }
        if cfg[at] == 0x09 {
            let (kind, bar, off) = (cfg[at + 3], cfg[at + 4], rd32(at + 8)?);
            match kind {
                1 => common = Some((bar, off)),
                2 => notify = Some((bar, off, rd32(at + 16).unwrap_or(0))),
                4 => device = Some((bar, off)),
                _ => {}
            }
        }
        at = cfg[at + 1] as usize & !3;
    }
    Some((common?, notify?, device?))
}

struct Queue {
    ring: u64,
    bufs: u64,
    bufs_io: u64,
    notify: u64,
    index: u16,
    avail: u16,
    used: u16,
}

fn queue(common: u64, notify_base: u64, mult: u32, index: u16, irq: bool) -> Queue {
    w(common + 0x16, index);
    let max: u16 = r(common + 0x18);
    if max < QSIZE {
        exit_with(4, "the network card's queues are too small");
    }
    w(common + 0x18, QSIZE);
    w(common + 0x1A, if irq && index == 0 { 0u16 } else { 0xFFFF });
    let ring = dma(1);
    let ring_io = iova(ring);
    let pages = QSIZE as u64 * BUF / 4096;
    let bufs = dma(pages);
    let bufs_io = iova(bufs);
    for k in 1..pages {
        // The pages must be contiguous for the device too (they are one DMA allocation).
        if iova(bufs + k * 4096) != bufs_io + k * 4096 {
            exit_with(3, "frame buffers are not contiguous");
        }
    }
    w(common + 0x20, ring_io);
    w(common + 0x28, ring_io + AVAIL);
    w(common + 0x30, ring_io + USED);
    let noff: u16 = r(common + 0x1E);
    w(common + 0x1C, 1u16);
    Queue { ring, bufs, bufs_io, notify: notify_base + noff as u64 * mult as u64, index, avail: 0, used: 0 }
}

struct Nic {
    rx: Queue,
    tx: Queue,
    rx_frames: u64,
    tx_frames: u64,
}

impl Nic {
    fn post_rx(&mut self, id: u16) {
        let q = &mut self.rx;
        let d = q.ring + 16 * id as u64;
        w(d, q.bufs_io + id as u64 * BUF);
        w(d + 8, BUF as u32);
        w(d + 12, 2u16); // device writes
        w(d + 14, 0u16);
        w(q.ring + AVAIL + 4 + 2 * (q.avail % QSIZE) as u64, id);
        fence();
        q.avail = q.avail.wrapping_add(1);
        w(q.ring + AVAIL + 2, q.avail);
    }

    fn kick(q: &Queue) {
        fence();
        w(q.notify, q.index);
    }

    /// The next received frame (copied out; its buffer goes straight back to the card).
    fn take_rx(&mut self) -> Option<Vec<u8>> {
        fence();
        let idx: u16 = r(self.rx.ring + USED + 2);
        if idx == self.rx.used {
            return None;
        }
        let slot = (self.rx.used % QSIZE) as u64;
        let id: u32 = r(self.rx.ring + USED + 4 + 8 * slot);
        let len: u32 = r(self.rx.ring + USED + 8 + 8 * slot);
        self.rx.used = self.rx.used.wrapping_add(1);
        let id = (id % QSIZE as u32) as u16;
        let len = (len as usize).min(BUF as usize);
        let frame = if len > HDR {
            let base = self.rx.bufs + id as u64 * BUF;
            unsafe { core::slice::from_raw_parts((base + HDR as u64) as *const u8, len - HDR) }.to_vec()
        } else {
            Vec::new()
        };
        self.post_rx(id);
        Nic::kick(&self.rx);
        self.rx_frames += 1;
        Some(frame)
    }

    fn send(&mut self, frame: &[u8]) {
        let q = &mut self.tx;
        // Never more than QSIZE frames in flight: wait for the card to finish one.
        let start = uptime_us();
        while q.avail.wrapping_sub(r::<u16>(q.ring + USED + 2)) >= QSIZE {
            fence();
            if uptime_us() - start > 100_000 {
                return; // the card is stuck: drop the frame (TCP sends it again)
            }
        }
        let id = q.avail % QSIZE;
        let base = q.bufs + id as u64 * BUF;
        let len = frame.len().min(BUF as usize - HDR);
        unsafe {
            core::ptr::write_bytes(base as *mut u8, 0, HDR);
            core::ptr::copy_nonoverlapping(frame.as_ptr(), (base + HDR as u64) as *mut u8, len);
        }
        let d = q.ring + 16 * id as u64;
        w(d, q.bufs_io + id as u64 * BUF);
        w(d + 8, (HDR + len) as u32);
        w(d + 12, 0u16);
        w(d + 14, 0u16);
        w(q.ring + AVAIL + 4 + 2 * id as u64, id);
        fence();
        q.avail = q.avail.wrapping_add(1);
        w(q.ring + AVAIL + 2, q.avail);
        Nic::kick(q);
        self.tx_frames += 1;
    }
}

struct Rx(Vec<u8>);
struct Tx<'a>(&'a mut Nic);

impl phy::RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl<'a> phy::TxToken for Tx<'a> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut buf = vec![0u8; len.min(1514)];
        let res = f(&mut buf);
        self.0.send(&buf);
        res
    }
}

impl phy::Device for Nic {
    type RxToken<'a> = Rx where Self: 'a;
    type TxToken<'a> = Tx<'a> where Self: 'a;
    fn receive(&mut self, _t: Instant) -> Option<(Rx, Tx<'_>)> {
        let f = self.take_rx()?;
        Some((Rx(f), Tx(self)))
    }
    fn transmit(&mut self, _t: Instant) -> Option<Tx<'_>> {
        Some(Tx(self))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ethernet;
        c.max_transmission_unit = 1514;
        c
    }
}

enum Conn {
    Resolving { query: dns::QueryHandle, port: u16, public: bool },
    Tcp(SocketHandle),
    Failed,
}

fn now() -> Instant {
    Instant::from_micros(uptime_us())
}

/// A dotted IPv4 address, if `s` is one.
fn dotted(s: &str) -> Option<Ipv4Address> {
    let mut o = [0u8; 4];
    let mut parts = s.split('.');
    for b in o.iter_mut() {
        *b = parts.next()?.parse().ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(Ipv4Address::new(o[0], o[1], o[2], o[3]))
}

struct Net<'a> {
    nic: Nic,
    iface: Interface,
    sockets: SocketSet<'a>,
    /// The DHCP client, while the address comes from the network (None: static).
    dhcp: Option<SocketHandle>,
    dns: Option<SocketHandle>,
    conns: Vec<Option<Conn>>,
    next_port: u16,
    ip: [u8; 4],
    gw: [u8; 4],
    dns_ip: [u8; 4],
    prefix: u8,
    /// Connections refused because they asked for public addresses only (ADR-0028).
    refused: u32,
}

/// A public (globally routable) IPv4 address: not this network's own ranges, so a web page
/// can't make NOVA reach the owner's router, printer or other machines (ADR-0028).
fn public(a: [u8; 4]) -> bool {
    let x = u32::from_be_bytes(a);
    let within = |net: u32, bits: u32| x >> (32 - bits) == net >> (32 - bits);
    !(within(0x0000_0000, 8)          // "this" network
        || within(0x0A00_0000, 8)     // 10/8
        || within(0x6440_0000, 10)    // 100.64/10 (shared address space)
        || within(0x7F00_0000, 8)     // loopback
        || within(0xA9FE_0000, 16)    // link-local
        || within(0xAC10_0000, 12)    // 172.16/12
        || within(0xC000_0000, 24)    // 192.0.0/24
        || within(0xC000_0200, 24)    // documentation
        || within(0xC0A8_0000, 16)    // 192.168/16
        || within(0xC612_0000, 15)    // benchmarking
        || within(0xC633_6400, 24)    // documentation
        || within(0xCB00_7100, 24)    // documentation
        || x >> 28 >= 14)             // multicast, reserved, broadcast
}

/// The owner's static settings, parsed as hostile text: "static a.b.c.d/p gw dns".
/// The address must be a usable host address, the gateway inside its network.
fn parse_static(t: &str) -> Option<(Ipv4Address, u8, Ipv4Address, Ipv4Address)> {
    let mut it = t.split_ascii_whitespace();
    if it.next()? != "static" {
        return None;
    }
    let (a, p) = it.next()?.split_once('/')?;
    let (addr, prefix) = (dotted(a)?, p.parse::<u8>().ok().filter(|p| (1..=30).contains(p))?);
    let (gw, dns) = (dotted(it.next()?)?, dotted(it.next()?)?);
    if it.next().is_some() {
        return None;
    }
    let mask = u32::MAX << (32 - prefix as u32);
    let (ai, gi) = (u32::from_be_bytes(addr.octets()), u32::from_be_bytes(gw.octets()));
    let host = ai & !mask;
    let usable = |x: u32| x != 0 && x >> 24 != 127 && x >> 28 < 14; // not 0/8, loopback, multicast or reserved
    if host == 0 || host == !mask || !usable(ai) || (gi & mask) != (ai & mask) || gi == ai || gi & !mask == 0 || gi & !mask == !mask || !usable(u32::from_be_bytes(dns.octets())) {
        return None;
    }
    Some((addr, prefix, gw, dns))
}

impl<'a> Net<'a> {
    fn set_dns(&mut self, d: Ipv4Address) {
        if let Some(h) = self.dns.take() {
            self.sockets.remove(h);
        }
        self.dns_ip = d.octets();
        let servers = [IpAddress::Ipv4(d)];
        self.dns = Some(self.sockets.add(dns::Socket::new(&servers, vec![None, None, None, None])));
    }

    /// Apply the owner's settings: DHCP, or a static address. Open connections stay (they
    /// fail if the address changed, as they would on any system).
    fn configure(&mut self, t: &str) -> bool {
        if t == "dhcp" {
            if self.dhcp.is_none() {
                self.iface.update_ip_addrs(|a| a.clear());
                self.iface.routes_mut().remove_default_ipv4_route();
                (self.ip, self.gw, self.prefix) = ([0; 4], [0; 4], 0);
                self.dhcp = Some(self.sockets.add(dhcpv4::Socket::new()));
            }
            return true;
        }
        let Some((addr, prefix, gw, d)) = parse_static(t) else { return false };
        if let Some(h) = self.dhcp.take() {
            self.sockets.remove(h);
        }
        self.iface.update_ip_addrs(|a| {
            a.clear();
            let _ = a.push(IpCidr::new(IpAddress::Ipv4(addr), prefix));
        });
        self.iface.routes_mut().remove_default_ipv4_route();
        let _ = self.iface.routes_mut().add_default_ipv4_route(gw);
        (self.ip, self.gw, self.prefix) = (addr.octets(), gw.octets(), prefix);
        self.set_dns(d);
        true
    }

    fn poll(&mut self) {
        for _ in 0..64 {
            let _ = self.iface.poll(now(), &mut self.nic, &mut self.sockets);
            // DHCP (unless the owner set a static address): take the address, router and
            // name server the network offers.
            let ev = self.dhcp.and_then(|h| self.sockets.get_mut::<dhcpv4::Socket>(h).poll());
            match ev {
                Some(dhcpv4::Event::Configured(cfg)) => {
                    self.iface.update_ip_addrs(|a| {
                        a.clear();
                        let _ = a.push(IpCidr::Ipv4(cfg.address));
                    });
                    self.ip = cfg.address.address().octets();
                    self.prefix = cfg.address.prefix_len();
                    if let Some(gw) = cfg.router {
                        let _ = self.iface.routes_mut().add_default_ipv4_route(gw);
                        self.gw = gw.octets();
                    }
                    if let Some(d) = cfg.dns_servers.first() {
                        self.set_dns(*d);
                    }
                }
                Some(dhcpv4::Event::Deconfigured) => {
                    self.iface.update_ip_addrs(|a| a.clear());
                    self.iface.routes_mut().remove_default_ipv4_route();
                    self.ip = [0; 4];
                }
                None => {}
            }
            // Name lookups that finished become connections.
            for i in 0..self.conns.len() {
                if let Some(Conn::Resolving { query, port, public }) = self.conns[i] {
                    let Some(dh) = self.dns else { continue };
                    match self.sockets.get_mut::<dns::Socket>(dh).get_query_result(query) {
                        Err(dns::GetQueryResultError::Pending) => {}
                        Ok(addrs) => match addrs.first() {
                            Some(a) => self.conns[i] = Some(self.connect(*a, port, public)),
                            None => self.conns[i] = Some(Conn::Failed),
                        },
                        Err(_) => self.conns[i] = Some(Conn::Failed),
                    }
                }
            }
            if self.nic.take_pending() {
                continue;
            }
            break;
        }
    }

    fn connect(&mut self, addr: IpAddress, port: u16, public_only: bool) -> Conn {
        let IpAddress::Ipv4(v4) = addr;
        if public_only && !public(v4.octets()) {
            self.refused = self.refused.wrapping_add(1);
            return Conn::Failed;
        }
        let rx = tcp::SocketBuffer::new(vec![0u8; 65536]);
        let tx = tcp::SocketBuffer::new(vec![0u8; 65536]);
        let mut s = tcp::Socket::new(rx, tx);
        self.next_port = if self.next_port >= 65000 { 49152 } else { self.next_port + 1 };
        if s.connect(self.iface.context(), (addr, port), self.next_port).is_err() {
            return Conn::Failed;
        }
        Conn::Tcp(self.sockets.add(s))
    }

    fn open(&mut self, host: &str, port: u16, public: bool) -> Result<u32, u32> {
        let slot = match self.conns.iter().position(|c| c.is_none()) {
            Some(i) => i,
            None if self.conns.len() < MAX_CONNS => {
                self.conns.push(None);
                self.conns.len() - 1
            }
            None => return Err(5),
        };
        if port == 0 || host.is_empty() || host.len() > 253 {
            return Err(2);
        }
        if self.ip == [0; 4] {
            return Err(6); // no address yet
        }
        let c = match dotted(host) {
            Some(a) => self.connect(IpAddress::Ipv4(a), port, public),
            None => {
                let Some(dh) = self.dns else { return Err(7) };
                let cx = self.iface.context();
                match self.sockets.get_mut::<dns::Socket>(dh).start_query(cx, host, DnsQueryType::A) {
                    Ok(q) => Conn::Resolving { query: q, port, public },
                    Err(_) => return Err(2),
                }
            }
        };
        self.conns[slot] = Some(c);
        Ok(slot as u32)
    }

    fn state(&mut self, id: usize) -> u32 {
        match self.conns.get(id) {
            Some(Some(Conn::Resolving { .. })) => ST_RESOLVING,
            Some(Some(Conn::Failed)) => ST_FAILED,
            Some(Some(Conn::Tcp(h))) => {
                let s = self.sockets.get::<tcp::Socket>(*h);
                match s.state() {
                    tcp::State::SynSent | tcp::State::SynReceived => ST_CONNECTING,
                    tcp::State::Closed if !s.can_recv() => ST_CLOSED,
                    _ if s.can_recv() || s.may_recv() => ST_OPEN,
                    // The other side finished sending and everything was read.
                    _ => ST_CLOSED,
                }
            }
            _ => ST_NONE,
        }
    }

    fn exists(&self, id: usize) -> bool {
        matches!(self.conns.get(id), Some(Some(_)))
    }

    fn tcp(&mut self, id: usize) -> Option<&mut tcp::Socket<'a>> {
        match self.conns.get(id) {
            Some(Some(Conn::Tcp(h))) => Some(self.sockets.get_mut::<tcp::Socket>(*h)),
            _ => None,
        }
    }

    fn close(&mut self, id: usize) {
        if let Some(Some(c)) = self.conns.get(id) {
            if let Conn::Tcp(h) = c {
                let h = *h;
                self.sockets.get_mut::<tcp::Socket>(h).abort();
                let _ = self.iface.poll(now(), &mut self.nic, &mut self.sockets);
                self.sockets.remove(h);
            }
            self.conns[id] = None;
        }
    }
}

impl Nic {
    /// More received frames waiting? (Then the stack polls again.)
    fn take_pending(&mut self) -> bool {
        fence();
        r::<u16>(self.rx.ring + USED + 2) != self.rx.used
    }
}

#[no_mangle]
pub extern "C" fn _start(_arg: u64, input: u64, len: u64) -> ! {
    if input == 0 || len < 256 || len > 4096 {
        exit_with(4, "no configuration space");
    }
    let cfg = unsafe { core::slice::from_raw_parts(input as *const u8, 256) };
    let Some(((cb, co), (nb, no, mult), (db, doff))) = caps(cfg) else { exit_with(4, "not a modern virtio device") };
    let common = bar(cb) + co as u64;
    let notify_base = bar(nb) + no as u64;
    let devcfg = bar(db) + doff as u64;
    w(common + 0x14, 0u8);
    for _ in 0..1_000_000 {
        if r::<u8>(common + 0x14) == 0 {
            break;
        }
    }
    w(common + 0x14, 1u8 | 2);
    w(common, 0u32);
    let f0: u32 = r(common + 4);
    w(common, 1u32);
    let f1: u32 = r(common + 4);
    if f1 & 1 == 0 {
        exit_with(4, "the network card does not offer VIRTIO_F_VERSION_1");
    }
    w(common + 8, 0u32);
    w(common + 0x0C, f0 & (1 << 5)); // VIRTIO_NET_F_MAC only: no offloads, every frame whole
    w(common + 8, 1u32);
    w(common + 0x0C, 1u32 | (f1 & 2)); // VERSION_1 (+ ACCESS_PLATFORM: DMA through the IOMMU)
    w(common + 0x14, 1u8 | 2 | 8);
    if r::<u8>(common + 0x14) & 8 == 0 {
        exit_with(4, "the network card refused our features");
    }
    let mut mac = [0x52u8, 0x54, 0, 0x4E, 0x56, 0x41];
    if f0 & (1 << 5) != 0 {
        for (i, b) in mac.iter_mut().enumerate() {
            *b = r(devcfg + i as u64);
        }
    }
    w(common + 0x10, 0xFFFFu16);
    let probe = unsafe { syscall3(SYS_DEV_IRQ, u64::MAX, 0, 0) };
    let irq = probe >= 0;
    let rx = queue(common, notify_base, mult, 0, irq);
    let tx = queue(common, notify_base, mult, 1, false);
    w(common + 0x14, 1u8 | 2 | 8 | 4); // DRIVER_OK
    let mut nic = Nic { rx, tx, rx_frames: 0, tx_frames: 0 };
    for id in 0..QSIZE {
        nic.post_rx(id);
    }
    Nic::kick(&nic.rx);

    let mut seed = [0u8; 8];
    random(&mut seed);
    let mut config = Config::new(HardwareAddress::Ethernet(EthernetAddress(mac)));
    config.random_seed = u64::from_le_bytes(seed);
    let iface = Interface::new(config, &mut nic, now());
    let mut sockets = SocketSet::new(vec![]);
    let dhcp = sockets.add(dhcpv4::Socket::new());
    let mut net = Net {
        nic,
        iface,
        sockets,
        dhcp: Some(dhcp),
        dns: None,
        conns: Vec::new(),
        next_port: 49152 + (u16::from_le_bytes([seed[0], seed[1]]) % 10000),
        ip: [0; 4],
        gw: [0; 4],
        dns_ip: [0; 4],
        prefix: 0,
        refused: 0,
    };

    let mb = dma(1);
    let data = dma(DATA_PAGES);
    if unsafe { syscall3(SYS_DEV_DMA, mb, 2, data) } < 0 {
        exit_with(3, "the kernel refused the mailbox");
    }
    for (i, b) in mac.iter().enumerate() {
        w(mb + MB_MAC + i as u64, *b);
    }
    w(mb + MB_IRQ, irq as u32);
    net.poll();
    w(mb + MB_READY, READY);
    let mut irqs = 0u64;
    let mut seen = probe.max(0) as u64;
    loop {
        let _ = wait();
        if irq {
            // Count the card's interrupts (non-blocking look).
            let k = unsafe { syscall3(SYS_DEV_IRQ, seen, 0, 0) };
            if k >= 0 && k as u64 != seen {
                irqs += (k as u64).wrapping_sub(seen);
                seen = k as u64;
            }
        }
        net.poll();
        let op: u32 = r(mb + MB_OP);
        let id = r::<u32>(mb + MB_ARG0) as usize;
        let arg1: u32 = r(mb + MB_ARG1);
        let count = (r::<u32>(mb + MB_COUNT) as usize).min(DATA_BYTES);
        let buf = unsafe { core::slice::from_raw_parts_mut(data as *mut u8, DATA_BYTES) };
        let mut st = 0u32;
        let exists = net.exists(id);
        match op {
            1 => {}
            2 => {
                let host = core::str::from_utf8(&buf[..count.min(253)]).unwrap_or("");
                // ARG0 bit 0: public addresses only (ADR-0028).
                match net.open(host, arg1 as u16, id & 1 != 0) {
                    Ok(c) => w(mb + MB_RESULT, c),
                    Err(e) => st = e,
                }
            }
            3 => match net.tcp(id) {
                Some(s) if s.may_send() => match s.send_slice(&buf[..count]) {
                    Ok(n) => w(mb + MB_RESULT, n as u32),
                    Err(_) => st = 8,
                },
                Some(_) => w(mb + MB_RESULT, 0u32),
                None if exists => w(mb + MB_RESULT, 0u32), // still looking up the name
                None => st = 9,
            },
            4 => {
                let max = (arg1 as usize).min(DATA_BYTES);
                let n = match net.tcp(id) {
                    Some(s) if s.can_recv() => s.recv_slice(&mut buf[..max]).unwrap_or(0),
                    Some(_) => 0,
                    None if exists => 0,
                    None => {
                        st = 9;
                        0
                    }
                };
                w(mb + MB_COUNT, n as u32);
            }
            5 => net.close(id),
            6 => {
                let bits = match net.tcp(id) {
                    Some(s) => s.can_recv() as u32 | ((s.can_send() && s.may_send()) as u32) << 1,
                    None => 0,
                };
                w(mb + MB_RESULT, bits);
            }
            7 => {
                let t = core::str::from_utf8(&buf[..count.min(128)]).unwrap_or("");
                if !net.configure(t.trim()) {
                    st = 3;
                }
            }
            9 => unsafe {
                core::ptr::write_volatile(8 as *mut u64, 0xDEAD);
            },
            _ => st = 3,
        }
        net.poll();
        w(mb + MB_STATE, net.state(id));
        let delay = net.iface.poll_delay(now(), &net.sockets).map_or(u64::MAX, |d| d.total_micros());
        w(mb + MB_NEXT_POLL, delay);
        w(mb + MB_IP, u32::from_le_bytes(net.ip));
        w(mb + MB_GW, u32::from_le_bytes(net.gw));
        w(mb + MB_DNS, u32::from_le_bytes(net.dns_ip));
        w(mb + MB_RXF, net.nic.rx_frames);
        w(mb + MB_TXF, net.nic.tx_frames);
        w(mb + MB_IRQS, irqs);
        w(mb + MB_PREFIX, net.prefix as u32);
        w(mb + MB_MODE, net.dhcp.is_none() as u32);
        w(mb + MB_REFUSED, net.refused);
        w(mb + MB_STATUS, st);
    }
}
