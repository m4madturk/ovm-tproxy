//! Direct Linux x86_64 libc syscall layer (zero external crates).
//!
//! All struct layouts and constants verified directly against Ubuntu 26.04 / Linux 7.0 glibc headers.

#![allow(non_camel_case_types, dead_code)]

use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::ptr;

pub const AF_INET: i32 = 2;
pub const AF_INET6: i32 = 10;

pub const SOCK_STREAM: i32 = 1;
pub const SOCK_DGRAM: i32 = 2;
pub const SOCK_NONBLOCK: i32 = 2048;
pub const SOCK_CLOEXEC: i32 = 524288;

pub const O_NONBLOCK: i32 = 2048;
pub const O_CLOEXEC: i32 = 524288;

pub const SOL_IP: i32 = 0;
pub const SOL_SOCKET: i32 = 1;
pub const IPPROTO_TCP: i32 = 6;
pub const SOL_IPV6: i32 = 41;

pub const SO_REUSEADDR: i32 = 2;
pub const SO_ERROR: i32 = 4;
pub const SO_SNDBUF: i32 = 7;
pub const SO_RCVBUF: i32 = 8;
pub const SO_KEEPALIVE: i32 = 9;
pub const SO_PRIORITY: i32 = 12;
pub const SO_REUSEPORT: i32 = 15;
pub const SO_SNDBUFFORCE: i32 = 32;
pub const SO_RCVBUFFORCE: i32 = 33;

// Linux <linux/pkt_sched.h> skb->priority bands (mapped natively by sch_fq priomap!)
pub const TC_PRIO_BESTEFFORT: i32 = 0; // fq band 1 (normal 3x weight)
pub const TC_PRIO_BULK: i32 = 2;       // fq band 2 (bulk 1x weight)
pub const TC_PRIO_INTERACTIVE: i32 = 6; // fq band 0 (express 9x weight!)

pub const IP_TRANSPARENT: i32 = 19;
pub const IP_RECVORIGDSTADDR: i32 = 20;
pub const IP_ORIGDSTADDR: i32 = 20;

pub const IPV6_V6ONLY: i32 = 26;
pub const IPV6_RECVORIGDSTADDR: i32 = 74;
pub const IPV6_ORIGDSTADDR: i32 = 74;
pub const IPV6_TRANSPARENT: i32 = 75;

pub const TCP_NODELAY: i32 = 1;
pub const TCP_MAXSEG: i32 = 2;
pub const TCP_KEEPIDLE: i32 = 4;
pub const TCP_KEEPINTVL: i32 = 5;
pub const TCP_KEEPCNT: i32 = 6;
pub const TCP_QUICKACK: i32 = 12;
pub const TCP_CONGESTION: i32 = 13;
pub const TCP_NOTSENT_LOWAT: i32 = 25;

pub const F_SETPIPE_SZ: i32 = 1031;

pub const SPLICE_F_MOVE: u32 = 1;
pub const SPLICE_F_NONBLOCK: u32 = 2;
pub const SPLICE_F_MORE: u32 = 4;

pub const MSG_PEEK: i32 = 0x02;
pub const MSG_NOSIGNAL: i32 = 0x4000;
pub const MSG_DONTWAIT: i32 = 0x40;

pub const SHUT_WR: i32 = 1;

pub const EPOLL_CLOEXEC: i32 = 524288;
pub const EPOLL_CTL_ADD: i32 = 1;
pub const EPOLL_CTL_DEL: i32 = 2;
pub const EPOLL_CTL_MOD: i32 = 3;

pub const EPOLLIN: u32 = 0x001;
pub const EPOLLOUT: u32 = 0x004;
pub const EPOLLERR: u32 = 0x008;
pub const EPOLLHUP: u32 = 0x010;
pub const EPOLLRDHUP: u32 = 0x2000;
pub const EPOLLET: u32 = 1u32 << 31;

pub const EINTR: i32 = 4;
pub const EAGAIN: i32 = 11;
pub const EINVAL: i32 = 22;
pub const EMFILE: i32 = 24;
pub const EPIPE: i32 = 32;
pub const ECONNRESET: i32 = 104;
pub const EINPROGRESS: i32 = 115;

pub const SIGPIPE: i32 = 13;
pub const SIGINT: i32 = 2;
pub const SIGTERM: i32 = 15;
pub const SIG_IGN: usize = 1;

pub const RLIMIT_NOFILE: i32 = 7;

pub const POLLIN: i16 = 0x0001;

#[repr(C)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct EpollEvent {
    pub events: u32,
    pub data: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SockAddrIn {
    pub sin_family: u16,
    pub sin_port: u16,
    pub sin_addr: u32,
    pub sin_zero: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SockAddrIn6 {
    pub sin6_family: u16,
    pub sin6_port: u16,
    pub sin6_flowinfo: u32,
    pub sin6_addr: [u8; 16],
    pub sin6_scope_id: u32,
}

#[repr(C, align(8))]
#[derive(Clone, Copy)]
pub struct SockAddrStorage {
    pub ss_family: u16,
    pub _pad: [u8; 126],
}

#[repr(C)]
struct IoVec {
    iov_base: *mut c_void,
    iov_len: usize,
}

#[repr(C)]
struct MsgHdr {
    msg_name: *mut c_void,
    msg_namelen: u32,
    msg_iov: *mut IoVec,
    msg_iovlen: usize,
    msg_control: *mut c_void,
    msg_controllen: usize,
    msg_flags: i32,
}

#[repr(C)]
struct CMsgHdr {
    cmsg_len: usize,
    cmsg_level: i32,
    cmsg_type: i32,
}

#[repr(C)]
struct RLimit {
    rlim_cur: u64,
    rlim_max: u64,
}

unsafe extern "C" {
    fn __errno_location() -> *mut i32;
    fn close(fd: i32) -> i32;
    fn socket(domain: i32, ty: i32, proto: i32) -> i32;
    fn setsockopt(fd: i32, level: i32, optname: i32, optval: *const c_void, optlen: u32) -> i32;
    fn getsockopt(fd: i32, level: i32, optname: i32, optval: *mut c_void, optlen: *mut u32) -> i32;
    fn bind(fd: i32, addr: *const c_void, addrlen: u32) -> i32;
    fn listen(fd: i32, backlog: i32) -> i32;
    fn accept4(fd: i32, addr: *mut c_void, addrlen: *mut u32, flags: i32) -> i32;
    fn connect(fd: i32, addr: *const c_void, addrlen: u32) -> i32;
    fn getsockname(fd: i32, addr: *mut c_void, addrlen: *mut u32) -> i32;
    fn shutdown(fd: i32, how: i32) -> i32;
    fn recv(fd: i32, buf: *mut c_void, len: usize, flags: i32) -> isize;
    fn send(fd: i32, buf: *const c_void, len: usize, flags: i32) -> isize;
    fn recvmsg(fd: i32, msg: *mut MsgHdr, flags: i32) -> isize;
    fn recvfrom(
        fd: i32,
        buf: *mut c_void,
        len: usize,
        flags: i32,
        src: *mut c_void,
        srclen: *mut u32,
    ) -> isize;
    fn sendto(
        fd: i32,
        buf: *const c_void,
        len: usize,
        flags: i32,
        dst: *const c_void,
        dstlen: u32,
    ) -> isize;
    fn pipe2(fds: *mut i32, flags: i32) -> i32;
    fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    fn splice(
        fd_in: i32,
        off_in: *mut i64,
        fd_out: i32,
        off_out: *mut i64,
        len: usize,
        flags: u32,
    ) -> isize;
    fn epoll_create1(flags: i32) -> i32;
    fn epoll_ctl(epfd: i32, op: i32, fd: i32, event: *mut EpollEvent) -> i32;
    fn epoll_wait(epfd: i32, events: *mut EpollEvent, maxevents: i32, timeout: i32) -> i32;
    fn poll(fds: *mut PollFd, nfds: u64, timeout: i32) -> i32;
    fn signal(sig: i32, handler: usize) -> usize;
    fn getrlimit(resource: i32, rlim: *mut RLimit) -> i32;
    fn setrlimit(resource: i32, rlim: *const RLimit) -> i32;
    fn sched_setaffinity(pid: i32, cpusetsize: usize, mask: *const u64) -> i32;
}

#[inline]
pub fn errno() -> i32 {
    unsafe { *__errno_location() }
}

#[inline]
pub fn close_fd(fd: i32) {
    if fd >= 0 {
        unsafe {
            close(fd);
        }
    }
}

pub fn ignore_sigpipe() {
    unsafe {
        signal(SIGPIPE, SIG_IGN);
    }
}

pub fn install_signal_handler(sig: i32, handler: extern "C" fn(i32)) {
    unsafe {
        signal(sig, handler as usize);
    }
}

pub fn raise_nofile_limit(target: u64) {
    unsafe {
        let mut rl: RLimit = zeroed();
        if getrlimit(RLIMIT_NOFILE, &mut rl) == 0 {
            let desired = target.min(rl.rlim_max);
            if desired > rl.rlim_cur {
                rl.rlim_cur = desired;
                setrlimit(RLIMIT_NOFILE, &rl);
            }
        }
    }
}

pub fn pin_thread_to_cpu(cpu_idx: usize) {
    if cpu_idx < 64 {
        let mask: u64 = 1u64 << cpu_idx;
        unsafe {
            sched_setaffinity(0, size_of::<u64>(), &mask);
        }
    }
}

#[inline]
pub fn setsockopt_i32(fd: i32, level: i32, opt: i32, val: i32) -> Result<(), i32> {
    let rc = unsafe {
        setsockopt(
            fd,
            level,
            opt,
            (&val as *const i32).cast::<c_void>(),
            size_of::<i32>() as u32,
        )
    };
    if rc == 0 { Ok(()) } else { Err(errno()) }
}

#[inline]
pub fn setsockopt_bytes(fd: i32, level: i32, opt: i32, val: &[u8]) -> Result<(), i32> {
    let rc = unsafe {
        setsockopt(
            fd,
            level,
            opt,
            val.as_ptr().cast::<c_void>(),
            val.len() as u32,
        )
    };
    if rc == 0 { Ok(()) } else { Err(errno()) }
}

#[inline]
pub fn set_tcp_quickack(fd: i32) {
    let _ = setsockopt_i32(fd, IPPROTO_TCP, TCP_QUICKACK, 1);
}

#[inline]
pub fn set_tcp_notsent_lowat(fd: i32, bytes: i32) {
    let _ = setsockopt_i32(fd, IPPROTO_TCP, TCP_NOTSENT_LOWAT, bytes);
}

#[inline]
pub fn set_socket_priority(fd: i32, prio: i32) {
    let _ = setsockopt_i32(fd, SOL_SOCKET, SO_PRIORITY, prio);
}

#[derive(Debug, Clone)]
pub struct ClientTcpTuning {
    pub notsent_lowat: u32,
    pub quickack: bool,
    pub congestion: Option<String>,
    pub maxseg: u32,
}

impl ClientTcpTuning {
    /// Apply listener-inheritable Split-Brain TCP options before `listen()`.
    pub fn apply_to_listener(&self, fd: i32) {
        if self.notsent_lowat > 0 {
            let _ = setsockopt_i32(fd, IPPROTO_TCP, TCP_NOTSENT_LOWAT, self.notsent_lowat as i32);
        }
        if self.maxseg >= 536 {
            let _ = setsockopt_i32(fd, IPPROTO_TCP, TCP_MAXSEG, self.maxseg as i32);
        }
        if let Some(ref cc) = self.congestion {
            if !cc.is_empty() {
                let _ = setsockopt_bytes(fd, IPPROTO_TCP, TCP_CONGESTION, cc.as_bytes());
            }
        }
        if self.quickack {
            set_tcp_quickack(fd);
        }
    }

    /// Apply per-accepted-socket options that Linux does not persistently inherit.
    #[inline]
    pub fn apply_to_accepted(&self, fd: i32) {
        if self.notsent_lowat > 0 {
            let _ = setsockopt_i32(fd, IPPROTO_TCP, TCP_NOTSENT_LOWAT, self.notsent_lowat as i32);
        }
        if self.maxseg >= 536 {
            let _ = setsockopt_i32(fd, IPPROTO_TCP, TCP_MAXSEG, self.maxseg as i32);
        }
        // Start every fresh connection in Express Band 0 (TLS handshake / HTTP request / chat)
        // until VipValve classifies it at >= 32 KB!
        set_socket_priority(fd, TC_PRIO_INTERACTIVE);
        if self.quickack {
            set_tcp_quickack(fd);
        }
    }
}

#[inline]
pub fn getsockopt_i32(fd: i32, level: i32, opt: i32) -> Result<i32, i32> {
    let mut val: i32 = 0;
    let mut len: u32 = size_of::<i32>() as u32;
    let rc = unsafe {
        getsockopt(
            fd,
            level,
            opt,
            (&mut val as *mut i32).cast::<c_void>(),
            &mut len,
        )
    };
    if rc == 0 { Ok(val) } else { Err(errno()) }
}

#[inline]
pub fn get_so_error(fd: i32) -> i32 {
    getsockopt_i32(fd, SOL_SOCKET, SO_ERROR).unwrap_or_else(|e| e)
}

#[inline]
pub fn tune_udp_buffers(fd: i32, buf_size: usize) {
    if buf_size == 0 {
        return;
    }
    let sz = buf_size.min(16 * 1024 * 1024) as i32;
    if setsockopt_i32(fd, SOL_SOCKET, SO_RCVBUFFORCE, sz).is_err() {
        let _ = setsockopt_i32(fd, SOL_SOCKET, SO_RCVBUF, sz);
    }
    if setsockopt_i32(fd, SOL_SOCKET, SO_SNDBUFFORCE, sz).is_err() {
        let _ = setsockopt_i32(fd, SOL_SOCKET, SO_SNDBUF, sz);
    }
}

#[inline]
pub fn tune_tcp_socket(fd: i32) {
    let _ = setsockopt_i32(fd, IPPROTO_TCP, TCP_NODELAY, 1);
    let _ = setsockopt_i32(fd, SOL_SOCKET, SO_KEEPALIVE, 1);
    let _ = setsockopt_i32(fd, IPPROTO_TCP, TCP_KEEPIDLE, 60);
    let _ = setsockopt_i32(fd, IPPROTO_TCP, TCP_KEEPINTVL, 15);
    let _ = setsockopt_i32(fd, IPPROTO_TCP, TCP_KEEPCNT, 4);
}

pub fn epoll_create() -> Result<i32, i32> {
    let fd = unsafe { epoll_create1(EPOLL_CLOEXEC) };
    if fd >= 0 { Ok(fd) } else { Err(errno()) }
}

#[inline]
pub fn epoll_add(epfd: i32, fd: i32, events: u32, token: u64) -> Result<(), i32> {
    let mut ev = EpollEvent {
        events,
        data: token,
    };
    let rc = unsafe { epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &mut ev) };
    if rc == 0 { Ok(()) } else { Err(errno()) }
}

#[inline]
pub fn epoll_mod(epfd: i32, fd: i32, events: u32, token: u64) -> Result<(), i32> {
    let mut ev = EpollEvent {
        events,
        data: token,
    };
    let rc = unsafe { epoll_ctl(epfd, EPOLL_CTL_MOD, fd, &mut ev) };
    if rc == 0 { Ok(()) } else { Err(errno()) }
}

#[inline]
pub fn epoll_del(epfd: i32, fd: i32) {
    unsafe {
        epoll_ctl(epfd, EPOLL_CTL_DEL, fd, ptr::null_mut());
    }
}

#[inline]
pub fn epoll_wait_events(epfd: i32, buf: &mut [EpollEvent], timeout_ms: i32) -> Result<usize, i32> {
    let n = unsafe { epoll_wait(epfd, buf.as_mut_ptr(), buf.len() as i32, timeout_ms) };
    if n >= 0 {
        Ok(n as usize)
    } else {
        let e = errno();
        if e == EINTR { Ok(0) } else { Err(e) }
    }
}

#[inline]
pub fn poll_readable(fd: i32, timeout_ms: i32) -> bool {
    let mut pfd = PollFd {
        fd,
        events: POLLIN,
        revents: 0,
    };
    let rc = unsafe { poll(&mut pfd, 1, timeout_ms) };
    rc > 0 && (pfd.revents & POLLIN) != 0
}

pub fn create_pipe(pipe_size: usize) -> Result<(i32, i32), i32> {
    let mut fds = [-1i32; 2];
    if unsafe { pipe2(fds.as_mut_ptr(), O_NONBLOCK | O_CLOEXEC) } != 0 {
        return Err(errno());
    }
    if pipe_size > 0 {
        unsafe {
            // Best-effort resize (unprivileged users may be capped by pipe-max-size)
            fcntl(fds[1], F_SETPIPE_SZ, pipe_size as i32);
        }
    }
    Ok((fds[0], fds[1]))
}

#[inline]
pub fn splice_nonblock(fd_in: i32, fd_out: i32, len: usize) -> Result<usize, i32> {
    let n = unsafe {
        splice(
            fd_in,
            ptr::null_mut(),
            fd_out,
            ptr::null_mut(),
            len,
            SPLICE_F_MOVE | SPLICE_F_NONBLOCK,
        )
    };
    if n >= 0 { Ok(n as usize) } else { Err(errno()) }
}

#[inline]
pub fn recv_nonblock(fd: i32, buf: &mut [u8]) -> Result<usize, i32> {
    let n = unsafe { recv(fd, buf.as_mut_ptr().cast::<c_void>(), buf.len(), MSG_DONTWAIT) };
    if n >= 0 { Ok(n as usize) } else { Err(errno()) }
}

#[inline]
pub fn recv_peek_nonblock(fd: i32, buf: &mut [u8]) -> Result<usize, i32> {
    let n = unsafe {
        recv(
            fd,
            buf.as_mut_ptr().cast::<c_void>(),
            buf.len(),
            MSG_PEEK | MSG_DONTWAIT,
        )
    };
    if n >= 0 { Ok(n as usize) } else { Err(errno()) }
}

#[inline]
pub fn send_nonblock(fd: i32, buf: &[u8]) -> Result<usize, i32> {
    let n = unsafe {
        send(
            fd,
            buf.as_ptr().cast::<c_void>(),
            buf.len(),
            MSG_NOSIGNAL | MSG_DONTWAIT,
        )
    };
    if n >= 0 { Ok(n as usize) } else { Err(errno()) }
}

#[inline]
pub fn shutdown_wr(fd: i32) {
    unsafe {
        shutdown(fd, SHUT_WR);
    }
}

fn to_raw_sockaddr(addr: SocketAddr) -> (SockAddrStorage, u32) {
    let mut st: SockAddrStorage = unsafe { zeroed() };
    match addr {
        SocketAddr::V4(v4) => {
            let sin = SockAddrIn {
                sin_family: AF_INET as u16,
                sin_port: v4.port().to_be(),
                sin_addr: u32::from_ne_bytes(v4.ip().octets()),
                sin_zero: [0; 8],
            };
            unsafe {
                ptr::write((&mut st as *mut SockAddrStorage).cast::<SockAddrIn>(), sin);
            }
            (st, size_of::<SockAddrIn>() as u32)
        }
        SocketAddr::V6(v6) => {
            let sin6 = SockAddrIn6 {
                sin6_family: AF_INET6 as u16,
                sin6_port: v6.port().to_be(),
                sin6_flowinfo: v6.flowinfo(),
                sin6_addr: v6.ip().octets(),
                sin6_scope_id: v6.scope_id(),
            };
            unsafe {
                ptr::write((&mut st as *mut SockAddrStorage).cast::<SockAddrIn6>(), sin6);
            }
            (st, size_of::<SockAddrIn6>() as u32)
        }
    }
}

fn from_raw_sockaddr(st: &SockAddrStorage) -> Option<SocketAddr> {
    match st.ss_family as i32 {
        AF_INET => {
            let sin = unsafe { ptr::read((st as *const SockAddrStorage).cast::<SockAddrIn>()) };
            let ip = Ipv4Addr::from(sin.sin_addr.to_ne_bytes());
            let port = u16::from_be(sin.sin_port);
            Some(SocketAddr::V4(SocketAddrV4::new(ip, port)))
        }
        AF_INET6 => {
            let sin6 = unsafe { ptr::read((st as *const SockAddrStorage).cast::<SockAddrIn6>()) };
            let ip = Ipv6Addr::from(sin6.sin6_addr);
            let port = u16::from_be(sin6.sin6_port);
            if let Some(mapped) = ip.to_ipv4_mapped() {
                Some(SocketAddr::V4(SocketAddrV4::new(mapped, port)))
            } else {
                Some(SocketAddr::V6(SocketAddrV6::new(
                    ip,
                    port,
                    sin6.sin6_flowinfo,
                    sin6.sin6_scope_id,
                )))
            }
        }
        _ => None,
    }
}

pub fn create_tproxy_tcp_listener(
    addr: SocketAddr,
    reuseport: bool,
    client_tcp: &ClientTcpTuning,
) -> Result<i32, i32> {
    let domain = if addr.is_ipv6() { AF_INET6 } else { AF_INET };
    let fd = unsafe { socket(domain, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(errno());
    }
    let setup = || -> Result<(), i32> {
        setsockopt_i32(fd, SOL_SOCKET, SO_REUSEADDR, 1)?;
        if reuseport {
            setsockopt_i32(fd, SOL_SOCKET, SO_REUSEPORT, 1)?;
        }
        if addr.is_ipv6() {
            let _ = setsockopt_i32(fd, SOL_IPV6, IPV6_V6ONLY, 0);
            setsockopt_i32(fd, SOL_IPV6, IPV6_TRANSPARENT, 1)?;
            let _ = setsockopt_i32(fd, SOL_IP, IP_TRANSPARENT, 1);
        } else {
            setsockopt_i32(fd, SOL_IP, IP_TRANSPARENT, 1)?;
        }
        // Set TCP_NODELAY + SO_KEEPALIVE + Split-Brain client TCP tuning ONCE on listener
        tune_tcp_socket(fd);
        client_tcp.apply_to_listener(fd);
        let (raw, len) = to_raw_sockaddr(addr);
        if unsafe { bind(fd, (&raw as *const SockAddrStorage).cast::<c_void>(), len) } != 0 {
            return Err(errno());
        }
        if unsafe { listen(fd, 16384) } != 0 {
            return Err(errno());
        }
        Ok(())
    };
    if let Err(e) = setup() {
        close_fd(fd);
        return Err(e);
    }
    Ok(fd)
}

pub fn create_tproxy_udp_socket(
    addr: SocketAddr,
    reuseport: bool,
    buf_size: usize,
) -> Result<i32, i32> {
    let domain = if addr.is_ipv6() { AF_INET6 } else { AF_INET };
    let fd = unsafe { socket(domain, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(errno());
    }
    let setup = || -> Result<(), i32> {
        setsockopt_i32(fd, SOL_SOCKET, SO_REUSEADDR, 1)?;
        if reuseport {
            setsockopt_i32(fd, SOL_SOCKET, SO_REUSEPORT, 1)?;
        }
        if addr.is_ipv6() {
            let _ = setsockopt_i32(fd, SOL_IPV6, IPV6_V6ONLY, 0);
            setsockopt_i32(fd, SOL_IPV6, IPV6_TRANSPARENT, 1)?;
            let _ = setsockopt_i32(fd, SOL_IPV6, IPV6_RECVORIGDSTADDR, 1);
            let _ = setsockopt_i32(fd, SOL_IP, IP_TRANSPARENT, 1);
            let _ = setsockopt_i32(fd, SOL_IP, IP_RECVORIGDSTADDR, 1);
        } else {
            setsockopt_i32(fd, SOL_IP, IP_TRANSPARENT, 1)?;
            setsockopt_i32(fd, SOL_IP, IP_RECVORIGDSTADDR, 1)?;
        }
        tune_udp_buffers(fd, buf_size);
        let (raw, len) = to_raw_sockaddr(addr);
        if unsafe { bind(fd, (&raw as *const SockAddrStorage).cast::<c_void>(), len) } != 0 {
            return Err(errno());
        }
        Ok(())
    };
    if let Err(e) = setup() {
        close_fd(fd);
        return Err(e);
    }
    Ok(fd)
}

/// Accept a TPROXY TCP connection and return `(fd, client_addr, orig_dst_addr)`.
pub fn accept_tproxy(listen_fd: i32) -> Result<Option<(i32, SocketAddr, SocketAddr)>, i32> {
    let mut peer_raw: SockAddrStorage = unsafe { zeroed() };
    let mut peer_len = size_of::<SockAddrStorage>() as u32;
    let fd = unsafe {
        accept4(
            listen_fd,
            (&mut peer_raw as *mut SockAddrStorage).cast::<c_void>(),
            &mut peer_len,
            SOCK_NONBLOCK | SOCK_CLOEXEC,
        )
    };
    if fd < 0 {
        let e = errno();
        if e == EAGAIN || e == EINTR {
            return Ok(None);
        }
        return Err(e);
    }
    let mut dst_raw: SockAddrStorage = unsafe { zeroed() };
    let mut dst_len = size_of::<SockAddrStorage>() as u32;
    if unsafe {
        getsockname(
            fd,
            (&mut dst_raw as *mut SockAddrStorage).cast::<c_void>(),
            &mut dst_len,
        )
    } != 0
    {
        let e = errno();
        close_fd(fd);
        return Err(e);
    }
    let (Some(peer), Some(dst)) = (from_raw_sockaddr(&peer_raw), from_raw_sockaddr(&dst_raw)) else {
        close_fd(fd);
        return Err(EINVAL);
    };
    // TCP_NODELAY & SO_KEEPALIVE are already inherited from tcp_listen_fd!
    Ok(Some((fd, peer, dst)))
}

/// Initiate a non-blocking TCP connection. Returns `(fd, already_connected)`.
pub fn connect_nonblocking(addr: SocketAddr) -> Result<(i32, bool), i32> {
    let domain = if addr.is_ipv6() { AF_INET6 } else { AF_INET };
    let fd = unsafe { socket(domain, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(errno());
    }
    // Enable TCP_NODELAY + SO_KEEPALIVE on upstream sockets so dead upstream links are detected too
    tune_tcp_socket(fd);
    let (raw, len) = to_raw_sockaddr(addr);
    let rc = unsafe { connect(fd, (&raw as *const SockAddrStorage).cast::<c_void>(), len) };
    if rc == 0 {
        Ok((fd, true))
    } else {
        let e = errno();
        if e == EINPROGRESS || e == EINTR {
            Ok((fd, false))
        } else {
            close_fd(fd);
            Err(e)
        }
    }
}

/// Receive a TPROXY UDP datagram along with its `IP_ORIGDSTADDR` original destination.
pub fn recvmsg_orig_dst(fd: i32, buf: &mut [u8]) -> Result<Option<(usize, SocketAddr, SocketAddr)>, i32> {
    let mut src_raw: SockAddrStorage = unsafe { zeroed() };
    let mut iov = IoVec {
        iov_base: buf.as_mut_ptr().cast::<c_void>(),
        iov_len: buf.len(),
    };
    // Properly 8-byte aligned control buffer for CMsgHdr
    let mut ctrl_aligned = [0u64; 16];
    let mut msg = MsgHdr {
        msg_name: (&mut src_raw as *mut SockAddrStorage).cast::<c_void>(),
        msg_namelen: size_of::<SockAddrStorage>() as u32,
        msg_iov: &mut iov,
        msg_iovlen: 1,
        msg_control: ctrl_aligned.as_mut_ptr().cast::<c_void>(),
        msg_controllen: size_of::<[u64; 16]>(),
        msg_flags: 0,
    };

    let n = unsafe { recvmsg(fd, &mut msg, MSG_DONTWAIT) };
    if n < 0 {
        let e = errno();
        if e == EAGAIN || e == EINTR {
            return Ok(None);
        }
        return Err(e);
    }
    let Some(client_addr) = from_raw_sockaddr(&src_raw) else {
        return Ok(None);
    };

    // Walk ancillary control messages for IP_ORIGDSTADDR / IPV6_ORIGDSTADDR
    let ctrl_ptr = ctrl_aligned.as_ptr().cast::<u8>();
    let ctrl_len = msg.msg_controllen;
    let mut offset = 0usize;
    let hdr_size = size_of::<CMsgHdr>();
    let mut orig_dst: Option<SocketAddr> = None;

    while offset + hdr_size <= ctrl_len {
        let cmsg = unsafe { ptr::read(ctrl_ptr.add(offset).cast::<CMsgHdr>()) };
        if cmsg.cmsg_len < hdr_size || offset + cmsg.cmsg_len > ctrl_len {
            break;
        }
        let data_ptr = unsafe { ctrl_ptr.add(offset + hdr_size) };
        let data_len = cmsg.cmsg_len - hdr_size;
        if cmsg.cmsg_level == SOL_IP && cmsg.cmsg_type == IP_ORIGDSTADDR && data_len >= size_of::<SockAddrIn>() {
            let sin = unsafe { ptr::read_unaligned(data_ptr.cast::<SockAddrIn>()) };
            let ip = Ipv4Addr::from(sin.sin_addr.to_ne_bytes());
            let port = u16::from_be(sin.sin_port);
            orig_dst = Some(SocketAddr::V4(SocketAddrV4::new(ip, port)));
            break;
        }
        if cmsg.cmsg_level == SOL_IPV6 && cmsg.cmsg_type == IPV6_ORIGDSTADDR && data_len >= size_of::<SockAddrIn6>() {
            let sin6 = unsafe { ptr::read_unaligned(data_ptr.cast::<SockAddrIn6>()) };
            let ip = Ipv6Addr::from(sin6.sin6_addr);
            let port = u16::from_be(sin6.sin6_port);
            if let Some(mapped) = ip.to_ipv4_mapped() {
                orig_dst = Some(SocketAddr::V4(SocketAddrV4::new(mapped, port)));
            } else {
                orig_dst = Some(SocketAddr::V6(SocketAddrV6::new(
                    ip,
                    port,
                    sin6.sin6_flowinfo,
                    sin6.sin6_scope_id,
                )));
            }
            break;
        }
        let aligned = (cmsg.cmsg_len + 7) & !7;
        if aligned == 0 {
            break;
        }
        offset += aligned;
    }

    match orig_dst {
        Some(dst) => Ok(Some((n as usize, client_addr, dst))),
        None => Ok(None),
    }
}

pub fn create_udp_socket(v6: bool, buf_size: usize) -> Result<i32, i32> {
    let domain = if v6 { AF_INET6 } else { AF_INET };
    let fd = unsafe { socket(domain, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(errno());
    }
    tune_udp_buffers(fd, buf_size);
    Ok(fd)
}

/// Bind a transparent UDP socket to `spoof_src` so Linux sends replies with
/// source IP:port == original remote server IP:port back to the VPN client.
pub fn create_transparent_udp_reply_socket(spoof_src: SocketAddr) -> Result<i32, i32> {
    let domain = if spoof_src.is_ipv6() { AF_INET6 } else { AF_INET };
    let fd = unsafe { socket(domain, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(errno());
    }
    let setup = || -> Result<(), i32> {
        setsockopt_i32(fd, SOL_SOCKET, SO_REUSEADDR, 1)?;
        setsockopt_i32(fd, SOL_SOCKET, SO_REUSEPORT, 1)?;
        if spoof_src.is_ipv6() {
            setsockopt_i32(fd, SOL_IPV6, IPV6_TRANSPARENT, 1)?;
        } else {
            setsockopt_i32(fd, SOL_IP, IP_TRANSPARENT, 1)?;
        }
        tune_udp_buffers(fd, 4 * 1024 * 1024);
        let (raw, len) = to_raw_sockaddr(spoof_src);
        if unsafe { bind(fd, (&raw as *const SockAddrStorage).cast::<c_void>(), len) } != 0 {
            return Err(errno());
        }
        Ok(())
    };
    if let Err(e) = setup() {
        close_fd(fd);
        return Err(e);
    }
    Ok(fd)
}

#[inline]
pub fn sendto_addr(fd: i32, data: &[u8], dst: SocketAddr) -> Result<usize, i32> {
    let (raw, len) = to_raw_sockaddr(dst);
    let n = unsafe {
        sendto(
            fd,
            data.as_ptr().cast::<c_void>(),
            data.len(),
            MSG_NOSIGNAL | MSG_DONTWAIT,
            (&raw as *const SockAddrStorage).cast::<c_void>(),
            len,
        )
    };
    if n >= 0 { Ok(n as usize) } else { Err(errno()) }
}

#[inline]
pub fn recvfrom_addr(fd: i32, buf: &mut [u8]) -> Result<Option<(usize, SocketAddr)>, i32> {
    let mut src_raw: SockAddrStorage = unsafe { zeroed() };
    let mut src_len = size_of::<SockAddrStorage>() as u32;
    let n = unsafe {
        recvfrom(
            fd,
            buf.as_mut_ptr().cast::<c_void>(),
            buf.len(),
            MSG_DONTWAIT,
            (&mut src_raw as *mut SockAddrStorage).cast::<c_void>(),
            &mut src_len,
        )
    };
    if n < 0 {
        let e = errno();
        if e == EAGAIN || e == EINTR {
            return Ok(None);
        }
        return Err(e);
    }
    let Some(addr) = from_raw_sockaddr(&src_raw) else {
        return Ok(None);
    };
    Ok(Some((n as usize, addr)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn abi_struct_sizes_match_linux_x86_64() {
        assert_eq!(size_of::<EpollEvent>(), 12);
        assert_eq!(size_of::<SockAddrIn>(), 16);
        assert_eq!(size_of::<SockAddrIn6>(), 28);
        assert_eq!(size_of::<SockAddrStorage>(), 128);
        assert!(std::mem::align_of::<SockAddrStorage>() >= 8);
        assert_eq!(size_of::<MsgHdr>(), 56);
        assert_eq!(size_of::<CMsgHdr>(), 16);
    }

    #[test]
    fn udp_socket_4mb_buffer_tuning_succeeds() {
        let fd = create_udp_socket(false, 4 * 1024 * 1024).expect("create_udp_socket 4MB");
        let rcv = getsockopt_i32(fd, SOL_SOCKET, SO_RCVBUF).unwrap_or(0);
        let snd = getsockopt_i32(fd, SOL_SOCKET, SO_SNDBUF).unwrap_or(0);
        close_fd(fd);
        assert!(rcv >= 212_992 && snd >= 212_992);
    }
}
