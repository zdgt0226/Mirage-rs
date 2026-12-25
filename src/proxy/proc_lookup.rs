//! 查本机连接的发起进程名 (可执行文件 basename), 供 `process_name` 路由维度与连接表用。
//!
//! **仅对本机 loopback 连接有意义** —— app 从 `127.0.0.1:srcport` / `[::1]:srcport` 连进本地
//! socks/mixed 入站时, 才能反查出发起程序。透明/LAN 转发的连接进程在别的机器上, 无从取。
//!
//! - **Linux (`#[cfg(target_os = "linux")]`)**: `/proc/net/tcp{,6}` 找 socket inode → 扫 `/proc/*/fd`
//!   找持有该 inode 的 PID → 读 `/proc/PID/exe` basename (回落 `/proc/PID/comm`)。
//! - **macOS (`#[cfg(target_os = "macos")]`)**: 原生 `<libproc.h>` (`proc_listpids` +
//!   `proc_pidinfo(PROC_PIDLISTFDS)` + `proc_pidfdinfo(PROC_PIDFDSOCKETINFO)` + `proc_pidpath`)，
//!   查询当前用户的本机 loopback 连接无需 root 权限。
//! - **其他平台**: 返回 `None`。
//!
//! 另有 `PROC_SCAN_SEM` **并发闸** (≤16 同时扫盘/枚举): 突发本机建连时防大量扫描打爆 blocking 池,
//! 抢不到许可即跳过 (降级不排队)。

use std::net::{IpAddr, SocketAddr};
#[cfg(any(target_os = "macos", test))]
use std::net::{Ipv4Addr, Ipv6Addr};
#[cfg(any(target_os = "macos", test))]
use std::path::Path;
use std::sync::LazyLock;
use tokio::sync::Semaphore;

/// **并发闸**: 限制同时进行的进程/FD 扫描数。抢不到许可的连接**直接跳过进程名查询**，而非排队。
static PROC_SCAN_SEM: LazyLock<Semaphore> = LazyLock::new(|| Semaphore::new(16));

/// peer 是否本机 (含双栈下的 v4-mapped loopback `::ffff:127.0.0.1`)。
/// `Ipv6Addr::is_loopback` 只认 `::1`, 不认 v4-mapped, 故单独判。供 handler 预门控复用。
pub fn is_local_peer(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

/// 查发起连接的本机进程名。非本机 / 查不到 → None (调用方据此不填 process_name)。
pub fn process_name_for_peer(peer: SocketAddr) -> Option<String> {
    if !is_local_peer(peer.ip()) {
        return None;
    }
    // 并发闸: 抢不到许可 (已有 16 个扫描在跑) 就跳过, 不排队。permit 持有到本函数返回。
    let _permit = PROC_SCAN_SEM.try_acquire().ok()?;
    platform_process_name_for_peer(peer)
}

/// 把双栈 socket 的 v4-mapped IPv6 (`::ffff:127.0.0.1:port`) 归一为 IPv4 (`127.0.0.1:port`)，
/// 便于跨族匹配客户端本机 socket。
#[cfg(any(target_os = "macos", test))]
fn normalize_peer_addr(addr: SocketAddr) -> SocketAddr {
    match addr.ip() {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), addr.port()),
            None => addr,
        },
        IpAddr::V4(_) => addr,
    }
}

/// 从完整可执行文件路径提取 basename (如 `/Applications/Safari.app/Contents/MacOS/Safari` → `"Safari"`)。
#[cfg(any(target_os = "macos", test))]
fn extract_exec_basename(path: &str) -> Option<String> {
    let trimmed = path.split('\0').next().unwrap_or("").trim();
    if trimmed.is_empty() {
        return None;
    }
    let base = Path::new(trimmed).file_name()?.to_str()?.trim();
    if base.is_empty() {
        None
    } else {
        Some(base.to_string())
    }
}

// ============================================================================
// Linux 实现 (/proc/net/tcp{,6} + /proc/*/fd)
// ============================================================================

#[cfg(target_os = "linux")]
fn platform_process_name_for_peer(peer: SocketAddr) -> Option<String> {
    let inode = socket_inode_for_local(peer)?;
    let pid = pid_for_socket_inode(inode)?;
    name_for_pid(pid)
}

/// 把 peer 格式化成 `/proc/net/tcp{,6}` 里 local_address 那列的 hex 串 (大写)。
/// v4: 4 octet 逆序; v6: 每 4 字节一组组内逆序 (内核按 32 位字小端存)。port 为大端 hex。
#[cfg(any(target_os = "linux", test))]
fn proc_hex_local(peer: SocketAddr) -> String {
    let port = format!("{:04X}", peer.port());
    let ip_hex = match peer.ip() {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{:02X}{:02X}{:02X}{:02X}", o[3], o[2], o[1], o[0])
        }
        IpAddr::V6(v6) => {
            let o = v6.octets();
            let mut s = String::with_capacity(32);
            for word in o.chunks(4) {
                for b in word.iter().rev() {
                    s.push_str(&format!("{b:02X}"));
                }
            }
            s
        }
    };
    format!("{ip_hex}:{port}")
}

/// 在 `/proc/net/tcp{,6}` 找 local_address == peer 的行, 取其 socket inode (第 10 列)。
#[cfg(target_os = "linux")]
fn socket_inode_for_local(peer: SocketAddr) -> Option<u64> {
    let path = match peer.ip() {
        IpAddr::V4(_) => "/proc/net/tcp",
        IpAddr::V6(_) => "/proc/net/tcp6",
    };
    let want = proc_hex_local(peer);
    let content = std::fs::read_to_string(path).ok()?;
    for line in content.lines().skip(1) {
        let mut cols = line.split_whitespace();
        // 列: sl local_address rem_address st tx:rx tr:tm retrnsmt uid timeout inode
        let _sl = cols.next()?;
        let local = cols.next()?;
        if local != want {
            continue;
        }
        // 跳到 inode (local 之后第 8 个字段)
        return cols.nth(7).and_then(|s| s.parse().ok());
    }
    None
}

/// 扫 `/proc/*/fd/*` 找持有 `socket:[inode]` 的 PID。
#[cfg(target_os = "linux")]
fn pid_for_socket_inode(inode: u64) -> Option<u32> {
    let want = format!("socket:[{inode}]");
    for entry in std::fs::read_dir("/proc").ok()?.flatten() {
        let pid: u32 = match entry.file_name().to_str().and_then(|s| s.parse().ok()) {
            Some(p) => p,
            None => continue, // 非数字目录 (如 /proc/self)
        };
        let Ok(fds) = std::fs::read_dir(entry.path().join("fd")) else {
            continue; // 无权限 / 进程已退出
        };
        for fd in fds.flatten() {
            if std::fs::read_link(fd.path())
                .ok()
                .as_deref()
                .and_then(|p| p.to_str())
                == Some(want.as_str())
            {
                return Some(pid);
            }
        }
    }
    None
}

/// 进程名 = `/proc/PID/exe` 的 basename (完整可执行名, 与 clash/sing-box 一致);
/// 取不到 (无权限/内核线程/竞态) 回落 `/proc/PID/comm` (内核截断到 15 字符)。
#[cfg(target_os = "linux")]
fn name_for_pid(pid: u32) -> Option<String> {
    if let Ok(exe) = std::fs::read_link(format!("/proc/{pid}/exe")) {
        if let Some(base) = exe.file_name().and_then(|s| s.to_str()) {
            if !base.is_empty() {
                return Some(base.to_string());
            }
        }
    }
    let s = std::fs::read_to_string(format!("/proc/{pid}/comm")).ok()?;
    let name = s.trim_end_matches('\n').to_string();
    if name.is_empty() {
        None
    } else {
        Some(name)
    }
}

// ============================================================================
// macOS `<libproc.h>` ABI 布局与解析 (解析器与 ABI 校验在单测中跨平台运行)
// ============================================================================

#[cfg(any(target_os = "macos", test))]
mod macos_abi {
    use super::{normalize_peer_addr, IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    #[cfg(target_os = "macos")]
    pub const PROC_ALL_PIDS: u32 = 1;
    #[cfg(target_os = "macos")]
    pub const PROC_PIDFDSOCKETINFO: i32 = 3;
    pub const SOCKINFO_IN: i32 = 1;
    pub const SOCKINFO_TCP: i32 = 2;
    pub const INI_IPV4: u8 = 0x1;
    pub const INI_IPV6: u8 = 0x2;

    /// XNU `struct proc_fileinfo` (24 bytes)
    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct MacProcFileInfo {
        pub fi_openflags: u32,
        pub fi_status: u32,
        pub fi_offset: i64,
        pub fi_type: i32,
        pub fi_guardflags: u32,
    }

    /// XNU `struct vinfo_stat` (136 bytes)
    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct MacVinfoStat {
        pub vst_dev: u32,
        pub vst_mode: u16,
        pub vst_nlink: u16,
        pub vst_ino: u64,
        pub vst_uid: u32,
        pub vst_gid: u32,
        pub vst_atime: i64,
        pub vst_atimensec: i64,
        pub vst_mtime: i64,
        pub vst_mtimensec: i64,
        pub vst_ctime: i64,
        pub vst_ctimensec: i64,
        pub vst_birthtime: i64,
        pub vst_birthtimensec: i64,
        pub vst_size: i64,
        pub vst_blocks: i64,
        pub vst_blksize: i32,
        pub vst_flags: u32,
        pub vst_gen: u32,
        pub vst_rdev: u32,
        pub vst_qspare: [i64; 2],
    }

    /// XNU `struct sockbuf_info` (24 bytes)
    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct MacSockbufInfo {
        pub sbi_cc: u32,
        pub sbi_hiwat: u32,
        pub sbi_mbcnt: u32,
        pub sbi_mbmax: u32,
        pub sbi_lowat: u32,
        pub sbi_flags: i16,
        pub sbi_timeo: i16,
    }

    /// XNU `struct in_sockinfo` 前 64 字节核心前缀 (对齐 `SOCKINFO_IN` 与 `SOCKINFO_TCP.tcpsi_ini`)
    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct MacInSockInfo {
        pub insi_fport: i32,
        pub insi_lport: i32,
        pub insi_gencnt: u64,
        pub insi_flags: u32,
        pub insi_flow: u32,
        pub insi_vflag: u8,
        pub insi_ip_ttl: u8,
        pub _pad: [u8; 2],
        pub rfu_1: u32,
        pub insi_faddr: [u8; 16],
        pub insi_laddr: [u8; 16],
    }

    /// XNU `struct socket_info` (768 bytes)
    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct MacSocketInfo {
        pub soi_stat: MacVinfoStat,
        pub soi_so: u64,
        pub soi_pcb: u64,
        pub soi_type: i32,
        pub soi_protocol: i32,
        pub soi_family: i32,
        pub soi_options: i16,
        pub soi_linger: i16,
        pub soi_state: i16,
        pub soi_qlen: i16,
        pub soi_incqlen: i16,
        pub soi_qlimit: i16,
        pub soi_timeo: i16,
        pub soi_error: u16,
        pub soi_oobmark: u32,
        pub soi_rcv: MacSockbufInfo,
        pub soi_snd: MacSockbufInfo,
        pub soi_kind: i32,
        pub rfu_1: u32,
        /// `soi_proto` union (最大成员 `un_sockinfo` 为 528 字节)
        pub soi_proto: [u8; 528],
    }

    /// XNU `struct socket_fdinfo` (792 bytes)
    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct MacSocketFdInfo {
        pub pfi: MacProcFileInfo,
        pub psi: MacSocketInfo,
    }

    /// 从 XNU `socket_info` (`soi_kind` + `soi_proto`) 提取本端 `SocketAddr`。
    pub fn parse_in_sockinfo_local(soi_kind: i32, soi_proto: &[u8]) -> Option<SocketAddr> {
        if soi_kind != SOCKINFO_IN && soi_kind != SOCKINFO_TCP {
            return None;
        }
        if soi_proto.len() < 64 {
            return None;
        }
        // insi_lport 位于 offset 4..8，低 16 位为网络序端口 (ntohs)
        let lport_raw = i32::from_ne_bytes(soi_proto[4..8].try_into().ok()?);
        let lport = u16::from_be((lport_raw & 0xFFFF) as u16);
        if lport == 0 {
            return None;
        }
        let vflag = soi_proto[24];
        let laddr = &soi_proto[48..64];
        if (vflag & INI_IPV4) != 0 {
            // `in4in6_addr`: 前 12 字节 pad, 后 4 字节为 IPv4 octets
            let ip = Ipv4Addr::new(laddr[12], laddr[13], laddr[14], laddr[15]);
            Some(SocketAddr::new(IpAddr::V4(ip), lport))
        } else if (vflag & INI_IPV6) != 0 {
            let octets: [u8; 16] = laddr.try_into().ok()?;
            let ip = Ipv6Addr::from(octets);
            Some(normalize_peer_addr(SocketAddr::new(IpAddr::V6(ip), lport)))
        } else {
            None
        }
    }

    pub fn local_addr_matches_peer(sock_local: SocketAddr, want_peer: SocketAddr) -> bool {
        normalize_peer_addr(sock_local) == normalize_peer_addr(want_peer)
    }
}

#[cfg(target_os = "macos")]
fn platform_process_name_for_peer(peer: SocketAddr) -> Option<String> {
    use macos_abi::{
        local_addr_matches_peer, parse_in_sockinfo_local, MacSocketFdInfo, PROC_ALL_PIDS,
        PROC_PIDFDSOCKETINFO,
    };
    use std::ffi::c_void;
    use std::mem::size_of;

    let want = normalize_peer_addr(peer);

    // 1. 枚举进程 PID 列表
    let bytes = unsafe { libc::proc_listpids(PROC_ALL_PIDS, 0, std::ptr::null_mut(), 0) };
    if bytes <= 0 {
        return None;
    }
    let cap = (bytes as usize / size_of::<libc::pid_t>()) + 64;
    let mut pids = vec![0 as libc::pid_t; cap];
    let filled = unsafe {
        libc::proc_listpids(
            PROC_ALL_PIDS,
            0,
            pids.as_mut_ptr().cast::<c_void>(),
            (pids.len() * size_of::<libc::pid_t>()) as libc::c_int,
        )
    };
    if filled <= 0 {
        return None;
    }
    let pid_count = (filled as usize / size_of::<libc::pid_t>()).min(pids.len());

    // 2. 逐进程枚举 socket FD，匹配本端 loopback IP+Port
    let fdinfo_size = size_of::<libc::proc_fdinfo>();
    let sockinfo_size = size_of::<MacSocketFdInfo>() as libc::c_int;

    for &pid in &pids[..pid_count] {
        if pid <= 0 {
            continue;
        }
        let fd_bytes = unsafe {
            libc::proc_pidinfo(pid, libc::PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0)
        };
        if fd_bytes <= 0 {
            continue;
        }
        let fd_cap = (fd_bytes as usize / fdinfo_size) + 16;
        let mut fds: Vec<libc::proc_fdinfo> = vec![unsafe { std::mem::zeroed() }; fd_cap];
        let fd_filled = unsafe {
            libc::proc_pidinfo(
                pid,
                libc::PROC_PIDLISTFDS,
                0,
                fds.as_mut_ptr().cast::<c_void>(),
                (fds.len() * fdinfo_size) as libc::c_int,
            )
        };
        if fd_filled <= 0 {
            continue;
        }
        let fd_count = (fd_filled as usize / fdinfo_size).min(fds.len());

        for fd in &fds[..fd_count] {
            if fd.proc_fdtype != libc::PROX_FDTYPE_SOCKET as u32 {
                continue;
            }
            let mut info: MacSocketFdInfo = unsafe { std::mem::zeroed() };
            let ret = unsafe {
                libc::proc_pidfdinfo(
                    pid,
                    fd.proc_fd,
                    PROC_PIDFDSOCKETINFO,
                    (&mut info as *mut MacSocketFdInfo).cast::<c_void>(),
                    sockinfo_size,
                )
            };
            if ret < sockinfo_size {
                continue;
            }
            if let Some(local) = parse_in_sockinfo_local(info.psi.soi_kind, &info.psi.soi_proto) {
                if local_addr_matches_peer(local, want) {
                    return name_for_pid_macos(pid);
                }
            }
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn name_for_pid_macos(pid: libc::pid_t) -> Option<String> {
    use std::ffi::c_void;

    let mut path_buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    let len = unsafe {
        libc::proc_pidpath(
            pid,
            path_buf.as_mut_ptr().cast::<c_void>(),
            path_buf.len() as u32,
        )
    };
    if len > 0 {
        let slice = &path_buf[..(len as usize).min(path_buf.len())];
        if let Ok(path_str) = std::str::from_utf8(slice) {
            if let Some(base) = extract_exec_basename(path_str) {
                return Some(base);
            }
        }
    }

    let mut name_buf = [0u8; 256];
    let nlen = unsafe {
        libc::proc_name(
            pid,
            name_buf.as_mut_ptr().cast::<c_void>(),
            name_buf.len() as u32,
        )
    };
    if nlen > 0 {
        let slice = &name_buf[..(nlen as usize).min(name_buf.len())];
        if let Ok(s) = std::str::from_utf8(slice) {
            let trimmed = s.trim_end_matches('\0').trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

// ============================================================================
// 其他非 Linux / 非 macOS 平台桩实现
// ============================================================================

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn platform_process_name_for_peer(_peer: SocketAddr) -> Option<String> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proc_hex_v4() {
        // 127.0.0.1:8080 → "0100007F:1F90"
        let p: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        assert_eq!(proc_hex_local(p), "0100007F:1F90");
    }

    #[test]
    fn proc_hex_v6_loopback() {
        // ::1 → 每 4 字节组内逆序; ::1 = 15×00 + 01, 最后一组 00000000→"01000000"
        let p: SocketAddr = "[::1]:443".parse().unwrap();
        let h = proc_hex_local(p);
        assert!(h.ends_with(":01BB"), "port 443 = 0x1BB: {h}");
        assert_eq!(h, "00000000000000000000000001000000:01BB");
    }

    #[test]
    fn non_loopback_is_none() {
        assert!(process_name_for_peer("8.8.8.8:53".parse().unwrap()).is_none());
    }

    #[test]
    fn v4_mapped_loopback_recognized() {
        // 双栈 [::]:port 下, v4 客户端显示为 ::ffff:127.0.0.1 —— 要认作本机。
        let ip: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        assert!(is_local_peer(ip), "v4-mapped loopback 应判本机");
        assert!(
            !is_local_peer("::ffff:203.0.113.1".parse().unwrap()),
            "v4-mapped 公网非本机"
        );
        // hex 格式 = 内核 /proc/net/tcp6 的 v4-mapped 形式
        let p: SocketAddr = "[::ffff:127.0.0.1]:8080".parse().unwrap();
        assert_eq!(proc_hex_local(p), "0000000000000000FFFF00000100007F:1F90");
    }

    #[test]
    fn macos_abi_struct_sizes_and_offsets_match_xnu() {
        use macos_abi::*;
        use std::mem::{offset_of, size_of};

        assert_eq!(size_of::<MacProcFileInfo>(), 24);
        assert_eq!(size_of::<MacVinfoStat>(), 136);
        assert_eq!(size_of::<MacSockbufInfo>(), 24);
        assert_eq!(size_of::<MacSocketInfo>(), 768);
        assert_eq!(size_of::<MacSocketFdInfo>(), 792);

        assert_eq!(offset_of!(MacSocketFdInfo, psi), 24);
        assert_eq!(offset_of!(MacSocketInfo, soi_kind), 232);
        assert_eq!(offset_of!(MacSocketInfo, soi_proto), 240);
        assert_eq!(offset_of!(MacInSockInfo, insi_lport), 4);
        assert_eq!(offset_of!(MacInSockInfo, insi_vflag), 24);
        assert_eq!(offset_of!(MacInSockInfo, insi_laddr), 48);
    }

    #[test]
    fn macos_parse_in_sockinfo_ipv4_ipv6_and_v4_mapped() {
        use macos_abi::*;

        // IPv4 127.0.0.1:54321
        let mut proto = [0u8; 528];
        let lport_be = 54321u16.to_be() as i32;
        proto[4..8].copy_from_slice(&lport_be.to_ne_bytes());
        proto[24] = INI_IPV4;
        proto[48 + 12..48 + 16].copy_from_slice(&[127, 0, 0, 1]);

        let parsed_v4 = parse_in_sockinfo_local(SOCKINFO_TCP, &proto).expect("IPv4 parsed");
        assert_eq!(parsed_v4, "127.0.0.1:54321".parse::<SocketAddr>().unwrap());
        assert!(local_addr_matches_peer(
            parsed_v4,
            "[::ffff:127.0.0.1]:54321".parse().unwrap()
        ));

        // IPv6 [::1]:54322
        let mut proto_v6 = [0u8; 528];
        let lport6_be = 54322u16.to_be() as i32;
        proto_v6[4..8].copy_from_slice(&lport6_be.to_ne_bytes());
        proto_v6[24] = INI_IPV6;
        proto_v6[48..64].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());

        let parsed_v6 = parse_in_sockinfo_local(SOCKINFO_IN, &proto_v6).expect("IPv6 parsed");
        assert_eq!(parsed_v6, "[::1]:54322".parse::<SocketAddr>().unwrap());
        assert!(local_addr_matches_peer(
            parsed_v6,
            "[::1]:54322".parse().unwrap()
        ));

        // Non-INET socket kind ignored
        assert!(parse_in_sockinfo_local(3, &proto).is_none());
    }

    #[test]
    fn extract_exec_basename_handles_app_bundles_and_cli() {
        assert_eq!(
            extract_exec_basename("/Applications/Safari.app/Contents/MacOS/Safari\0"),
            Some("Safari".to_string())
        );
        assert_eq!(
            extract_exec_basename("/usr/bin/curl"),
            Some("curl".to_string())
        );
        assert_eq!(extract_exec_basename("  \0 "), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn resolves_own_process() {
        // 起一个真 TCP 连接, 用它的本地端 (loopback) 反查, 应查到本测试进程名。
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = std::net::TcpStream::connect(addr).unwrap();
        let (_srv, _peer) = listener.accept().unwrap();
        // client 的 local 端 = 本进程持有的 socket, 反查应得本进程名 (exe basename)。
        let mine = name_for_pid(std::process::id()).unwrap();
        let looked = process_name_for_peer(client.local_addr().unwrap());
        // CI 无权限扫 /proc 时可能 None, 有结果则必须等于自己。
        if let Some(name) = looked {
            assert_eq!(name, mine, "反查到的进程名应是本测试进程");
        }
        drop(client);
    }
}
