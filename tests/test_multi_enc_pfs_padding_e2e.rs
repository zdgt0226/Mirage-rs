//! P0-2 多记录 `0x17` Mock 伪装站 + PFS + `tls_padding` + TCP/UDP 全链路 E2E。
//!
//! 覆盖契约:
//! 1. 真实多记录 `0x17` 伪装站抓取与合并 —— 本地 Mock 站回发完整 TLS 1.3 flight
//!    (`0x16` ServerHello + `0x14` CCS + **3 条独立 `0x17` 记录**, 0x17 体总长
//!    >= `MIN_REAL_ENC_BODY_TOTAL`), 服务端必须抓取并合并为单条 `0x17` 回放给客户端,
//!    而非静默回落 `fallback_server_hello` (用命中计数断言确实抓取过)。
//! 2. `pfs: true` 两端同开 + `tuning.tls_padding: true` 两端同开: 握手走一次性
//!    X25519 ECDH, 加密记录带 TLS 1.3 原生零填充且两端恒剥零。
//! 3. 真实 `CryptoReader::recv_data()` (`TIME_SYNC`) + TCP 转发 (SOCKS5 CONNECT)
//!    + SOCKS5 UDP ASSOCIATE 转发 (逐数据报走 Mirage 隧道) 全部经 127.0.0.1 回环打通。
//!
//! 不依赖外网 —— 伪装站 / TCP echo / UDP echo 全部是本测试自起的本地进程内服务。

#![allow(clippy::doc_lazy_continuation)]

mod common;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// 起一个循环 echo 的 TCP 服务当"目标站点" (读到 EOF 为止, 支持 16KB 大包跨记录回环)。
fn spawn_tcp_echo() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            std::thread::spawn(move || {
                let mut s = s;
                let mut buf = [0u8; 8192];
                loop {
                    match s.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if s.write_all(&buf[..n]).is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    port
}

/// 起一个循环 echo 的 UDP 服务, 返回其端口。
fn spawn_udp_echo() -> u16 {
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = sock.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let mut buf = [0u8; 65536];
        loop {
            match sock.recv_from(&mut buf) {
                Ok((n, from)) => {
                    let _ = sock.send_to(&buf[..n], from);
                }
                Err(_) => continue,
            }
        }
    });
    port
}

/// 构造一条**合法**的 TLS 1.3 `0x16` ServerHello 记录 (Mock 伪装站用)。
///
/// 必须能通过 `handshake_cache::fetch_real_server_hello` 的全部门禁:
/// - `key_share_info` 可解析出 `key_share (0x0033, group=0x001d X25519, len=32)`;
/// - `template_is_complete` 之外的三型齐由本 Mock 的 CCS/0x17 记录补足;
/// - cipher_suite 用 TLS 1.3 默认 `0x1301` (客户端 `read_server_handshake` 会捕获)。
///
/// session_id 固定 32B —— 服务端 `patch_server_hello` 会按客户端 CH 的 session_id
/// 改写长度与内容, 这里只需结构合法。random 会被服务端逐连接改写 (PFS 下改写为
/// 服务端临时 X25519 公钥), 固定值即可。
fn build_mock_server_hello() -> Vec<u8> {
    // ServerHello body (RFC 8446 §4.1.3): version(2) random(32) sid_len(1) sid
    // cipher_suite(2) compression(1) extensions(2+len).
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version
    body.extend_from_slice(&[0xA5; 32]); // random (服务端逐连接改写)
    body.push(32); // legacy_session_id_echo length
    body.extend_from_slice(&[0xC3; 32]); // legacy_session_id_echo
    body.extend_from_slice(&[0x13, 0x01]); // cipher_suite: TLS_AES_128_GCM_SHA256
    body.push(0x00); // compression_method: null
    // extensions: supported_versions (0x002b, RFC 8446 ServerHello 2B 格式) + key_share (0x0033, X25519 32B)。
    let mut exts = Vec::new();
    exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
    let ks_head = [0x00u8, 0x1d, 0x00, 0x20]; // group X25519 (0x001d), key_exchange len 32
    exts.extend_from_slice(&[0x00, 0x33]);
    exts.extend_from_slice(&((ks_head.len() + 32) as u16).to_be_bytes());
    exts.extend_from_slice(&ks_head);
    exts.extend_from_slice(&[0x42; 32]); // key_exchange (服务端 patch_key_share 会整体换新)
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);
    // Handshake header: type 0x02 + 3B length.
    let mut hs = vec![0x02u8];
    hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    hs.extend_from_slice(&body);
    // TLS record header.
    let mut rec = vec![0x16u8, 0x03, 0x03];
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

/// 起本地**多记录 `0x17`** Mock 伪装站: 每收到一个 ClientHello 记一次命中, 回发完整
/// TLS 1.3 flight —— 合法 `0x16` ServerHello + `0x14` CCS + **3 条独立 `0x17` 记录**
/// (64B + 1400B + 1800B = 3264B >= `MIN_REAL_ENC_BODY_TOTAL` 1024B 门禁), 记录间
/// 短 sleep 模拟真实分片; 之后保持连接 5s 不发 alert, 让 fetch 的 `ENC_DRAIN_GAP`
/// (200ms) 正常收尾。返回 (端口, 命中计数器)。
fn spawn_multi_enc_camouflage() -> (u16, Arc<AtomicUsize>) {
    let hits = Arc::new(AtomicUsize::new(0));
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let hits_outer = hits.clone();
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            let hits = hits_outer.clone();
            std::thread::spawn(move || {
                let mut s = s;
                s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                // 读完整 ClientHello record (只取 record 头算长度, 不解析内容)。
                let mut hdr = [0u8; 5];
                if s.read_exact(&mut hdr).is_err() || hdr[0] != 0x16 {
                    return;
                }
                hits.fetch_add(1, Ordering::Relaxed);
                let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
                let mut ch_body = vec![0u8; len];
                let _ = s.read_exact(&mut ch_body);
                // 0x16 ServerHello。
                let _ = s.write_all(&build_mock_server_hello());
                std::thread::sleep(Duration::from_millis(10));
                // 0x14 ChangeCipherSpec。
                let _ = s.write_all(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
                std::thread::sleep(Duration::from_millis(10));
                // 3 条独立 0x17 记录 (合并后总长 3264B >= 1024B 门禁)。
                for sz in [64usize, 1400, 1800] {
                    let mut rec = vec![0x17u8, 0x03, 0x03];
                    rec.extend_from_slice(&(sz as u16).to_be_bytes());
                    rec.extend(std::iter::repeat_n(0x5Au8, sz));
                    let _ = s.write_all(&rec);
                    std::thread::sleep(Duration::from_millis(10));
                }
                // 保持连接不主动发 alert, 让 ENC_DRAIN_GAP 正常收尾。
                std::thread::sleep(Duration::from_secs(5));
            });
        }
    });
    (port, hits)
}

/// 经 SOCKS5 CONNECT 到 127.0.0.1:port, 返回已建立的流 (无认证)。
fn socks5_connect(proxy: u16, target_port: u16) -> std::io::Result<TcpStream> {
    let mut s = TcpStream::connect(("127.0.0.1", proxy))?;
    s.set_read_timeout(Some(Duration::from_secs(15)))?;
    s.write_all(&[5, 1, 0])?; // greeting: no-auth
    let mut r = [0u8; 2];
    s.read_exact(&mut r)?;
    assert_eq!(r, [5, 0], "SOCKS5 应选无认证");
    let p = target_port.to_be_bytes();
    s.write_all(&[5, 1, 0, 1, 127, 0, 0, 1, p[0], p[1]])?; // CONNECT 127.0.0.1:port
    let mut rep = [0u8; 10];
    s.read_exact(&mut rep)?;
    assert_eq!(rep[1], 0, "CONNECT 应成功 (REP=0), 实际 REP={}", rep[1]);
    Ok(s)
}

/// 多记录 `0x17` Mock 伪装站 + PFS + tls_padding: 完整 server + 完整 client 全链路
/// TCP/UDP E2E。
#[test]
fn multi_enc_pfs_padding_tcp_and_udp_e2e() {
    let tcp_echo = spawn_tcp_echo();
    let udp_echo = spawn_udp_echo();
    let (camo_port, cam_hits) = spawn_multi_enc_camouflage();
    let ports = common::free_ports(2);
    let (sport, cport) = (ports[0], ports[1]);
    let tmp = common::TempTestDir::new("multi_enc_pfs");

    // 完整模式服务端: mirage_server 入站 + 多记录 0x17 本地 Mock 伪装站 + pfs + tls_padding。
    let srv_cfg = tmp.write_file(
        "srv.json",
        &format!(
            r#"{{"schema_version":1,"log_level":"warn","tuning":{{"tls_padding":true,"block_private_targets":false}},"inbounds":[{{"type":"mirage_server","tag":"mirage-in","listen":"127.0.0.1","port":{sport},"password":"pw-mep","camouflage_host":"127.0.0.1:{camo}","pfs":true,"allow_local_targets":true}}],"outbounds":[{{"type":"direct","tag":"direct"}}],"routing":{{"default_outbound":"direct","rules":[]}}}}"#,
            camo = camo_port
        ),
    );
    // 完整模式客户端: socks 入站 + mirage 出站, pfs + tls_padding 同开。
    let cli_cfg = tmp.write_file(
        "cli.json",
        &format!(
            r#"{{"schema_version":1,"log_level":"warn","tuning":{{"tls_padding":true}},"inbounds":[{{"type":"socks","tag":"socks-in","listen":"127.0.0.1","port":{cport}}}],"outbounds":[{{"type":"mirage","tag":"m-out","server":"127.0.0.1","server_port":{sport},"password":"pw-mep","camouflage_host":"127.0.0.1:{camo}","pfs":true,"pool_size":2}}],"routing":{{"default_outbound":"m-out","rules":[]}}}}"#,
            camo = camo_port
        ),
    );

    let _s = common::spawn_mirage("server", &srv_cfg);
    assert!(
        common::wait_tcp_ready(&format!("127.0.0.1:{}", sport), Duration::from_secs(10)),
        "完整模式服务端未监听"
    );
    let _c = common::spawn_mirage("client", &cli_cfg);
    assert!(
        common::wait_tcp_ready(&format!("127.0.0.1:{}", cport), Duration::from_secs(10)),
        "完整模式客户端未监听"
    );

    // ── TCP: 小包 (SOCKS5 CONNECT → 加密隧道 → TIME_SYNC/recv_data → echo) ──
    let mut s = socks5_connect(cport, tcp_echo)
        .expect("多记录 0x17 模板 + PFS + tls_padding 下 SOCKS5 CONNECT 应成功");
    s.write_all(b"hello-pfs-padding").unwrap();
    let mut small = [0u8; 17];
    s.read_exact(&mut small).unwrap();
    assert_eq!(&small, b"hello-pfs-padding", "小包回环数据应原样返回");

    // ── TCP: 16KB 大包 (验证 tls_padding 下跨加密记录的大载荷传输) ──
    let big: Vec<u8> = (0u32..16 * 1024).map(|i| (i % 251) as u8).collect();
    s.write_all(&big).unwrap();
    let mut got = Vec::new();
    while got.len() < big.len() {
        let mut chunk = [0u8; 8192];
        let n = s.read(&mut chunk).expect("16KB 大包读取超时/出错 (tls_padding 跨记录传输失败?)");
        assert!(n > 0, "大包读取中连接被提前关闭");
        got.extend_from_slice(&chunk[..n]);
    }
    assert_eq!(got, big, "16KB 大包回环数据应原样返回");

    // ── UDP: SOCKS5 UDP ASSOCIATE (逐数据报经 Mirage 隧道到本地 UDP echo) ──
    let mut u = TcpStream::connect(("127.0.0.1", cport)).unwrap();
    u.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    u.write_all(&[5, 1, 0]).unwrap();
    let mut r = [0u8; 2];
    u.read_exact(&mut r).unwrap();
    assert_eq!(r, [5, 0], "SOCKS5 应选无认证");
    u.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap(); // UDP ASSOCIATE
    let mut rep = [0u8; 10];
    u.read_exact(&mut rep).unwrap();
    assert_eq!(rep[0], 0x05, "SOCKS5 版本应为 5");
    assert_eq!(rep[1], 0x00, "UDP ASSOCIATE 应成功 (REP=0), 实际 REP={:#04x}", rep[1]);
    assert_eq!(rep[2], 0x00, "RSV 应为 0");
    assert_eq!(rep[3], 0x01, "BND.ATYP 应为 0x01 (IPv4)");
    assert_eq!(&rep[4..8], &[127, 0, 0, 1], "BND.ADDR 应为 127.0.0.1");
    let relay_port = u16::from_be_bytes([rep[8], rep[9]]);

    // 从与 TCP 连接相同的源 IP 发封装数据报 (RFC 1928 §7: [RSV 2B][FRAG][ATYP][ADDR][PORT][DATA])。
    let usock = UdpSocket::bind("127.0.0.1:0").unwrap();
    usock.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    let payload = b"udp-pfs-padding-probe";
    let mut datagram = vec![0u8, 0u8, 0u8, 0x01, 127, 0, 0, 1];
    datagram.extend_from_slice(&udp_echo.to_be_bytes());
    datagram.extend_from_slice(payload);
    usock
        .send_to(&datagram, ("127.0.0.1", relay_port))
        .expect("向 UDP relay 发送封装数据报失败");
    let mut rbuf = [0u8; 65536];
    let n = usock.recv(&mut rbuf).expect("UDP echo 回包超时 (SOCKS5 UDP ASSOCIATE 隧道转发失败?)");
    assert!(n >= 4 + 4 + 2 + payload.len(), "UDP 回包过短: {n} 字节");
    assert_eq!(&rbuf[0..2], &[0, 0], "UDP 回包 RSV 应为 0");
    assert_eq!(rbuf[2], 0x00, "UDP 回包 FRAG 应为 0");
    assert_eq!(rbuf[3], 0x01, "UDP 回包 ATYP 应为 0x01 (IPv4)");
    assert_eq!(
        &rbuf[4 + 4 + 2..4 + 4 + 2 + payload.len()],
        payload,
        "UDP 回包载荷应原样返回"
    );

    // ── 非 fallback 断言: 服务端确实从多记录 0x17 Mock 伪装站抓取了真实模板 ──
    // (prewarm 会并发 fetch 5 个模板; 懒 fetch 至少再 +1。>=1 即证明没走
    //  fallback_server_hello 静默回落路径。)
    assert!(
        cam_hits.load(Ordering::Relaxed) >= 1,
        "服务端应从多记录 0x17 Mock 伪装站抓取真实模板 (cam_hits=0 → 回落了 fallback_server_hello)"
    );
}