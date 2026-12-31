//! Class 1 统一加密能力协商 (`proto_ver = 0x03`, Phase 1) 端到端集成测试。
//!
//! 覆盖契约 (docs/PROTOCOL.md §5.2):
//! 1. 新客户端 ↔ 新服务端 (`tuning.cap_negotiation = true`): 单轮 CAP_REQ/CAP_ACK 协商成功,
//!    真实 TCP 转发打通; 协商命中 `CAP_TLS_PADDING` (发端动态整形 + 收端剥零, 转发成功即
//!    证明剥零链路完好)、low_end 客户端 `CAP_IDLE_HINT` 协商到 180s、`TLV_CLIENT_VERSION`
//!    被服务端登记 (断言两端 debug 日志)。
//! 2. 新客户端 ↔ 老模式服务端 (`cap_negotiation = false`, TIME_SYNC proto_ver = 0x01 /
//!    0x02): 零断代回落, 转发无缝成功 (旧 CIPHER_NEGO 路径 / 无协商路径)。
//! 3. `probe_mirage` (握手探测, 不发任何协商帧) ↔ 新服务端: 服务端按首字节分派跳过
//!    `0xFE` CAP_REQ 分支, 探测成功。
//!
//! 不依赖外网 —— echo 目标 / camouflage 回落 / 全部进程均为本测试自起 (仅 127.0.0.1)。

mod common;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::time::{Duration, Instant};

use common::{TempTestDir, TEST_CAMOUFLAGE_HOST};

/// 起一个循环 echo 的 TCP 服务当"目标站点", 返回其端口。
fn spawn_echo() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            std::thread::spawn(move || {
                let mut s = s;
                let mut buf = [0u8; 4096];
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

/// 经 SOCKS5 CONNECT 到 127.0.0.1:port, 返回已建立的流。
fn socks5_connect(proxy: u16, target_port: u16) -> std::io::Result<TcpStream> {
    let mut s = TcpStream::connect(("127.0.0.1", proxy))?;
    s.set_read_timeout(Some(Duration::from_secs(15)))?;
    s.write_all(&[5, 1, 0])?; // greeting: no-auth
    let mut r = [0u8; 2];
    s.read_exact(&mut r)?;
    assert_eq!(r, [5, 0], "服务端应选无认证");

    let p = target_port.to_be_bytes();
    s.write_all(&[5, 1, 0, 1, 127, 0, 0, 1, p[0], p[1]])?; // CONNECT 127.0.0.1:port
    let mut rep = [0u8; 10];
    s.read_exact(&mut rep)?;
    assert_eq!(rep[1], 0, "CONNECT 应成功 (REP=0), 实际 REP={}", rep[1]);
    Ok(s)
}

/// 轮询等待日志文件出现包含 `needle` 的行 (日志异步落盘, 带超时重试)。
fn wait_log_contains(path: &Path, needle: &str, timeout: Duration) -> bool {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if let Ok(content) = std::fs::read_to_string(path) {
            if content.contains(needle) {
                return true;
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    false
}

/// 从日志里抽出 `agreed_caps=0x...` 的十六进制值 (无匹配返回 None)。
fn parse_agreed_caps(log: &str) -> Option<u32> {
    log.lines()
        .find_map(|l| l.split("agreed_caps=0x").nth(1))
        .and_then(|rest| {
            let hex: String = rest.chars().take_while(|c| c.is_ascii_hexdigit()).collect();
            u32::from_str_radix(&hex, 16).ok()
        })
}

/// 起服务端 + 客户端 (完整模式, 捕获双方 debug 日志到临时文件), 等两侧监听就绪。
fn spawn_pair(dir: &TempTestDir, name: &str, sport: u16, cport: u16, srv_tuning: &str, cli_tuning: &str) -> (common::Kid, common::Kid) {
    let srv_cfg = dir.write_file(
        &format!("{name}_srv.json"),
        &format!(
            r#"{{"schema_version":1,"log_level":"debug","log_file":"{log}","tuning":{tuning},"inbounds":[{{"type":"mirage_server","tag":"mirage-in","listen":"127.0.0.1","port":{sport},"password":"pw-cap","allow_local_targets":true}}],"outbounds":[{{"type":"direct","tag":"direct"}}],"routing":{{"default_outbound":"direct","rules":[]}}}}"#,
            log = dir.path().join(format!("{name}_srv.log")).display(),
            tuning = srv_tuning,
        ),
    );
    let cli_cfg = dir.write_file(
        &format!("{name}_cli.json"),
        &format!(
            r#"{{"schema_version":1,"log_level":"debug","log_file":"{log}","tuning":{tuning},"inbounds":[{{"type":"socks","tag":"socks-in","listen":"127.0.0.1","port":{cport}}}],"outbounds":[{{"type":"mirage","tag":"m-out","server":"127.0.0.1","server_port":{sport},"password":"pw-cap","camouflage_host":"{camo}","pool_size":2}}],"routing":{{"default_outbound":"m-out","rules":[]}}}}"#,
            log = dir.path().join(format!("{name}_cli.log")).display(),
            tuning = cli_tuning,
            camo = TEST_CAMOUFLAGE_HOST,
        ),
    );
    let s = common::spawn_mirage("server", &srv_cfg);
    assert!(
        common::wait_tcp_ready(&format!("127.0.0.1:{}", sport), Duration::from_secs(20)),
        "服务端未监听 ({name})"
    );
    let c = common::spawn_mirage("client", &cli_cfg);
    assert!(
        common::wait_tcp_ready(&format!("127.0.0.1:{}", cport), Duration::from_secs(20)),
        "客户端未监听 ({name})"
    );
    (s, c)
}

/// 经隧道打一次 echo 往返, 返回是否成功。
fn echo_roundtrip(cport: u16, echo_port: u16) -> bool {
    let Ok(mut s) = socks5_connect(cport, echo_port) else {
        return false;
    };
    s.write_all(b"cap-negotiation-e2e-payload").unwrap();
    let mut buf = [0u8; 64];
    match s.read(&mut buf) {
        Ok(n) => &buf[..n] == b"cap-negotiation-e2e-payload",
        Err(_) => false,
    }
}

// ── 1. 新客户端 ↔ 新服务端 (cap_negotiation = true) ───────────────────────────

#[test]
fn cap_negotiation_full_roundtrip_with_padding_idle_hint_and_version() {
    let echo = spawn_echo();
    let ports = common::free_ports(2);
    let (sport, cport) = (ports[0], ports[1]);
    let dir = TempTestDir::new("cap_e2e_new");
    let (s, c) = spawn_pair(
        &dir,
        "new",
        sport,
        cport,
        r#"{"cap_negotiation":true,"client_info":true}"#,
        r#"{"low_end":true,"client_info":true}"#,
    );

    // 真实 TCP 转发必须打通 (协商后两端 cipher / padding 状态一致才能剥零解密)。
    assert!(
        echo_roundtrip(cport, echo),
        "cap 协商后 TCP 转发应打通"
    );

    let srv_log = dir.path().join("new_srv.log");
    let cli_log = dir.path().join("new_cli.log");
    let timeout = Duration::from_secs(10);

    // 服务端: 协商命中 + low_end 期望 180s 钳制后回传 180 + 版本登记。
    assert!(
        wait_log_contains(&srv_log, "cap negotiation agreed_caps=", timeout),
        "服务端应记录 cap 协商结果"
    );
    assert!(
        wait_log_contains(&srv_log, "effective_reap=Some(180)", timeout),
        "low_end 客户端期望 180s 应被服务端采纳 (钳制上限 300)"
    );
    assert!(
        wait_log_contains(&srv_log, "recorded via CAP_REQ", timeout),
        "TLV_CLIENT_VERSION 应被服务端登记"
    );
    // agreed_caps 必含 CAP_TLS_PADDING (bit 1): 服务端恒支持 + 客户端无条件请求。
    let srv_caps = std::fs::read_to_string(&srv_log)
        .unwrap()
        .lines()
        .find(|l| l.contains("cap negotiation agreed_caps="))
        .and_then(parse_agreed_caps);
    assert_ne!(srv_caps, None, "应能解析服务端 agreed_caps");
    assert_ne!(
        srv_caps.unwrap() & mirage_rs::crypto::cap::CAP_TLS_PADDING,
        0,
        "agreed_caps 必须命中 CAP_TLS_PADDING (bit 1)"
    );

    // 客户端: 同样命中协商, reap=180, tls_padding 激活, 且 max_age 严格小于 180 (防死隧道入池)。
    assert!(
        wait_log_contains(&cli_log, "cap negotiation: agreed_caps=", timeout),
        "客户端应记录 cap 协商结果"
    );
    assert!(
        wait_log_contains(&cli_log, "tls_padding enabled for subsequent data frames", timeout),
        "CAP_TLS_PADDING 命中后客户端发端应动态启用尾零整形"
    );
    let cli_text = std::fs::read_to_string(&cli_log).unwrap();
    assert!(
        cli_text.contains("reap=Some(180)"),
        "客户端应收到生效 reap=180, 实际日志: {cli_text}"
    );
    let max_age: u64 = cli_text
        .lines()
        .find(|l| l.contains("max_age=Some("))
        .and_then(|l| l.split("max_age=Some(").nth(1))
        .and_then(|rest| rest.split(|c: char| !c.is_ascii_digit()).next())
        .and_then(|n| n.parse().ok())
        .expect("应能解析客户端协商出的 max_age");
    assert!(
        max_age < 180,
        "max_age ({max_age}) 必须严格小于生效 reap (180), 消除冷重建"
    );

    drop(s);
    drop(c);
}

// ── 2. 新客户端 ↔ 老模式服务端 (零断代回落) ──────────────────────────────────

#[test]
fn new_client_falls_back_to_legacy_server() {
    let echo = spawn_echo();
    let ports = common::free_ports(2);
    let (sport, cport) = (ports[0], ports[1]);
    let dir = TempTestDir::new("cap_e2e_legacy");
    // cap_negotiation 缺省 (false) + cipher_agility 关 → TIME_SYNC proto_ver = 0x01。
    let (s, c) = spawn_pair(&dir, "legacy", sport, cport, "{}", r#"{"low_end":true}"#);
    assert!(echo_roundtrip(cport, echo), "proto_ver=0x01 老服务端下转发应无缝成功");
    // 协商不应发生 (服务端未广播 0x03, 客户端走 Legacy 路径)。
    let srv_log = std::fs::read_to_string(dir.path().join("legacy_srv.log")).unwrap_or_default();
    let cli_log = std::fs::read_to_string(dir.path().join("legacy_cli.log")).unwrap_or_default();
    assert!(!srv_log.contains("cap negotiation"), "老服务端不应进入 cap 协商");
    assert!(!cli_log.contains("cap negotiation: agreed"), "Legacy 模式客户端不应发 CAP_REQ");
    drop(s);
    drop(c);
}

#[test]
fn new_client_falls_back_to_agility_server() {
    let echo = spawn_echo();
    let ports = common::free_ports(2);
    let (sport, cport) = (ports[0], ports[1]);
    let dir = TempTestDir::new("cap_e2e_agility");
    // cipher_agility 开 + cap_negotiation 关 → TIME_SYNC proto_ver = 0x02, 走旧 CIPHER_NEGO。
    let (s, c) = spawn_pair(
        &dir,
        "agility",
        sport,
        cport,
        r#"{"cipher_agility":true}"#,
        r#"{"low_end":true}"#,
    );
    assert!(echo_roundtrip(cport, echo), "proto_ver=0x02 agility 服务端下转发应无缝成功");
    let srv_log = std::fs::read_to_string(dir.path().join("agility_srv.log")).unwrap_or_default();
    assert!(
        srv_log.contains("cipher agility negotiated") || srv_log.contains("cipher agility"),
        "服务端应走旧 CIPHER_NEGO 路径 (agility)"
    );
    assert!(!srv_log.contains("cap negotiation"), "agility 服务端不应进入 cap 协商");
    drop(s);
    drop(c);
}

// ── 3. probe_mirage (跳过协商) ↔ 新服务端 ────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn probe_mirage_skips_cap_negotiation_on_new_server() {
    let ports = common::free_ports(1);
    let sport = ports[0];
    let dir = TempTestDir::new("cap_e2e_probe");
    let srv_cfg = dir.write_file(
        "probe_srv.json",
        &format!(
            r#"{{"schema_version":1,"log_level":"warn","tuning":{{"cap_negotiation":true}},"inbounds":[{{"type":"mirage_server","tag":"mirage-in","listen":"127.0.0.1","port":{sport},"password":"pw-cap-probe","allow_local_targets":true}}],"outbounds":[{{"type":"direct","tag":"direct"}}],"routing":{{"default_outbound":"direct","rules":[]}}}}"#
        ),
    );
    let _s = common::spawn_mirage("server", &srv_cfg);
    assert!(
        common::wait_tcp_ready(&format!("127.0.0.1:{}", sport), Duration::from_secs(20)),
        "服务端未监听"
    );

    // probe 只做握手 + 读 TIME_SYNC 确认认证, 不发任何协商帧 —— 服务端按首字节分派
    // (无后续帧则停在 deadline 等待), 探测必须成功。
    let outcome = mirage_rs::proxy::probe::probe_mirage(
        "127.0.0.1",
        sport,
        "pw-cap-probe",
        TEST_CAMOUFLAGE_HOST,
        false,
        20,
        None,
    )
    .await;
    assert!(
        matches!(outcome, mirage_rs::proxy::probe::ProbeOutcome::Ok { .. }),
        "probe 应跳过 CAP_REQ 直连成功"
    );
}