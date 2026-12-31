use tokio::net::TcpStream;
use tracing::debug;

/// transparent 路径的嗅探超时 (M-5): 500ms (从 2s 降下来)。
///
/// 权衡: 透明分流里需要嗅探的只有**裸-IP 目标** (fake-IP 反查 miss) ——
/// TLS/HTTP 客户端几乎立即发首包, 500ms 绰绰有余; 而 server-first 协议
/// (SSH/SMTP 等, 见 [`server_first_port`]) 根本不发首包, 等多久都是白等 ——
/// 所以这类端口直接跳过嗅探 (不白等 500ms), 其余端口 500ms 封顶。
/// 真需宽超时的场景 (如 mixed 入站的 300ms 探测) 仍用 [`sniff_with_timeout`] 自定。
pub const TRANSPARENT_SNIFF_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(500);

/// server-first 端口: 服务端先说话 (SSH/SMTP/POP3/IMAP/MySQL/PostgreSQL)。
/// 这类连接客户端不发任何数据, 嗅探必然等到超时 —— transparent 路径对
/// 裸-IP 目标命中这些端口时直接跳过嗅探, 用裸 IP 作目标 (M-5)。
/// TLS/HTTP 端口 (80/443/8080/8443 等) 不在此列, 正常嗅探。
pub fn server_first_port(port: u16) -> bool {
    matches!(port, 22 | 25 | 110 | 143 | 3306 | 5432)
}

/**
 * [协议嗅探核心]
 * 窥探流的首个 KB 数据，尝试提取 TLS ClientHello 中的 SNI 或者 HTTP 的 Host 头。
 * 注意，窥探必须使用 peek，不能消费（读走）数据，以免破坏代理后的握手流程。
 */
pub async fn sniff_first_kb(stream: &TcpStream) -> Option<String> {
    sniff_with_timeout(stream, std::time::Duration::from_secs(2)).await
}

/// 同上, 但可指定等待首包的超时。
///
/// 超时值是个**实打实的权衡**: 客户端不先说话的协议 (SSH / SMTP / MySQL 等 server-first)
/// 会一直等到超时才继续 —— 这段时间是白加的延迟。TLS/HTTP 客户端则立刻发包, 几乎无成本。
/// 所以调用方按场景选: 明确知道是网页流量可以给宽一点, 泛用入站应给紧一点。
pub async fn sniff_with_timeout(stream: &TcpStream, timeout: std::time::Duration) -> Option<String> {
    // 4096: 后量子 TLS 1.3 (X25519MLKEM768/Kyber) 的 ClientHello 因 key_share 膨胀到
    // 1.2~1.8KB, 1024 装不下。SNI 扩展在前段, 但下面 parse 还需容忍截断 (见 ext_end clamp)。
    let mut buf = [0u8; 4096];
    
    // 使用 peek 查看数据，不从流中移除它，并加上 2 秒超时防止慢速 DoS 攻击
    let n = match tokio::time::timeout(timeout, stream.peek(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => n,
        _ => return None,
    };
    
    let data = &buf[..n];

    // 1. 尝试解析 TLS 1.2/1.3 ClientHello -> SNI
    if data[0] == 0x16 && data.len() > 5 {
        return parse_tls_sni(data);
    }

    // 2. 尝试解析 HTTP/1.x -> Host header
    if data.starts_with(b"GET ") || data.starts_with(b"POST ") ||
       data.starts_with(b"CONNECT ") || data.starts_with(b"PUT ") ||
       data.starts_with(b"HEAD ") || data.starts_with(b"OPTIONS ") {
        return parse_http_host(data);
    }

    None
}

/// 解析 TLS ClientHello 以提取 SNI (Server Name Indication)
fn parse_tls_sni(data: &[u8]) -> Option<String> {
    // 这个解析非常基础，跳过了 Record Header (5) + Handshake Header (4) + ClientHello 版本等
    // 为了防止数组越界，我们用非常保守的截断。
    // 需读到 data[43] (session_id_len), 故长度必须 ≥ 44 —— 用 < 43 会放行 len==43
    // 使 data[43] 越界 panic (客户端可发恰好 43B 的 TLS 首段触发)。
    if data.len() < 44 { return None; }

    // 检查 Handshake Type = 1 (ClientHello)
    if data[5] != 0x01 { return None; }

    let session_id_len = data[43] as usize;
    let mut offset = 44 + session_id_len;
    
    if offset + 2 > data.len() { return None; }
    let cipher_suites_len = ((data[offset] as usize) << 8) | (data[offset + 1] as usize);
    offset += 2 + cipher_suites_len;
    
    if offset + 1 > data.len() { return None; }
    let compression_methods_len = data[offset] as usize;
    offset += 1 + compression_methods_len;
    
    if offset + 2 > data.len() { return None; }
    let ext_total_len = ((data[offset] as usize) << 8) | (data[offset + 1] as usize);
    offset += 2;
    
    // 容忍截断: ext_total_len 可能超出 peek 到的字节 (PQC key_share 在后段撑大总长),
    // 但 SNI 在前段。clamp 到 data.len() 继续遍历, 而不是一见越界就放弃 SNI。
    let ext_end = std::cmp::min(offset + ext_total_len, data.len());

    // 遍历 Extensions
    while offset + 4 <= ext_end {
        let ext_type = ((data[offset] as usize) << 8) | (data[offset + 1] as usize);
        let ext_len = ((data[offset + 2] as usize) << 8) | (data[offset + 3] as usize);
        offset += 4;
        
        // SNI Extension Type = 0
        if ext_type == 0 {
            if offset + 2 > ext_end { return None; }
            let _list_len = ((data[offset] as usize) << 8) | (data[offset + 1] as usize);
            offset += 2;
            
            if offset + 3 > ext_end { return None; }
            let name_type = data[offset];
            let name_len = ((data[offset + 1] as usize) << 8) | (data[offset + 2] as usize);
            offset += 3;
            
            if name_type == 0 && offset + name_len <= ext_end {
                let name_bytes = &data[offset..offset + name_len];
                if let Ok(s) = std::str::from_utf8(name_bytes) {
                    debug!("Sniffed TLS SNI: {}", s);
                    return Some(s.to_string());
                }
            }
            break;
        }
        offset += ext_len;
    }
    None
}

/// 解析 HTTP 请求头以提取 Host
fn parse_http_host(data: &[u8]) -> Option<String> {
    if let Ok(text) = std::str::from_utf8(data) {
        for line in text.lines() {
            if line.trim().is_empty() { break; } // Header end
            if line.to_lowercase().starts_with("host:") {
                let host = line[5..].trim().to_string();
                // 剔除可能的端口号
                let host_only = host.split(':').next().unwrap_or(&host).to_string();
                debug!("Sniffed HTTP Host: {}", host_only);
                return Some(host_only);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{parse_tls_sni, server_first_port, TRANSPARENT_SNIFF_TIMEOUT};

    #[test]
    fn server_first_ports_recognized() {
        // M-5: server-first 端口表 (SSH/SMTP/POP3/IMAP/MySQL/PostgreSQL)
        for p in [22u16, 25, 110, 143, 3306, 5432] {
            assert!(server_first_port(p), "端口 {p} 应为 server-first");
        }
    }

    #[test]
    fn client_first_ports_not_server_first() {
        // TLS/HTTP 等客户端先发端口不得误判 (仍正常嗅探)
        for p in [80u16, 443, 8080, 8443, 53, 9090, 12345] {
            assert!(!server_first_port(p), "端口 {p} 不应为 server-first");
        }
    }

    #[test]
    fn transparent_sniff_timeout_is_500ms() {
        // M-5: transparent 路径嗅探超时从 2s 降到 500ms
        assert_eq!(TRANSPARENT_SNIFF_TIMEOUT, std::time::Duration::from_millis(500));
    }

    /// 静默流 (server-first 行为): 嗅探必须在超时后立即返回 None, 不挂死。
    #[tokio::test]
    async fn sniff_on_silent_stream_times_out_fast() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (_server, _) = listener.accept().await.unwrap(); // 服务端持有不发数据
        let start = std::time::Instant::now();
        let r = tokio::time::timeout(
            std::time::Duration::from_millis(2000), // 外层保险: 内层 500ms 必须先到
            super::sniff_with_timeout(&client, TRANSPARENT_SNIFF_TIMEOUT),
        )
        .await
        .expect("嗅探必须在 500ms 超时返回, 不得挂死");
        assert_eq!(r, None, "静默流嗅不到任何东西");
        assert!(start.elapsed() < std::time::Duration::from_millis(1500), "应≈500ms 返回");
    }

    #[test]
    fn tls_sni_exactly_43_bytes_no_panic() {
        // 回归 F4: len==43 曾使 data[43] 越界 panic。现应安全返回 None。
        let data = vec![0x16u8; 43];
        assert_eq!(parse_tls_sni(&data), None);
    }

    #[test]
    fn tls_sni_short_inputs_no_panic() {
        // 各种截断长度都不得 panic (只返回 None)。
        for n in 0..64 {
            let data = vec![0x16u8; n];
            let _ = parse_tls_sni(&data);
        }
    }

    #[test]
    fn tls_sni_parses_real_hello() {
        // 最小合法 ClientHello 骨架, SNI="ab.com"。
        // record(5) + hs_type(1)+hs_len(3) + ver(2)+random(32)+sid_len(1)=44 起
        let mut d = vec![0x16, 0x03, 0x01, 0x00, 0x00]; // record header (len 占位不校验)
        d.push(0x01); // handshake type = ClientHello (data[5])
        d.extend_from_slice(&[0x00, 0x00, 0x00]); // hs len
        d.extend_from_slice(&[0x03, 0x03]); // version
        d.extend_from_slice(&[0u8; 32]); // random
        d.push(0); // session_id_len = 0 (data[43])
        d.extend_from_slice(&[0x00, 0x02]); // cipher_suites_len = 2
        d.extend_from_slice(&[0x13, 0x01]); // one cipher
        d.push(1); // compression_methods_len = 1
        d.push(0); // null compression
        // extensions
        let sni = b"ab.com";
        let mut exts = Vec::new();
        exts.extend_from_slice(&[0x00, 0x00]); // ext type = SNI
        let entry_len = 3 + sni.len(); // name_type(1)+name_len(2)+name
        let list_len = entry_len;
        exts.extend_from_slice(&((2 + list_len) as u16).to_be_bytes()); // ext_len = list_len_field(2)+list
        exts.extend_from_slice(&(list_len as u16).to_be_bytes()); // server_name_list len
        exts.push(0x00); // name_type = host_name
        exts.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        exts.extend_from_slice(sni);
        d.extend_from_slice(&(exts.len() as u16).to_be_bytes()); // ext_total_len
        d.extend_from_slice(&exts);

        assert_eq!(parse_tls_sni(&d).as_deref(), Some("ab.com"));
    }
}
