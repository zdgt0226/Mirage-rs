use tokio::net::TcpStream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing::{debug, error};
use std::sync::Arc;
use std::time::Duration;
use crate::config_watcher::CoreState;
use arc_swap::ArcSwap;

/// Mixed 入站握手 (peek + HTTP 头读取) 的共享 deadline: 防 slowloris 式客户端
/// (连上只发部分数据) 无限挂住连接。SOCKS5 嗅探命中 (首字节 0x05) 时委托
/// handler::handle_client, 那边由 socks5::HANDSHAKE_TIMEOUT 负责。
pub const MIXED_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

/// HTTP Host/目标是否**已自带端口**。IPv6 字面量按 RFC 7230 必须用方括号
/// (`[2001:db8::1]:8080`) —— 端口是 `]` 之后的冒号; 裸 `[2001:db8::1]` (无端口) 里的冒号在括号
/// 内、不算端口。非括号 host (域名 / v4) 里出现冒号即端口。
///
/// 修 bug: 旧代码一律 `host.contains(':')`, 对 `[2001:db8::1]` 恒判"已有端口"→ 不补 `:80` →
/// 下游 `rsplitn(2, ':')` 把 IPv6 尾段误切成端口 → 解析失败端口变 0 → IPv6 HTTP 代理请求全挂。
fn host_has_explicit_port(host: &str) -> bool {
    if host.starts_with('[') {
        host.rfind(']').is_some_and(|i| host[i + 1..].contains(':'))
    } else {
        host.contains(':')
    }
}

/// 解 base64 (标准字母表, 容忍尾部 '='), 失败返回 None。
/// 只为 HTTP `Proxy-Authorization: Basic` 一处需要, 手写 ~20 行免得为此引入依赖。
fn b64_decode(s: &str) -> Option<Vec<u8>> {
    fn val(c: u8) -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let src: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace() && *b != b'=').collect();
    let mut out = Vec::with_capacity(src.len() * 3 / 4);
    for chunk in src.chunks(4) {
        if chunk.len() < 2 {
            return None; // 单字符尾块非法
        }
        let mut acc = 0u32;
        for (i, &c) in chunk.iter().enumerate() {
            acc |= (val(c)? as u32) << (18 - 6 * i);
        }
        out.push((acc >> 16) as u8);
        if chunk.len() >= 3 {
            out.push((acc >> 8) as u8);
        }
        if chunk.len() == 4 {
            out.push(acc as u8);
        }
    }
    Some(out)
}

/// 取 header 行的名字与值 (第一个 `:` 分割)。无 `:` 的畸形行返回 None。
fn split_header_name(line: &[u8]) -> Option<(&[u8], &[u8])> {
    let pos = line.iter().position(|&b| b == b':')?;
    Some((&line[..pos], &line[pos + 1..]))
}

/// 去掉字节串两端的 ASCII 空白 (空格/制表)。
fn trim_ascii_ws(b: &[u8]) -> &[u8] {
    let start = b.iter().position(|&c| c != b' ' && c != b'\t').unwrap_or(b.len());
    let end = b.iter().rposition(|&c| c != b' ' && c != b'\t').map(|p| p + 1).unwrap_or(0);
    &b[start..end]
}

/// 剥掉请求头块里的逐跳/代理凭据头 (RFC 7230 §6.1), 返回保留的头块 (含尾部 `\r\n\r\n` 空行定界)。
///
/// `header_block`: 从首行 header (请求行 `\r\n` 之后) 到 `\r\n\r\n` (含) 的原始字节。
///
/// 剥离规则:
/// - **始终**剥 `Proxy-Authorization` (客户端给代理的凭据, 绝不能随请求转发给源站) 与
///   `Proxy-Connection`;
/// - 另剥 `Connection:` 里列出的任意头名 (逗号分隔, trim, ASCII 大小写不敏感比较) ——
///   RFC 7230 定义它们是逐跳头, 代理不得转发;
/// - `Connection` 头本身与其余头 (Host/Authorization/User-Agent 等) 原样保留 ——
///   剥掉 `Connection` 会破坏客户端预期的 keep-alive 语义。
fn strip_hop_by_hop_headers(header_block: &[u8]) -> Vec<u8> {
    // 按 \r\n 切行; 尾部 \r\n\r\n 会产出一个空行 (= 头块定界标记)。
    let mut lines: Vec<&[u8]> = Vec::new();
    let mut rest = header_block;
    loop {
        match rest.windows(2).position(|w| w == b"\r\n") {
            Some(p) => {
                lines.push(&rest[..p]);
                rest = &rest[p + 2..];
                if rest.is_empty() {
                    break;
                }
            }
            None => {
                if !rest.is_empty() {
                    lines.push(rest); // 截断的末行 (无 \r\n)
                }
                break;
            }
        }
    }

    // 第一遍: 收集 Connection: 里声明的头名 (小写)。
    let mut conn_names: Vec<Vec<u8>> = Vec::new();
    for line in &lines {
        if line.is_empty() {
            continue;
        }
        if let Some((name, value)) = split_header_name(line) {
            if name.eq_ignore_ascii_case(b"connection") {
                for tok in value.split(|&b| b == b',') {
                    let t = trim_ascii_ws(tok);
                    if !t.is_empty() {
                        conn_names.push(t.to_ascii_lowercase());
                    }
                }
            }
        }
    }

    // 第二遍: 过滤并重新拼上行终止符。
    let mut out = Vec::with_capacity(header_block.len());
    let mut terminated = false;
    for line in &lines {
        if line.is_empty() {
            // 空行 = 头块定界 (\r\n\r\n): 保留一次, 之后的内容不再处理。
            if !terminated {
                out.extend_from_slice(b"\r\n");
                terminated = true;
            }
            continue;
        }
        let drop = match split_header_name(line) {
            // Proxy-Authorization / Proxy-Connection 始终剥; Connection: 列出的也剥。
            Some((name, _)) => {
                name.eq_ignore_ascii_case(b"proxy-authorization")
                    || name.eq_ignore_ascii_case(b"proxy-connection")
                    || {
                        let lname = name.to_ascii_lowercase();
                        conn_names.contains(&lname)
                    }
            }
            // 无冒号的畸形行: 保留 (交由下游处理)。
            None => false,
        };
        if !drop {
            out.extend_from_slice(line);
            out.extend_from_slice(b"\r\n");
        }
    }
    out
}

/// 读到含 `\r\n\r\n` 为止的原始头块字节。`None` = 对端 EOF / 读错 / 头过大。
async fn read_http_header_block(stream: &mut TcpStream) -> Option<Vec<u8>> {
    let mut header_buf = Vec::new();
    let mut temp = [0u8; 1024];
    loop {
        match stream.read(&mut temp).await {
            Ok(0) => return None,
            Ok(n) => {
                header_buf.extend_from_slice(&temp[..n]);
                if header_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    return Some(header_buf);
                }
                if header_buf.len() > 8192 {
                    return None; // Too large
                }
            }
            Err(_) => return None,
        }
    }
}

/// 从 header 段找 `Proxy-Authorization: Basic <b64>` 并校验。
/// header 名大小写不敏感 (RFC 7230)。
fn http_auth_ok(header_str: &str, cred: &crate::config::InboundAuth) -> bool {
    for line in header_str.lines() {
        let Some((name, value)) = line.split_once(':') else { continue };
        if !name.trim().eq_ignore_ascii_case("proxy-authorization") {
            continue;
        }
        let value = value.trim();
        let Some(b64) = value.strip_prefix("Basic ").or_else(|| value.strip_prefix("basic ")) else {
            continue;
        };
        let Some(raw) = b64_decode(b64.trim()) else { continue };
        // 只按**第一个**冒号切分: 密码里允许含冒号。
        let Some(pos) = raw.iter().position(|&b| b == b':') else { continue };
        if cred.verify(&raw[..pos], &raw[pos + 1..]) {
            return true;
        }
    }
    false
}

pub async fn handle_client(
    mut stream: TcpStream,
    state: Arc<ArcSwap<CoreState>>,
    ebpf_engine: Option<Arc<tokio::sync::Mutex<crate::ebpf::EbpfEngine>>>,
    fake_ip_mapper: Option<Arc<crate::dns::fake_ip::FakeIpMapper>>,
    auth: Option<Arc<crate::config::InboundAuth>>,
    inbound_tag: Option<Arc<str>>,
) {
    let mut buf = [0u8; 1];
    // peek + HTTP 头读取共享一个 deadline (防 slowloris, 见 MIXED_HANDSHAKE_TIMEOUT)。
    let deadline = tokio::time::Instant::now() + MIXED_HANDSHAKE_TIMEOUT;

    // Peek 1 byte to determine protocol
    let peek_len = match tokio::time::timeout_at(deadline, stream.peek(&mut buf)).await {
        Ok(Ok(n)) => n,
        Ok(Err(e)) => {
            error!("Mixed inbound peek failed: {}", e);
            return;
        }
        Err(_) => {
            debug!(
                "Mixed inbound: peek timed out after {}s",
                MIXED_HANDSHAKE_TIMEOUT.as_secs()
            );
            return;
        }
    };

    if peek_len == 0 {
        return;
    }

    if buf[0] == 0x05 {
        // SOCKS5 (鉴权在 socks5::handshake 里按 RFC 1929 做; 超时由 socks5::HANDSHAKE_TIMEOUT 管)
        debug!("Mixed inbound sniffed SOCKS5");
        crate::proxy::handler::handle_client(stream, state, ebpf_engine, fake_ip_mapper, auth, inbound_tag).await;
    } else {
        // HTTP
        debug!("Mixed inbound sniffed HTTP (first byte: {})", buf[0]);

        // 读到 \r\n\r\n 为止的头块 (与 peek 共享 deadline, 防 slowloris)
        let header_buf = match tokio::time::timeout_at(deadline, read_http_header_block(&mut stream)).await {
            Ok(Some(b)) => b,
            Ok(None) => return, // EOF / 读错 / 头过大
            Err(_) => {
                debug!(
                    "Mixed inbound: HTTP header read timed out after {}s",
                    MIXED_HANDSHAKE_TIMEOUT.as_secs()
                );
                return;
            }
        };

        // 精确按 \r\n\r\n 切出 header 段与被同包多读进来的 body/ClientHello,
        // 只对 header 段做 lossy (纯 ASCII 安全), body 原始字节零破坏。
        let hdr_end = match header_buf.windows(4).position(|w| w == b"\r\n\r\n") {
            Some(p) => p + 4,
            None => return,
        };
        let body_extra = header_buf[hdr_end..].to_vec();
        // 请求行结束位置 (首个 \r\n 之后): 头块 = [fl_end, hdr_end)。
        let fl_end = header_buf
            .windows(2)
            .position(|w| w == b"\r\n")
            .map(|p| p + 2)
            .unwrap_or(hdr_end);
        let header_str = String::from_utf8_lossy(&header_buf[..hdr_end]);

        // HTTP 代理鉴权 (配了 auth 才检查)。未通过 → 407 + Proxy-Authenticate, 让浏览器/
        // curl 能弹凭据重试; 不能静默断开, 否则客户端只看到连接被重置无从判断。
        if let Some(cred) = auth.as_deref() {
            if !http_auth_ok(&header_str, cred) {
                debug!("Mixed inbound HTTP: proxy auth required/failed");
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 407 Proxy Authentication Required\r\n\
                          Proxy-Authenticate: Basic realm=\"mirage\"\r\n\
                          Content-Length: 0\r\n\
                          Connection: close\r\n\r\n",
                    )
                    .await;
                return;
            }
        }

        let mut lines = header_str.lines();
        let first_line = match lines.next() {
            Some(l) => l,
            None => return,
        };

        let parts: Vec<&str> = first_line.split_whitespace().collect();
        if parts.len() < 3 { return; }

        let method = parts[0];
        let uri = parts[1];

        let target;
        let mut initial_payload = None;
        let is_connect = method == "CONNECT";

        if is_connect {
            target = uri.to_string();
            // CONNECT 后若客户端同包带了 TLS ClientHello (\r\n\r\n 之后), 原样作首包转发, 别丢。
            if !body_extra.is_empty() {
                initial_payload = Some(body_extra);
            }
        } else {
            if let Some(without_scheme) = uri.strip_prefix("http://") {
                let host_end = without_scheme.find('/').unwrap_or(without_scheme.len());
                let host_part = &without_scheme[..host_end];
                
                let actual_host = match host_part.rfind('@') {
                    Some(at_idx) => &host_part[at_idx + 1..],
                    None => host_part,
                };
                
                if host_has_explicit_port(actual_host) {
                    target = actual_host.to_string();
                } else {
                    target = format!("{}:80", actual_host);
                }
                
                let new_uri = if host_end == without_scheme.len() { "/" } else { &without_scheme[host_end..] };
                let new_first_line = format!("{} {} {}", method, new_uri, parts[2]);

                let mut new_req = new_first_line.into_bytes();
                new_req.extend_from_slice(b"\r\n");
                // 剥掉逐跳/代理凭据头, 头块与 body 原样拼接 (不经 lossy 破坏)。
                new_req.extend_from_slice(&strip_hop_by_hop_headers(&header_buf[fl_end..hdr_end]));
                new_req.extend_from_slice(&body_extra);
                initial_payload = Some(new_req);
            } else {
                let mut host = None;
                for line in lines {
                    if line.trim().is_empty() {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':') {
                        if k.eq_ignore_ascii_case("host") {
                            host = Some(v.trim().to_string());
                            break;
                        }
                    }
                }
                let host = match host {
                    Some(h) => h,
                    None => return,
                };
                if host_has_explicit_port(&host) {
                    target = host;
                } else {
                    target = format!("{}:80", host);
                }
                // 请求行原样保留; 头块剥掉逐跳/代理凭据头; body 原样拼接。
                let mut new_req = header_buf[..fl_end].to_vec();
                new_req.extend_from_slice(&strip_hop_by_hop_headers(&header_buf[fl_end..hdr_end]));
                new_req.extend_from_slice(&body_extra);
                initial_payload = Some(new_req);
            }
        }

        if is_connect
            && stream.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await.is_err() {
                return;
            }

        crate::proxy::handler::proxy_tcp_target(
            stream,
            target,
            initial_payload.unwrap_or_default(),
            state,
            ebpf_engine,
            fake_ip_mapper,
            inbound_tag,
            false,
        ).await;
    }
}

#[cfg(test)]
mod host_port_tests {
    use super::host_has_explicit_port;

    #[test]
    fn ipv6_bracketed_without_port_needs_default() {
        // 修的核心 bug: 括号内的冒号不算端口 → 必须补 :80。
        assert!(!host_has_explicit_port("[2001:db8::1]"));
    }
    #[test]
    fn ipv6_bracketed_with_port_detected() {
        assert!(host_has_explicit_port("[2001:db8::1]:8080"));
    }
    #[test]
    fn domain_and_v4() {
        assert!(!host_has_explicit_port("example.com"));
        assert!(host_has_explicit_port("example.com:443"));
        assert!(!host_has_explicit_port("1.2.3.4"));
        assert!(host_has_explicit_port("1.2.3.4:80"));
    }
}

#[cfg(test)]
mod auth_tests {
    use super::{b64_decode, http_auth_ok};
    use crate::config::InboundAuth;

    fn cred(u: &str, p: &str) -> InboundAuth {
        InboundAuth { username: u.into(), password: p.into() }
    }

    #[test]
    fn b64_known_vectors() {
        assert_eq!(b64_decode("YWxhZGRpbjpvcGVuc2VzYW1l").unwrap(), b"aladdin:opensesame");
        assert_eq!(b64_decode("YQ==").unwrap(), b"a");       // 2 字符尾块
        assert_eq!(b64_decode("YWI=").unwrap(), b"ab");      // 3 字符尾块
        assert_eq!(b64_decode("YWJj").unwrap(), b"abc");     // 满块
        assert_eq!(b64_decode("").unwrap(), b"");
        assert!(b64_decode("!!!!").is_none());               // 非法字符
    }

    #[test]
    fn accepts_valid_basic() {
        // "u:p" → dTpw
        let h = "CONNECT x:443 HTTP/1.1\r\nProxy-Authorization: Basic dTpw\r\n\r\n";
        assert!(http_auth_ok(h, &cred("u", "p")));
    }

    #[test]
    fn rejects_wrong_or_missing() {
        let good = "CONNECT x:443 HTTP/1.1\r\nProxy-Authorization: Basic dTpw\r\n\r\n";
        assert!(!http_auth_ok(good, &cred("u", "WRONG")), "密码错应拒");
        assert!(!http_auth_ok(good, &cred("WRONG", "p")), "用户名错应拒");
        assert!(!http_auth_ok("CONNECT x:443 HTTP/1.1\r\n\r\n", &cred("u", "p")), "缺头应拒");
        // 用 Authorization 而非 Proxy-Authorization 不算数
        let wrong_header = "CONNECT x:443 HTTP/1.1\r\nAuthorization: Basic dTpw\r\n\r\n";
        assert!(!http_auth_ok(wrong_header, &cred("u", "p")));
    }

    #[test]
    fn header_name_case_insensitive() {
        // RFC 7230: header 名大小写不敏感
        let h = "CONNECT x:443 HTTP/1.1\r\nPROXY-AUTHORIZATION: Basic dTpw\r\n\r\n";
        assert!(http_auth_ok(h, &cred("u", "p")));
    }

    #[test]
    fn password_may_contain_colon() {
        // "u:a:b" → dTphOmI= ; 只按第一个冒号切分
        let h = "CONNECT x:443 HTTP/1.1\r\nProxy-Authorization: Basic dTphOmI=\r\n\r\n";
        assert!(http_auth_ok(h, &cred("u", "a:b")));
    }
}

#[cfg(test)]
mod hop_by_hop_tests {
    use super::strip_hop_by_hop_headers;

    #[test]
    fn strips_proxy_creds_and_connection_listed_headers() {
        let src = b"Host: example.com\r\n\
                    Proxy-Authorization: Basic dTpw\r\n\
                    PROXY-CONNECTION: keep-alive\r\n\
                    Connection: keep-alive, X-Hop-Secret\r\n\
                    X-Hop-Secret: s3cret\r\n\
                    Authorization: Basic dXNlcjpwYXNz\r\n\
                    User-Agent: test-agent\r\n\
                    \r\n";
        let out = strip_hop_by_hop_headers(src);
        let s = String::from_utf8_lossy(&out);
        let lower = s.to_ascii_lowercase();
        assert!(
            !lower.contains("proxy-authorization"),
            "代理凭据必须被剥: {s}"
        );
        assert!(
            !lower.contains("proxy-connection"),
            "Proxy-Connection 必须被剥: {s}"
        );
        assert!(
            !s.contains("X-Hop-Secret: s3cret"),
            "Connection: 里点名的头必须被剥: {s}"
        );
        assert!(
            s.contains("Connection: keep-alive, X-Hop-Secret"),
            "Connection 头本身应保留: {s}"
        );
        assert!(s.contains("Host: example.com"), "Host 应保留: {s}");
        assert!(
            s.contains("Authorization: Basic dXNlcjpwYXNz"),
            "源站 Authorization 应保留: {s}"
        );
        assert!(
            s.contains("User-Agent: test-agent"),
            "User-Agent 应保留: {s}"
        );
        assert!(s.ends_with("\r\n\r\n"), "头块应以 \\r\\n\\r\\n 收尾: {s:?}");
    }

    /// 模拟 handle_client 的改写装配 (与生产同样的切分): 请求行 + 剥过的头块 + body_extra。
    fn rewrite(header_buf: &[u8], request_line: &[u8]) -> Vec<u8> {
        let hdr_end = header_buf
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("缺头定界")
            + 4;
        let fl_end = header_buf
            .windows(2)
            .position(|w| w == b"\r\n")
            .expect("缺请求行结束")
            + 2;
        let mut out = request_line.to_vec();
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(&strip_hop_by_hop_headers(&header_buf[fl_end..hdr_end]));
        out.extend_from_slice(&header_buf[hdr_end..]);
        out
    }

    const BODY_EXTRA: [u8; 3] = [0xff, 0x00, 0xfe];

    #[test]
    fn absolute_uri_rewrite_drops_proxy_auth_and_keeps_binary_body() {
        // 绝对 URI 请求行 (GET http://...) → 生产会改写成 origin-form `GET /path`。
        let mut header_buf = b"GET http://example.com/path HTTP/1.1\r\n\
                              Host: example.com\r\n\
                              Proxy-Authorization: Basic dTpw\r\n\
                              \r\n"
            .to_vec();
        header_buf.extend_from_slice(&BODY_EXTRA);
        let out = rewrite(&header_buf, b"GET /path HTTP/1.1");
        assert!(
            out.starts_with(b"GET /path HTTP/1.1\r\n"),
            "请求行应改写为 origin-form: {:?}",
            out
        );
        let lower = String::from_utf8_lossy(&out).to_ascii_lowercase();
        assert!(
            !lower.contains("proxy-authorization"),
            "绝对 URI 形式也要剥代理凭据"
        );
        assert!(
            out.ends_with(&BODY_EXTRA),
            "二进制 body_extra 必须逐字节原样保留: {:?}",
            out
        );
    }

    #[test]
    fn relative_uri_rewrite_drops_proxy_auth_and_keeps_binary_body() {
        // 相对 URI 请求行 (GET /path) → 生产原样保留请求行, 只剥头块。
        let mut header_buf = b"GET /path HTTP/1.1\r\n\
                              Host: example.com\r\n\
                              proxy-authorization: Basic dTpw\r\n\
                              \r\n"
            .to_vec();
        header_buf.extend_from_slice(&BODY_EXTRA);
        let out = rewrite(&header_buf, b"GET /path HTTP/1.1");
        assert!(
            out.starts_with(b"GET /path HTTP/1.1\r\n"),
            "相对 URI 请求行应原样保留"
        );
        let lower = String::from_utf8_lossy(&out).to_ascii_lowercase();
        assert!(
            !lower.contains("proxy-authorization"),
            "相对 URI 形式也要剥代理凭据 (小写头名)"
        );
        assert!(
            out.ends_with(&BODY_EXTRA),
            "二进制 body_extra 必须逐字节原样保留: {:?}",
            out
        );
    }
}

#[cfg(test)]
mod read_header_tests {
    use super::{read_http_header_block, MIXED_HANDSHAKE_TIMEOUT};
    use std::time::Duration;
    use tokio::io::AsyncWriteExt;
    use tokio::net::{TcpListener, TcpStream};

    /// 起一对真实 TCP: 返回 (服务端 stream, 客户端 stream)。
    async fn pair() -> (TcpStream, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let cli = tokio::spawn(async move { TcpStream::connect(addr).await.unwrap() });
        let (srv, _) = l.accept().await.unwrap();
        (srv, cli.await.unwrap())
    }

    /// slowloris: 只发部分头 (无 `\r\n\r\n`) 后静默 → 读必须撞超时, 不能永远挂住。
    #[tokio::test]
    async fn slowloris_partial_headers_times_out() {
        let (mut srv, mut cli) = pair().await;
        cli.write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\n")
            .await
            .unwrap();

        let res =
            tokio::time::timeout(Duration::from_millis(50), read_http_header_block(&mut srv)).await;
        assert!(res.is_err(), "slowloris 对端 (部分头、无定界) 应撞读超时");
    }

    /// 正常路径: 头块 + 同包多读的 body 字节完整返回 (`\r\n\r\n` 为界)。
    #[tokio::test]
    async fn complete_headers_returned_with_trailing_bytes() {
        let (mut srv, mut cli) = pair().await;
        cli.write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\nbody-extra")
            .await
            .unwrap();

        let block =
            tokio::time::timeout(Duration::from_millis(200), read_http_header_block(&mut srv))
                .await
                .expect("不应超时")
                .expect("应返回头块");
        let hdr_end = block.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        assert_eq!(
            &block[hdr_end..],
            b"body-extra",
            "同包多读的 body 字节应保留"
        );
    }

    #[test]
    fn mixed_handshake_timeout_is_15s() {
        assert_eq!(MIXED_HANDSHAKE_TIMEOUT, Duration::from_secs(15));
    }
}
