//! `mirage://` 节点 URI 的解析。
//!
//! 格式与 `install.sh` 的 `build_node_uri` / `parse_node_uri` 严格对齐:
//! ```text
//! mirage://<url编码密码>@<host>:<port>?sni=<url编码SNI>
//! ```
//! 四项 (密码 / host / port / sni) 缺一不可 —— 少任何一个都组不出可用的 mirage 出站。

use anyhow::{anyhow, Result};

#[derive(Clone, PartialEq)]
pub struct NodeUri {
    pub password: String,
    pub host: String,
    pub port: u16,
    pub sni: String,
    pub pfs: Option<bool>,
}

/// 手动 Debug: password 一律脱敏 (与 config.rs::InboundAuth / MirageUser 同风格),
/// 防止明文密码经 `{:?}` 泄进日志 / panic 消息。
impl std::fmt::Debug for NodeUri {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeUri")
            .field("password", &"[REDACTED]")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("sni", &self.sni)
            .finish()
    }
}

/// 百分号解码。`+` **不**当空格 —— 这是 URI 的 query 部分而非
/// `application/x-www-form-urlencoded` 表单, 密码里的 `+` 是字面量, 转义会改掉密码。
fn percent_decode(s: &str) -> Result<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            if i + 2 >= b.len() {
                return Err(anyhow!("incomplete percent-encoding: ...{}", &s[i..]));
            }
            let hex = std::str::from_utf8(&b[i + 1..i + 3])?;
            let v = u8::from_str_radix(hex, 16)
                .map_err(|_| anyhow!("invalid percent-encoding: %{}", hex))?;
            out.push(v);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    Ok(String::from_utf8(out)?)
}

impl NodeUri {
    pub fn parse(uri: &str) -> Result<Self> {
        let uri = uri.trim();
        let rest = uri
            .strip_prefix("mirage://")
            .ok_or_else(|| anyhow!("node URI does not start with mirage://"))?;

        // 密码里可能含 '@' 的转义形式, 但未转义的 '@' 只应有分隔符那一个。
        // 用 rsplit_once 以最后一个 '@' 为界, 容忍密码中出现字面 '@'。
        let (pwd_enc, hostport_query) = rest
            .rsplit_once('@')
            .ok_or_else(|| anyhow!("missing '@' separator (format: mirage://password@host:port?sni=...)"))?;
        let hostport_query = hostport_query
            .split_once('#')
            .map_or(hostport_query, |(before, _)| before);

        let (hostport, query) = match hostport_query.split_once('?') {
            Some((hp, q)) => (hp, q),
            None => (hostport_query, ""),
        };

        // IPv6 字面量用方括号 `[2606::1]:443` (裸 v6 的 ':' 会与端口分隔符歧义)。
        // 括号形式: 取 `]:` 之后为端口, 括号内为 host (剥括号)。否则按最后一个 ':' 分。
        let (host, port_str) = if let Some(rest6) = hostport.strip_prefix('[') {
            let (h, p) = rest6
                .split_once("]:")
                .ok_or_else(|| anyhow!("IPv6 literal format should be [addr]:port"))?;
            (h, p)
        } else {
            hostport
                .rsplit_once(':')
                .ok_or_else(|| anyhow!("missing port (format: host:port)"))?
        };
        let port_str = port_str.trim_end_matches('/');
        let port: u16 = port_str
            .parse()
            .map_err(|_| anyhow!("invalid port: `{port_str}`"))?;
        if port == 0 {
            return Err(anyhow!("port cannot be 0"));
        }

        let mut sni = String::new();
        let mut pfs = None;
        for pair in query.split('&').filter(|p| !p.is_empty()) {
            if let Some((k, v)) = pair.split_once('=') {
                if k == "sni" {
                    sni = percent_decode(v)?;
                } else if k.eq_ignore_ascii_case("pfs") {
                    match v.trim().to_ascii_lowercase().as_str() {
                        "1" | "true" | "yes" | "on" => pfs = Some(true),
                        "0" | "false" | "no" | "off" => pfs = Some(false),
                        _ => {}
                    }
                }
            }
        }

        let password = percent_decode(pwd_enc)?;
        if password.is_empty() {
            return Err(anyhow!("password is empty"));
        }
        if host.is_empty() {
            return Err(anyhow!("host is empty"));
        }
        if sni.is_empty() {
            return Err(anyhow!("missing sni parameter (camouflage domain, must match server)"));
        }

        Ok(NodeUri { password, host: host.to_string(), port, sni, pfs })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_basic() {
        let n = NodeUri::parse("mirage://pass123@1.2.3.4:443?sni=www.apple.com").unwrap();
        assert_eq!(n.password, "pass123");
        assert_eq!(n.host, "1.2.3.4");
        assert_eq!(n.port, 443);
        assert_eq!(n.sni, "www.apple.com");
    }

    #[test]
    fn parses_bracketed_ipv6_host() {
        let n = NodeUri::parse("mirage://pw@[2001:db8::1]:443?sni=www.apple.com").unwrap();
        assert_eq!(n.host, "2001:db8::1", "括号剥离, host 不带 []");
        assert_eq!(n.port, 443);
        // 拼回可用 socket 串 (join_host_port 会重新加括号)
        assert!(
            crate::net_util::join_host_port(&n.host, n.port).parse::<std::net::SocketAddr>().is_ok()
        );
    }

    #[test]
    fn percent_decodes_password_and_sni() {
        // "p@ss:w/rd" 的百分号编码
        let n = NodeUri::parse("mirage://p%40ss%3Aw%2Frd@h.example:8443?sni=a%2Db.com").unwrap();
        assert_eq!(n.password, "p@ss:w/rd");
        assert_eq!(n.sni, "a-b.com");
    }

    #[test]
    fn plus_is_literal_not_space() {
        // 密码里的 '+' 必须原样保留, 若当成空格会改掉密码导致认证失败
        let n = NodeUri::parse("mirage://a+b@h:1?sni=x.com").unwrap();
        assert_eq!(n.password, "a+b");
    }

    #[test]
    fn domain_host_ok() {
        let n = NodeUri::parse("mirage://p@vps.example.com:9443?sni=x.com").unwrap();
        assert_eq!(n.host, "vps.example.com");
        assert_eq!(n.port, 9443);
    }

    #[test]
    fn rejects_malformed() {
        for bad in [
            "http://p@h:1?sni=x",              // 协议不对
            "mirage://noatsign",               // 无 @
            "mirage://p@hostonly?sni=x",       // 无端口
            "mirage://p@h:notaport?sni=x",     // 端口非数字
            "mirage://p@h:0?sni=x",            // 端口 0
            "mirage://@h:1?sni=x",             // 空密码
            "mirage://p@h:1",                  // 缺 sni
            "mirage://p@h:1?sni=",             // 空 sni
        ] {
            assert!(NodeUri::parse(bad).is_err(), "应拒绝: {bad}");
        }
    }

    #[test]
    fn rejects_bad_percent_escape() {
        assert!(NodeUri::parse("mirage://p%ZZ@h:1?sni=x.com").is_err());
        assert!(NodeUri::parse("mirage://p%4@h:1?sni=x.com").is_err());
    }

    #[test]
    fn tolerates_extra_query_params() {
        // 未来新增参数不应让旧解析器炸掉
        let n = NodeUri::parse("mirage://p@h:1?sni=x.com&future=1").unwrap();
        assert_eq!(n.sni, "x.com");
        assert_eq!(n.pfs, None);
    }

    #[test]
    fn parses_pfs_query_param_and_strips_fragment() {
        for v in ["1", "true", "TRUE", "yes", "on"] {
            let uri = format!("mirage://p@203.0.113.1:443?sni=example.com&pfs={v}");
            let n = NodeUri::parse(&uri).unwrap();
            assert_eq!(n.pfs, Some(true), "pfs={v} 应解析为 Some(true)");
        }
        for v in ["0", "false", "FALSE", "no", "off"] {
            let uri = format!("mirage://p@203.0.113.1:443?sni=example.com&pfs={v}");
            let n = NodeUri::parse(&uri).unwrap();
            assert_eq!(n.pfs, Some(false), "pfs={v} 应解析为 Some(false)");
        }
        let n = NodeUri::parse("mirage://p@203.0.113.1:443?sni=example.com&PFS=1#MyNode").unwrap();
        assert_eq!(n.sni, "example.com");
        assert_eq!(n.pfs, Some(true));
        let n_plain = NodeUri::parse("mirage://p@203.0.113.1:443?sni=example.com#Tag").unwrap();
        assert_eq!(n_plain.sni, "example.com");
        assert_eq!(n_plain.pfs, None);
    }

    #[test]
    fn debug_redacts_password() {
        let n = NodeUri::parse("mirage://s3cr3t-pw@h.example:443?sni=www.apple.com").unwrap();
        let dbg = format!("{:?}", n);
        assert!(dbg.contains("[REDACTED]"), "password 应脱敏: {dbg}");
        assert!(!dbg.contains("s3cr3t-pw"), "Debug 不得泄漏明文密码: {dbg}");
        // 非敏感字段仍可见 (便于排障)
        assert!(dbg.contains("h.example") && dbg.contains("443") && dbg.contains("www.apple.com"));
    }
}
