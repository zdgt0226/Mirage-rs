//! 纯边界检查的 TLS 解析原语 (P1-4 统一入口)。
//!
//! 本模块全部解析使用 `checked_add` + 切片 `.get()` 并返回 `Option`, 零裸下标
//! panic 风险 —— 任何截断 / 畸形 / 越界嵌套长度输入都安全返回 `None` (或停止
//! 遍历)。替代此前散落在 `handshake_cache` / `tls_raw` /
//! `proxy::mirage_server::handshake` 的手写偏移解析, 线协议语义与原版逐字节等价。

/// 读取游标: 所有读取经 `checked_add` + `.get()` 推进, 越界一律返回 `None`, 绝不 panic。
/// 不变量: `pos <= buf.len()` 恒成立 (只经 [`Cursor::read_bytes`] 推进)。
#[derive(Debug)]
pub struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    /// 新建指向 `buf` 起点的游标。
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// 当前读取偏移 (相对原始缓冲的绝对偏移)。
    pub fn offset(&self) -> usize {
        self.pos
    }

    /// 剩余未读字节数。
    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    /// 读 1 字节。
    pub fn read_u8(&mut self) -> Option<u8> {
        let b = *self.buf.get(self.pos)?;
        self.pos = self.pos.checked_add(1)?;
        Some(b)
    }

    /// 读大端 u16。
    pub fn read_u16(&mut self) -> Option<u16> {
        let b = self.buf.get(self.pos..self.pos.checked_add(2)?)?;
        self.pos = self.pos.checked_add(2)?;
        Some(u16::from_be_bytes([b[0], b[1]]))
    }

    /// 读大端 u24 (24-bit 长度字段), 以 u32 返回。
    pub fn read_u24(&mut self) -> Option<u32> {
        let b = self.buf.get(self.pos..self.pos.checked_add(3)?)?;
        self.pos = self.pos.checked_add(3)?;
        Some(u32::from_be_bytes([0, b[0], b[1], b[2]]))
    }

    /// 读 `n` 字节, 返回借用 `buf` 的切片并推进游标。
    pub fn read_bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let s = self.buf.get(self.pos..end)?;
        self.pos = end;
        Some(s)
    }

    /// 读 `n` 字节并拷贝为 `Vec`。
    pub fn read_vec_u8(&mut self, n: usize) -> Option<Vec<u8>> {
        Some(self.read_bytes(n)?.to_vec())
    }

    /// 读 `n` 个大端 u16 元素 (共 `2n` 字节)。
    pub fn read_vec_u16(&mut self, n: usize) -> Option<Vec<u16>> {
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            out.push(self.read_u16()?);
        }
        Some(out)
    }

    /// 跳过 `n` 字节。
    pub fn skip(&mut self, n: usize) -> Option<()> {
        self.read_bytes(n)?;
        Some(())
    }
}

/// 一条 TLS 明文记录 (5B 头 + 体)。`offset`/`body_offset` 为相对原始缓冲的绝对偏移。
#[derive(Debug)]
pub struct TlsRecord<'a> {
    /// 记录内容类型 (0x16 Handshake / 0x14 CCS / 0x17 ApplicationData / 0x15 Alert)。
    pub content_type: u8,
    /// 记录层协议版本 (2 字节)。
    pub version: [u8; 2],
    /// 记录头绝对偏移。
    pub offset: usize,
    /// 记录体绝对偏移。
    pub body_offset: usize,
    /// 记录体。
    pub body: &'a [u8],
}

/// 解析 `offset` 起的记录, 返回 (记录, 下一记录偏移)。头不完整或声称的体长
/// 越界 (截断帧) 返回 `None`。
pub fn parse_record_at(buf: &[u8], offset: usize) -> Option<(TlsRecord<'_>, usize)> {
    let mut cur = Cursor::new(buf);
    cur.skip(offset)?;
    let content_type = cur.read_u8()?;
    let v0 = cur.read_u8()?;
    let v1 = cur.read_u8()?;
    let body_len = cur.read_u16()? as usize;
    let body_offset = cur.offset();
    let body = cur.read_bytes(body_len)?;
    let next = body_offset.checked_add(body.len())?;
    Some((
        TlsRecord {
            content_type,
            version: [v0, v1],
            offset,
            body_offset,
            body,
        },
        next,
    ))
}

/// 从 `start` 起遍历记录链, 对每条完整记录调 `f`; 遇截断帧即停。返回消费到的
/// 最终偏移: `== buf.len()` 表示恰好完整消费无残字节。
pub fn walk_records<'a>(buf: &'a [u8], start: usize, mut f: impl FnMut(TlsRecord<'a>)) -> usize {
    let mut pos = start;
    while let Some((rec, next)) = parse_record_at(buf, pos) {
        f(rec);
        pos = next;
    }
    pos
}

/// 一个 TLS 扩展。各偏移均为相对原始缓冲的绝对偏移。
#[derive(Debug)]
pub struct TlsExtension<'a> {
    /// 扩展类型。
    pub ext_type: u16,
    /// 扩展头 (type + length) 绝对偏移。
    pub offset: usize,
    /// 扩展数据绝对偏移。
    pub data_offset: usize,
    /// 扩展数据。
    pub data: &'a [u8],
}

/// 遍历 `[ext_start, ext_end)` 内的扩展链, 对每个完整扩展调 `f`。校验
/// `ext_start <= ext_end <= buf.len()`; 任一扩展头或数据越界 (含尾部不足 4B、
/// 无法恰好走到 `ext_end`) 返回 `false`, 恰好走到 `ext_end` 返回 `true`。
pub fn walk_extensions<'a>(
    buf: &'a [u8],
    ext_start: usize,
    ext_end: usize,
    mut f: impl FnMut(TlsExtension<'a>),
) -> bool {
    if ext_start > ext_end || ext_end > buf.len() {
        return false;
    }
    let mut pos = ext_start;
    while pos < ext_end {
        let Some(hdr_end) = pos.checked_add(4) else {
            return false;
        };
        if hdr_end > ext_end {
            return false; // 尾部不足 4B, 无法恰好走到 ext_end
        }
        let Some(hdr) = buf.get(pos..hdr_end) else {
            return false;
        };
        let ext_type = u16::from_be_bytes([hdr[0], hdr[1]]);
        let data_len = u16::from_be_bytes([hdr[2], hdr[3]]) as usize;
        let Some(data_end) = hdr_end.checked_add(data_len) else {
            return false;
        };
        if data_end > ext_end {
            return false; // 扩展数据越界
        }
        f(TlsExtension {
            ext_type,
            offset: pos,
            data_offset: hdr_end,
            data: &buf[hdr_end..data_end],
        });
        pos = data_end;
    }
    true
}

/// ClientHello 解析视图 (各偏移均为相对原始缓冲的绝对偏移)。
#[derive(Debug)]
pub struct ClientHelloView<'a> {
    /// 记录体长度 (record 头 5B 内的长度字段)。
    pub record_len: usize,
    /// Handshake 消息结束偏移 (9 + hs_len)。
    pub hs_end: usize,
    /// client_random (32 字节)。
    pub random: [u8; 32],
    /// legacy_session_id。
    pub session_id: &'a [u8],
    /// cipher_suites 列表字节 (不含 2B 长度前缀)。
    pub cipher_suites: &'a [u8],
    /// cipher_suites 首字节绝对偏移。
    pub cipher_suites_offset: usize,
    /// extensions 总长字段绝对偏移; CH 内无该字段空间 (TLS 1.2 / 最小 CH) 时 `None`。
    pub extensions_len_offset: Option<usize>,
    /// 扩展区起点 (`extensions_len_offset` 为 `None` 时与 `extensions_end` 相等)。
    pub extensions_start: usize,
    /// 扩展区终点 (`<= hs_end`)。
    pub extensions_end: usize,
}

/// 解析 ClientHello (0x16 记录 + HandshakeType 0x01): 校验 record/hs 边界与
/// version(2)+random(32)+session_id+cipher_suites+compression; extensions 可选 ——
/// 无扩展长度字段空间时 `extensions_len_offset = None` 且
/// `extensions_start == extensions_end`, 有时严格校验 `ext_end <= hs_end`。
/// 任何截断/越界返回 `None`, 绝不 panic。
pub fn parse_client_hello(buf: &[u8]) -> Option<ClientHelloView<'_>> {
    let mut cur = Cursor::new(buf);
    if cur.read_u8()? != 0x16 {
        return None;
    }
    cur.skip(2)?; // record version
    let record_len = cur.read_u16()? as usize;
    let record_end = 5usize.checked_add(record_len)?;
    if record_end > buf.len() || record_end < 9 {
        return None;
    }
    if cur.read_u8()? != 0x01 {
        return None;
    }
    let hs_len = cur.read_u24()? as usize;
    let hs_end = 9usize.checked_add(hs_len)?;
    if hs_end > record_end || hs_end < 44 {
        return None;
    }
    cur.skip(2)?; // ClientHello legacy_version (TLS 1.2 占位)
    let random: [u8; 32] = cur.read_bytes(32)?.try_into().ok()?;
    let sid_len = cur.read_u8()? as usize;
    let session_id = cur.read_bytes(sid_len)?;
    let cl = cur.read_u16()? as usize;
    let cipher_suites_offset = cur.offset();
    let cipher_suites = cur.read_bytes(cl)?;
    let comp_len = cur.read_u8()? as usize;
    cur.skip(comp_len)?; // compression_methods 列表
    if cur.offset() > hs_end {
        return None; // compression_methods 越出 handshake 边界
    }
    let ext_len_off = cur.offset();
    let (extensions_len_offset, extensions_start, extensions_end) =
        if ext_len_off.checked_add(2)? <= hs_end {
            let ext_len = cur.read_u16()? as usize;
            let start = cur.offset();
            let end = start.checked_add(ext_len)?;
            if end > hs_end {
                return None;
            }
            (Some(ext_len_off), start, end)
        } else {
            (None, ext_len_off, ext_len_off)
        };
    Some(ClientHelloView {
        record_len,
        hs_end,
        random,
        session_id,
        cipher_suites,
        cipher_suites_offset,
        extensions_len_offset,
        extensions_start,
        extensions_end,
    })
}

/// 只提取 ClientHello 的 `(random, session_id)`: 仅校验 0x16 记录 + 0x01
/// ClientHello + 合法 random 与 session_id, **不**解析 record/hs 长度边界与
/// extensions —— 认证路径不得因真实浏览器扩展里的细微差异拒绝认证。
pub fn parse_client_hello_header(buf: &[u8]) -> Option<([u8; 32], &[u8])> {
    let mut cur = Cursor::new(buf);
    if cur.read_u8()? != 0x16 {
        return None;
    }
    cur.skip(4)?; // record version(2) + record length(2)
    if cur.read_u8()? != 0x01 {
        return None;
    }
    cur.skip(5)?; // handshake length(3) + CH legacy_version(2)
    let random: [u8; 32] = cur.read_bytes(32)?.try_into().ok()?;
    let sid_len = cur.read_u8()? as usize;
    let session_id = cur.read_bytes(sid_len)?;
    Some((random, session_id))
}

/// ServerHello 解析视图 (各偏移均为相对原始缓冲的绝对偏移)。
#[derive(Debug)]
pub struct ServerHelloView<'a> {
    /// 记录体长度 (record 头 5B 内的长度字段)。
    pub record_len: usize,
    /// Handshake 消息结束偏移 (9 + hs_len)。
    pub hs_end: usize,
    /// server_random (32 字节)。
    pub random: [u8; 32],
    /// legacy_session_id。
    pub session_id: &'a [u8],
    /// 协商的 cipher suite。
    pub cipher_suite: u16,
    /// 扩展区起点 (无扩展长度字段空间时与 `extensions_end` 相等)。
    pub extensions_start: usize,
    /// 扩展区终点 (`<= hs_end`)。
    pub extensions_end: usize,
}

/// 解析 ServerHello (0x16 记录 + HandshakeType 0x02): 校验 record/hs 边界与
/// version(2)+random(32)+session_id+cipher_suite(2)+compression(1); extensions
/// 可选 —— 无扩展长度字段空间时 `extensions_start == extensions_end`, 有时严格
/// 校验 `ext_end <= hs_end`。任何截断/越界返回 `None`, 绝不 panic。
pub fn parse_server_hello(flight: &[u8]) -> Option<ServerHelloView<'_>> {
    let mut cur = Cursor::new(flight);
    if cur.read_u8()? != 0x16 {
        return None;
    }
    cur.skip(2)?; // record version
    let record_len = cur.read_u16()? as usize;
    let record_end = 5usize.checked_add(record_len)?;
    if record_end > flight.len() || record_end < 9 {
        return None;
    }
    if cur.read_u8()? != 0x02 {
        return None;
    }
    let hs_len = cur.read_u24()? as usize;
    let hs_end = 9usize.checked_add(hs_len)?;
    if hs_end > record_end || hs_end < 44 {
        return None;
    }
    cur.skip(2)?; // ServerHello legacy_version
    let random: [u8; 32] = cur.read_bytes(32)?.try_into().ok()?;
    let sid_len = cur.read_u8()? as usize;
    let session_id = cur.read_bytes(sid_len)?;
    let cipher_suite = cur.read_u16()?;
    cur.skip(1)?; // compression_method (ServerHello 为单字节, 非列表)
    if cur.offset() > hs_end {
        return None;
    }
    let ext_len_off = cur.offset();
    let (extensions_start, extensions_end) = if ext_len_off.checked_add(2)? <= hs_end {
        let ext_len = cur.read_u16()? as usize;
        let start = cur.offset();
        let end = start.checked_add(ext_len)?;
        if end > hs_end {
            return None;
        }
        (start, end)
    } else {
        (ext_len_off, ext_len_off)
    };
    Some(ServerHelloView {
        record_len,
        hs_end,
        random,
        session_id,
        cipher_suite,
        extensions_start,
        extensions_end,
    })
}

/// 解析 ClientHello key_share (0x0033) 扩展数据:
/// `client_shares_len(2) + KeyShareEntry{group(2), key_exchange_len(2), key}*`。
/// 严格校验长度: 列表须恰好填满扩展数据, 每条目须完整 (尾部残字节即拒绝)。
pub fn parse_client_key_share_groups(ext_data: &[u8]) -> Option<Vec<u16>> {
    let mut cur = Cursor::new(ext_data);
    let list_len = cur.read_u16()? as usize;
    let list_end = 2usize.checked_add(list_len)?;
    if list_end != ext_data.len() {
        return None;
    }
    let mut groups = Vec::new();
    while cur.offset() < list_end {
        let group = cur.read_u16()?;
        let klen = cur.read_u16()? as usize;
        cur.read_bytes(klen)?;
        groups.push(group);
    }
    Some(groups)
}

/// 解析 ServerHello key_share (0x0033) 扩展数据: `group(2) +
/// key_exchange_len(2) + key_exchange`; key 须恰好填满扩展数据。`data_offset`
/// 为 `ext_data` 在原始缓冲中的绝对偏移。返回 `(group, key_len, key 绝对起始偏移)`。
pub fn parse_server_key_share(ext_data: &[u8], data_offset: usize) -> Option<(u16, usize, usize)> {
    let mut cur = Cursor::new(ext_data);
    let group = cur.read_u16()?;
    let klen = cur.read_u16()? as usize;
    let key = cur.read_bytes(klen)?;
    let key_start = data_offset.checked_add(4)?;
    let expected_end = data_offset.checked_add(ext_data.len())?;
    if key_start.checked_add(key.len())? != expected_end {
        return None; // key 未恰好填满扩展数据 (原语义: key_end != data_end → 拒绝)
    }
    Some((group, klen, key_start))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::tls_raw::{build_chromium, build_firefox, build_okhttp};

    // ── 测试资产 ────────────────────────────────────────────────────────────

    /// 三个真实 profile 的 ClientHello (固定 sid/random, 便于断言提取精度)。
    fn real_client_hellos() -> [Vec<u8>; 3] {
        let sid = [0x5Au8; 32];
        let rnd = [0xA5u8; 32];
        [
            build_chromium(b"www.example.com", &sid, &rnd),
            build_firefox(b"www.example.com", &sid, &rnd),
            build_okhttp(b"www.example.com", &sid, &rnd),
        ]
    }

    /// 手构造一条合法 ServerHello flight (0x16 记录 + 0x02 ServerHello +
    /// key_share(0x0033) 扩展), key_share 内容 = `key`。
    fn build_server_hello(group: u16, key: &[u8]) -> Vec<u8> {
        let sid = [0x3Cu8; 32];
        let mut hs_body = Vec::new();
        hs_body.extend_from_slice(&[0x03, 0x03]); // legacy_version
        hs_body.extend_from_slice(&[0x11; 32]); // server_random
        hs_body.push(sid.len() as u8);
        hs_body.extend_from_slice(&sid);
        hs_body.extend_from_slice(&[0x13, 0x01]); // cipher_suite
        hs_body.push(0x00); // compression_method
        let mut exts = Vec::new();
        exts.extend_from_slice(&[0x00, 0x33]);
        exts.extend_from_slice(&((4 + key.len()) as u16).to_be_bytes());
        exts.extend_from_slice(&group.to_be_bytes());
        exts.extend_from_slice(&(key.len() as u16).to_be_bytes());
        exts.extend_from_slice(key);
        hs_body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        hs_body.extend_from_slice(&exts);

        let mut flight = Vec::new();
        flight.extend_from_slice(&[0x16, 0x03, 0x03]);
        flight.extend_from_slice(&((4 + hs_body.len()) as u16).to_be_bytes());
        flight.push(0x02);
        flight.extend_from_slice(&(hs_body.len() as u32).to_be_bytes()[1..4]);
        flight.extend_from_slice(&hs_body);
        flight
    }

    /// 对 `buf` 跑一遍全部解析原语 (含各种游标操作), 断言零 panic。
    fn exercise_all(buf: &[u8]) {
        let _ = parse_client_hello(buf);
        let _ = parse_client_hello_header(buf);
        let _ = parse_server_hello(buf);
        let _ = parse_client_key_share_groups(buf);
        let _ = parse_server_key_share(buf, 0);
        let _ = parse_server_key_share(buf, buf.len());
        for off in [
            0,
            1,
            3,
            5,
            7,
            buf.len() / 2,
            buf.len().saturating_sub(5),
            buf.len(),
        ] {
            let _ = parse_record_at(buf, off);
        }
        let _ = walk_records(buf, 0, |_| {});
        let _ = walk_records(buf, 1, |_| {});
        let _ = walk_records(buf, buf.len(), |_| {});
        for (s, e) in [
            (0, buf.len()),
            (5, buf.len()),
            (buf.len(), buf.len()),
            (0, buf.len() / 2),
            (buf.len() / 2, buf.len()),
        ] {
            let _ = walk_extensions(buf, s, e, |_| {});
            let _ = walk_extensions(buf, e, s, |_| {}); // ext_start > ext_end 防御路径
        }
        // Cursor: 各宽度读到 exhaustion —— 不 panic 且消耗量与缓冲长自洽。
        let mut cur = Cursor::new(buf);
        let mut n8 = 0usize;
        while cur.read_u8().is_some() {
            n8 += 1;
        }
        assert_eq!(n8, buf.len());
        let mut cur = Cursor::new(buf);
        let mut n16 = 0usize;
        while cur.read_u16().is_some() {
            n16 += 1;
        }
        assert_eq!(n16, buf.len() / 2);
        let mut cur = Cursor::new(buf);
        let mut n24 = 0usize;
        while cur.read_u24().is_some() {
            n24 += 1;
        }
        assert_eq!(n24, buf.len() / 3);
        let mut cur = Cursor::new(buf);
        let mut n7 = 0usize;
        while cur.read_bytes(7).is_some() {
            n7 += 1;
        }
        assert_eq!(n7, buf.len() / 7);
        let mut cur = Cursor::new(buf);
        let mut n3 = 0usize;
        while cur.read_vec_u8(3).is_some() {
            n3 += 1;
        }
        assert_eq!(n3, buf.len() / 3);
        let mut cur = Cursor::new(buf);
        let mut n4 = 0usize;
        while cur.read_vec_u16(4).is_some() {
            n4 += 1;
        }
        assert_eq!(n4, buf.len() / 8); // 每次消耗 4 个 u16 = 8 字节
        let mut cur = Cursor::new(buf);
        let mut n5 = 0usize;
        while cur.skip(5).is_some() {
            n5 += 1;
        }
        assert_eq!(n5, buf.len() / 5);
        let fresh = Cursor::new(buf);
        assert_eq!(fresh.offset(), 0);
        assert_eq!(fresh.remaining(), buf.len());
    }

    // ── 真实 ClientHello 解析 ───────────────────────────────────────────────

    #[test]
    fn parse_real_client_hellos_extracts_fields() {
        for ch in real_client_hellos() {
            let view = parse_client_hello(&ch).expect("真实 CH 必须可解析");
            // record/hs 边界自洽 (单记录 CH: 恰好覆盖整个缓冲)
            assert_eq!(view.record_len + 5, ch.len());
            assert_eq!(view.hs_end, ch.len());
            // random / session_id 精确
            assert_eq!(&ch[11..43], &view.random[..]);
            assert_eq!(view.session_id.len(), 32);
            assert_eq!(view.session_id, &ch[44..76]);
            // cipher_suites 偏移与内容精确
            assert_eq!(view.cipher_suites_offset, 76 + 2);
            let cl = u16::from_be_bytes([ch[76], ch[77]]) as usize;
            assert_eq!(view.cipher_suites.len(), cl);
            assert_eq!(view.cipher_suites, &ch[78..78 + cl]);
            // extensions 区恰好走到 hs_end
            assert!(view.extensions_len_offset.is_some());
            assert_eq!(view.extensions_end, view.hs_end);

            // 轻量 header 解析与完整解析一致
            let (rnd_h, sid_h) = parse_client_hello_header(&ch).expect("CH header");
            assert_eq!(&rnd_h[..], &view.random[..]);
            assert_eq!(sid_h, view.session_id);

            // SNI (0x0000) 与 key_share (0x0033) 均精确提取
            let mut saw_sni = false;
            let mut saw_ks = false;
            let mut ks_groups = Vec::new();
            let ok = walk_extensions(&ch, view.extensions_start, view.extensions_end, |ext| {
                match ext.ext_type {
                    0x0000 => {
                        saw_sni = true;
                        // data: server_name_list(2) + name_type(1) + host_len(2) + host
                        assert!(ext.data.len() >= 5);
                        assert_eq!(ext.data[0], 0, "name_type = host_name");
                        let host_len = u16::from_be_bytes([ext.data[3], ext.data[4]]) as usize;
                        assert_eq!(ext.data.len(), 5 + host_len);
                        assert_eq!(&ext.data[5..], b"www.example.com");
                    }
                    0x0033 => {
                        saw_ks = true;
                        ks_groups = parse_client_key_share_groups(ext.data).expect("key_share 曲线列表");
                    }
                    _ => {}
                }
            });
            assert!(ok, "扩展链必须恰好走到 ext_end");
            assert!(saw_sni, "必须含 SNI 扩展");
            assert!(saw_ks, "必须含 key_share 扩展");
            assert!(!ks_groups.is_empty(), "key_share 至少一个曲线");
        }
    }

    // ── 合法 ServerHello 解析 ───────────────────────────────────────────────

    #[test]
    fn parse_server_hello_key_share_offsets() {
        // X25519 (32B) / P-256 (65B) / X25519MLKEM768 (1120B = ML-KEM-768 ct 1088 + X25519 32)
        for (group, klen) in [(0x001du16, 32usize), (0x0017, 65), (0x11ec, 1088 + 32)] {
            let mut key = vec![0u8; klen];
            key[0] = 0x42;
            let flight = build_server_hello(group, &key);

            let sh = parse_server_hello(&flight).expect("SH 必须可解析");
            assert_eq!(sh.record_len + 5, flight.len());
            assert_eq!(sh.hs_end, flight.len());
            assert_eq!(sh.random, [0x11; 32]);
            assert_eq!(sh.session_id.len(), 32);
            assert_eq!(sh.session_id, &[0x3C; 32]);
            assert_eq!(sh.cipher_suite, 0x1301);

            // key_share: group / klen / 绝对偏移精确, 内容与构造一致
            let mut found = None;
            let ok = walk_extensions(&flight, sh.extensions_start, sh.extensions_end, |ext| {
                if ext.ext_type == 0x0033 {
                    found = parse_server_key_share(ext.data, ext.data_offset);
                }
            });
            assert!(ok);
            let (g, k, key_start) = found.expect("key_share 扩展");
            assert_eq!(g, group);
            assert_eq!(k, klen);
            assert_eq!(&flight[key_start..key_start + klen], &key[..]);
        }
    }

    // ── 确定性对抗模糊 ─────────────────────────────────────────────────────

    /// 固定种子 splitmix64 —— 确定性对抗输入生成 (零外部依赖, 每次 CI 必跑)。
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }

    /// 真实 CH 与 SH 的每一个截断前缀 `0..=len` 过全部解析函数, 绝不 panic。
    #[test]
    fn truncation_prefixes_never_panic() {
        let shs = [
            build_server_hello(0x001d, &[0u8; 32]),
            build_server_hello(0x11ec, &vec![0u8; 1088 + 32]),
        ];
        let hellos = real_client_hellos();
        for base in hellos.iter().chain(shs.iter()) {
            for cut in 0..=base.len() {
                exercise_all(&base[..cut]);
            }
        }
    }

    /// 固定种子伪随机 2000+ 组畸形/位翻转/极端长度 (0xFFFF/0x0000/0xFFFFFF) 输入,
    /// 过全部解析函数, 绝不 panic。
    #[test]
    fn adversarial_inputs_never_panic() {
        let mut rng = Rng(0x00C0_FFEE_1234_5678);
        let shs = [
            build_server_hello(0x001d, &[0x01; 32]),
            build_server_hello(0x0017, &[0x02; 65]),
            build_server_hello(0x11ec, &vec![0x03; 1088 + 32]),
        ];
        let hellos = real_client_hellos();
        let bases: Vec<&[u8]> = hellos
            .iter()
            .map(Vec::as_slice)
            .chain(shs.iter().map(Vec::as_slice))
            .collect();

        let mut cases = 0usize;
        while cases < 2400 {
            let base = bases[rng.below(bases.len())];
            let mut buf = base.to_vec();
            match rng.below(4) {
                0 => {
                    // 截断到随机前缀
                    let cut = rng.below(buf.len() + 1);
                    buf.truncate(cut);
                }
                1 => {
                    // 1-3 个随机位翻转
                    for _ in 0..1 + rng.below(3) {
                        let i = rng.below(buf.len());
                        buf[i] ^= 1 << rng.below(8);
                    }
                }
                2 => {
                    // 随机窗口写 0xFFFF/0x0000 (2-3 字节宽, 覆盖 u16/u24 长度字段)
                    let off = rng.below(buf.len());
                    let fill = if rng.below(2) == 0 { 0xFFu8 } else { 0x00 };
                    let width = 2 + rng.below(2);
                    for b in buf.iter_mut().take(width).skip(off) {
                        *b = fill;
                    }
                }
                _ => {
                    // 截断 + 追加随机字节 (畸形尾部)
                    let cut = rng.below(buf.len() + 1);
                    buf.truncate(cut);
                    for _ in 0..rng.below(16) {
                        buf.push((rng.next() & 0xff) as u8);
                    }
                }
            }
            exercise_all(&buf);
            cases += 1;
        }
        assert!(cases >= 2000, "至少 2000 组对抗输入");
    }
}