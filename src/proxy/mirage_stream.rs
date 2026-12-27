//! `MirageStream`: 把 Mirage 隧道的**帧式 async 接口** (`CryptoWriter::send_data` /
//! `CryptoReader::recv_data`) 适配成字节流 `AsyncRead + AsyncWrite`。
//!
//! 为什么需要: 统一出站流接口 (`OutboundNode::connect(target) -> stream`) 要求每种出站都能
//! 给出一条普通字节流, 好让**进程内消费者** (geo 下载 / 未来订阅刷新 / 链式代理) 直接用隧道,
//! 不再绕 SOCKS 入站自连 (见 brain unified-outbound-stream)。WireGuard 的 `WgTcpStream` 早已
//! 是这个形状, Mirage 出站此前没跟上 —— 建连逻辑缠在 handler.rs 里、不返回流。
//!
//! 适配手法: `send_data`/`recv_data` 是 `&mut self` 的 async 方法, 无法在 `poll_*` 里直接持有
//! 借用自身的 future (自引用)。改用"**把半程 move 进 future, 完成后再交还**"模式: 每个方向持
//! 一个拥有该半程所有权的 `BoxFuture`, 就绪时把半程取回置回 Idle。OwnedReadHalf/OwnedWriteHalf
//! 都是 Send+'static, 故 future 可 box 成 'static。全程安全, 无 unsafe。

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::crypto::aead::{CryptoReader, CryptoWriter};
use crate::proxy::tunnel::{Tunnel, TunnelRead, TunnelWrite};

type Reader = CryptoReader<TunnelRead>;
type Writer = CryptoWriter<TunnelWrite>;
/// `Ok(None)` = 对端 close_notify (EOF); `Ok(Some(v))` = 一帧明文 (可能为空内容记录, 不是 EOF)。
type ReadFut = Pin<Box<dyn Future<Output = (Reader, io::Result<Option<Vec<u8>>>)> + Send>>;
type WriteFut = Pin<Box<dyn Future<Output = (Writer, io::Result<()>)> + Send>>;

enum ReadState {
    Idle(Reader),
    Busy(ReadFut),
    /// 转移所有权的瞬态 (mem::replace 占位), 正常不会在 poll 边界停留。
    Poisoned,
}

enum WriteState {
    Idle(Writer),
    Busy(WriteFut),
    /// close_notify 在途 (poll_shutdown 发出后等它落网)。
    ShuttingDown(WriteFut),
    Poisoned,
}

/// 双 waker 合并器: 同时安全唤醒两个 waker (零 unsafe)。
///
/// 读路径 (reader task) 经 `drive_write` 推进写路径 (writer task) 登记的在途写 future 时,
/// 若直接用 reader 的 `cx` 去 poll, 会把 socket 上登记的写方 waker 顶替成 reader 的 ——
/// 写 future 完成时只唤醒 reader task, writer task 永远等不到唤醒 (跨任务 waker 被窃)。
/// `drive_write` poll 时用本类型把读写两个 waker 合并, 完成时两者都唤醒。
/// [`super::mirage_stream`] 与 [`super::ss_stream`] 共用。
pub(crate) struct DualWaker(pub(crate) std::task::Waker, pub(crate) std::task::Waker);

impl std::task::Wake for DualWaker {
    fn wake(self: std::sync::Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &std::sync::Arc<Self>) {
        self.0.wake_by_ref();
        self.1.wake_by_ref();
    }
}

/// Mirage 隧道字节流。由 [`crate::proxy::outbound::OutboundNode::connect`] 在发完 target 头后交出。
pub struct MirageStream {
    read: ReadState,
    write: WriteState,
    /// recv_data 一次收一整帧, 可能大于本次 poll_read 的 buf, 余下暂存这里。
    read_buf: Vec<u8>,
    read_pos: usize,
    /// poll_read 顺带驱动在途写时遇到的写错误, 留到下次 poll_write/poll_flush 报出。
    write_err: Option<io::Error>,
    /// 最近一次在 poll_write/poll_flush/poll_shutdown 处 Pending 的写方 waker。drive_write 用读方的 cx 推进写
    /// future 会顶掉 socket 上登记的写方 waker; 读写分在两个 task 时, 写 future 在读路径完成后
    /// 须由这里叫醒写方, 否则它会一直 Pending。
    write_waker: Option<std::task::Waker>,
    /// close_notify 是否已发出 (poll_shutdown 幂等保证)。
    shutdown_done: bool,
}

impl MirageStream {
    /// 用已建好、且**已发送 target 头**的隧道包一条流。target 头由调用方 (connect) 先写。
    pub fn from_tunnel(tunnel: Tunnel) -> Self {
        Self {
            read: ReadState::Idle(tunnel.reader),
            write: WriteState::Idle(tunnel.writer),
            read_buf: Vec::new(),
            read_pos: 0,
            write_err: None,
            write_waker: None,
            shutdown_done: false,
        }
    }

    /// 推进在途写 future 一步 (不阻塞): 完成则交还 writer, 错误暂存到 `write_err`。
    ///
    /// poll_write 接受数据后即返回 Ready (单槽缓冲, 同 tokio `BufWriter`), 之后必须有人继续
    /// poll 那个 future 数据才会落网。调用方 `write_all` 后不 flush 就转去读 (如 SS 入站发首包后
    /// 进 `copy_bidirectional`) 时, 只有读路径会被 poll —— 故读路径也要顺带驱动写, 否则首包永远
    /// 不发, 两端互等到空闲超时。close_notify 在途 (ShuttingDown) 同样在此驱动: 完成且成功时
    /// 置 `shutdown_done`, 并叫醒写方 waker。
    fn drive_write(&mut self, cx: &mut Context<'_>) {
        if !matches!(self.write, WriteState::Busy(_) | WriteState::ShuttingDown(_)) {
            return;
        }
        // 跨任务 waker 被窃防护: 读方 cx 直接 poll 会把写方在 socket 上登记的 waker 顶掉,
        // 故把两个 waker 用 DualWaker 合并后 poll, 写 future 完成时读写双方都被唤醒。
        let combined = self.write_waker.as_ref().and_then(|ww| {
            if ww.will_wake(cx.waker()) {
                None
            } else {
                Some(std::task::Waker::from(std::sync::Arc::new(DualWaker(
                    cx.waker().clone(),
                    ww.clone(),
                ))))
            }
        });
        let mut poll_cx = Context::from_waker(combined.as_ref().unwrap_or_else(|| cx.waker()));
        let shutdown_in_flight = matches!(self.write, WriteState::ShuttingDown(_));
        if let WriteState::Busy(fut) | WriteState::ShuttingDown(fut) = &mut self.write {
            if let Poll::Ready((writer, res)) = fut.as_mut().poll(&mut poll_cx) {
                self.write = WriteState::Idle(writer);
                if let Err(e) = res {
                    self.write_err = Some(e);
                } else if shutdown_in_flight {
                    self.shutdown_done = true;
                }
                if let Some(w) = self.write_waker.take() {
                    w.wake();
                }
            }
        }
    }
}

/// recv_data 的 Err: 只有认证过的 close_notify 视为流结束 (EOF); 其余 (含裸 TCP EOF) 是真错误,
/// 不能当 EOF —— 否则路径注入的 FIN/RST 会把截断伪装成完整结束。
/// 服务端发来 target_unreachable 信号时映射为 ConnectionRefused (出口拦截映射为 PermissionDenied)。
fn recv_err_to_eof_or_io(e: anyhow::Error) -> io::Result<Option<Vec<u8>>> {
    if crate::crypto::aead::is_close_notify(&e) {
        Ok(None)
    } else if let Some(reason) = crate::crypto::aead::target_unreachable_reason(&e) {
        let kind = if reason == crate::crypto::aead::TARGET_UNREACHABLE_EGRESS_BLOCKED {
            io::ErrorKind::PermissionDenied
        } else {
            io::ErrorKind::ConnectionRefused
        };
        Err(io::Error::new(kind, e.to_string()))
    } else {
        Err(io::Error::other(e.to_string()))
    }
}

impl AsyncRead for MirageStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = &mut *self;
        me.drive_write(cx);
        loop {
            // 1. 先把上一帧的余量吐给 buf。
            if me.read_pos < me.read_buf.len() {
                let remaining = &me.read_buf[me.read_pos..];
                let n = remaining.len().min(buf.remaining());
                buf.put_slice(&remaining[..n]);
                me.read_pos += n;
                return Poll::Ready(Ok(()));
            }
            // 2. 余量吐完, 驱动下一帧。
            match std::mem::replace(&mut me.read, ReadState::Poisoned) {
                ReadState::Idle(mut reader) => {
                    let fut: ReadFut = Box::pin(async move {
                        let r = reader.recv_data().await;
                        let mapped = match r {
                            Ok(v) => Ok(Some(v)),
                            Err(e) => recv_err_to_eof_or_io(e),
                        };
                        (reader, mapped)
                    });
                    me.read = ReadState::Busy(fut);
                }
                ReadState::Busy(mut fut) => match fut.as_mut().poll(cx) {
                    Poll::Ready((reader, res)) => {
                        me.read = ReadState::Idle(reader);
                        match res {
                            Ok(None) => return Poll::Ready(Ok(())), // close_notify = EOF
                            // 空内容记录 (padding 方案某条 target=1 时发端可能发出) 不是 EOF, 继续读下一帧。
                            Ok(Some(v)) if v.is_empty() => {}
                            Ok(Some(v)) => {
                                me.read_buf = v;
                                me.read_pos = 0;
                                // 回到循环顶把新帧吐给 buf。
                            }
                            Err(e) => return Poll::Ready(Err(e)),
                        }
                    }
                    Poll::Pending => {
                        me.read = ReadState::Busy(fut);
                        return Poll::Pending;
                    }
                },
                ReadState::Poisoned => unreachable!("MirageStream read state poisoned"),
            }
        }
    }
}

impl AsyncWrite for MirageStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = &mut *self;
        if let Some(e) = me.write_err.take() {
            return Poll::Ready(Err(e));
        }
        loop {
            // 注意: 须在 mem::replace 置 Poisoned 之前取真实状态。
            let shutdown = matches!(me.write, WriteState::ShuttingDown(_));
            match std::mem::replace(&mut me.write, WriteState::Poisoned) {
                WriteState::Idle(mut writer) => {
                    // 单槽缓冲: 把整个 buf 交给一次 send_data, 完成前不接受新写。
                    let data = buf.to_vec();
                    let n = data.len();
                    let mut fut: WriteFut = Box::pin(async move {
                        let r = writer.send_data(&data).await;
                        (writer, r.map_err(|e| io::Error::other(e.to_string())))
                    });
                    // 立即推进一次: 多数情况 socket 可写, 本次就落网; 否则留在 Busy, 由后续
                    // poll_write / poll_flush / poll_read (见 drive_write) 继续驱动。
                    match fut.as_mut().poll(cx) {
                        Poll::Ready((writer, res)) => {
                            me.write = WriteState::Idle(writer);
                            res?;
                        }
                        Poll::Pending => me.write = WriteState::Busy(fut),
                    }
                    return Poll::Ready(Ok(n));
                }
                WriteState::Busy(mut fut) | WriteState::ShuttingDown(mut fut) => {
                    match fut.as_mut().poll(cx) {
                        Poll::Ready((writer, res)) => {
                            me.write = WriteState::Idle(writer);
                            me.write_waker = None;
                            if res.is_ok() && shutdown {
                                me.shutdown_done = true;
                            }
                            if let Err(e) = res {
                                return Poll::Ready(Err(e));
                            }
                            // 上一次写完成, 回循环顶接受本次 buf。
                        }
                        Poll::Pending => {
                            me.write = if shutdown {
                                WriteState::ShuttingDown(fut)
                            } else {
                                WriteState::Busy(fut)
                            };
                            me.write_waker = Some(cx.waker().clone());
                            return Poll::Pending;
                        }
                    }
                }
                WriteState::Poisoned => unreachable!("MirageStream write state poisoned"),
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = &mut *self;
        if let Some(e) = me.write_err.take() {
            return Poll::Ready(Err(e));
        }
        // 把在途的 send_data 驱动到完成 (send_data 内部已 flush BufWriter)。
        let shutdown = matches!(me.write, WriteState::ShuttingDown(_));
        match std::mem::replace(&mut me.write, WriteState::Poisoned) {
            WriteState::Idle(writer) => {
                me.write = WriteState::Idle(writer);
                Poll::Ready(Ok(()))
            }
            WriteState::Busy(mut fut) | WriteState::ShuttingDown(mut fut) => match fut.as_mut().poll(cx) {
                Poll::Ready((writer, res)) => {
                    me.write = WriteState::Idle(writer);
                    me.write_waker = None;
                    if res.is_ok() && shutdown {
                        me.shutdown_done = true;
                    }
                    Poll::Ready(res)
                }
                Poll::Pending => {
                    me.write = if shutdown {
                        WriteState::ShuttingDown(fut)
                    } else {
                        WriteState::Busy(fut)
                    };
                    me.write_waker = Some(cx.waker().clone());
                    Poll::Pending
                }
            },
            WriteState::Poisoned => unreachable!("MirageStream write state poisoned"),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = &mut *self;
        if me.shutdown_done {
            return Poll::Ready(Ok(()));
        }
        if let Some(e) = me.write_err.take() {
            return Poll::Ready(Err(e));
        }
        loop {
            match std::mem::replace(&mut me.write, WriteState::Poisoned) {
                // 在途写 (send_data): 先刷完, close_notify 才能排在它后面。
                WriteState::Busy(mut fut) => match fut.as_mut().poll(cx) {
                    Poll::Ready((writer, res)) => {
                        me.write = WriteState::Idle(writer);
                        me.write_waker = None;
                        if let Err(e) = res {
                            return Poll::Ready(Err(e));
                        }
                        // 上一次写完成, 回循环顶 → Idle 分支发 close_notify。
                    }
                    Poll::Pending => {
                        me.write = WriteState::Busy(fut);
                        me.write_waker = Some(cx.waker().clone());
                        return Poll::Pending;
                    }
                },
                // 空闲: 发 close_notify (TLS 1.3 优雅关闭), 告知对端"本端写结束"。
                WriteState::Idle(mut writer) => {
                    let fut: WriteFut = Box::pin(async move {
                        let r = writer.send_close_notify().await;
                        (writer, r.map_err(|e| io::Error::other(e.to_string())))
                    });
                    me.write = WriteState::ShuttingDown(fut);
                    // 落入循环顶立即 poll 它 (多数情况本次就完成)。
                }
                // close_notify 在途。
                WriteState::ShuttingDown(mut fut) => match fut.as_mut().poll(cx) {
                    Poll::Ready((writer, res)) => {
                        me.write = WriteState::Idle(writer);
                        me.write_waker = None;
                        if res.is_ok() {
                            me.shutdown_done = true;
                        }
                        return Poll::Ready(res);
                    }
                    Poll::Pending => {
                        me.write = WriteState::ShuttingDown(fut);
                        me.write_waker = Some(cx.waker().clone());
                        return Poll::Pending;
                    }
                },
                WriteState::Poisoned => unreachable!("MirageStream write state poisoned"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    // 真 TCP 回环建一对 mirage 加密端 (共享 master)。客户端包成 MirageStream 当字节流用,
    // 服务端用裸 CryptoReader/Writer 收发, 验证适配器双向字节流往返正确 (含大于单帧的数据)。
    #[tokio::test]
    async fn mirage_stream_roundtrip() {
        let master = [5u8; 32];
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            let (s, _) = listener.accept().await.unwrap();
            let (r, w) = s.into_split();
            let mut sr = CryptoReader::new(r, &master, false); // 非发起端: 读 c2s
            let mut sw = CryptoWriter::new(w, &master, false); // 非发起端: 写 s2c
            let got = sr.recv_data().await.unwrap();
            assert_eq!(&got, b"hello from stream", "服务端应收到客户端字节流写入");
            sw.send_data(b"world back").await.unwrap();
        });

        let cs = TcpStream::connect(addr).await.unwrap();
        let (r, w) = cs.into_split();
        let reader = CryptoReader::new(TunnelRead::Tcp(r), &master, true); // 发起端: 读 s2c
        let writer = CryptoWriter::new(TunnelWrite::Tcp(w), &master, true); // 发起端: 写 c2s
        let mut ms = MirageStream::from_tunnel(Tunnel::new(reader, writer));

        ms.write_all(b"hello from stream").await.unwrap();
        ms.flush().await.unwrap();

        let mut buf = vec![0u8; 64];
        let n = ms.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"world back", "MirageStream 应把隧道回包当字节流读出");

        srv.await.unwrap();
    }

    /// 回归 (审计 D2): `write_all` 后**不 flush** 直接读响应 (SS 入站首包后进 copy_bidirectional
    /// 的形状)。旧实现 poll_write 只建 future 不 poll, 请求永远不发, 两端互等 → 此处超时。
    #[tokio::test]
    async fn write_without_flush_then_read_does_not_hang() {
        let master = [6u8; 32];
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (s, _) = listener.accept().await.unwrap();
            let (r, w) = s.into_split();
            let mut sr = CryptoReader::new(r, &master, false);
            let mut sw = CryptoWriter::new(w, &master, false);
            let got = sr.recv_data().await.unwrap();
            assert_eq!(&got, b"request");
            sw.send_data(b"response").await.unwrap();
        });

        let cs = TcpStream::connect(addr).await.unwrap();
        let (r, w) = cs.into_split();
        let reader = CryptoReader::new(TunnelRead::Tcp(r), &master, true);
        let writer = CryptoWriter::new(TunnelWrite::Tcp(w), &master, true);
        let mut ms = MirageStream::from_tunnel(Tunnel::new(reader, writer));

        ms.write_all(b"request").await.unwrap(); // 刻意不 flush
        let mut buf = vec![0u8; 64];
        let n = tokio::time::timeout(std::time::Duration::from_secs(5), ms.read(&mut buf))
            .await
            .expect("write_all 后未 flush 的数据必须仍会发出, 不能挂死")
            .unwrap();
        assert_eq!(&buf[..n], b"response");
        srv.await.unwrap();
    }

    /// 回归 (审计 D5): 空内容记录 (padding 方案 target=1 时发端会发) 不是 EOF; 只有 close_notify 是。
    #[tokio::test]
    async fn empty_record_is_not_eof_but_close_notify_is() {
        let master = [8u8; 32];
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (s, _) = listener.accept().await.unwrap();
            let (_r, w) = s.into_split();
            let mut sw = {
                // 方案前两条 target=1 → 前两条记录只有 inner type, 内容为空; 之后才带数据。
                let _g = crate::crypto::cipher::PAD_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
                crate::crypto::cipher::set_padding_scheme(vec![(1, 1), (1, 1)]);
                let mut sw = CryptoWriter::new(w, &master, false);
                crate::crypto::cipher::set_padding_scheme(vec![]);
                sw.set_padding(true);
                sw
            };
            sw.send_data(b"payload").await.unwrap();
            sw.send_close_notify().await.unwrap();
        });

        let cs = TcpStream::connect(addr).await.unwrap();
        let (r, w) = cs.into_split();
        let reader = CryptoReader::new(TunnelRead::Tcp(r), &master, true);
        let writer = CryptoWriter::new(TunnelWrite::Tcp(w), &master, true);
        let mut ms = MirageStream::from_tunnel(Tunnel::new(reader, writer));

        let mut got = Vec::new();
        ms.read_to_end(&mut got).await.unwrap();
        assert_eq!(&got, b"payload", "空内容记录须被跳过, close_notify 才是 EOF");
        srv.await.unwrap();
    }

    /// 裸 TCP EOF (无 close_notify) 是截断, 必须报错而非 EOF (审计 D3)。
    #[tokio::test]
    async fn bare_tcp_eof_is_error_not_eof() {
        let master = [9u8; 32];
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (s, _) = listener.accept().await.unwrap();
            let (_r, w) = s.into_split();
            let mut sw = CryptoWriter::new(w, &master, false);
            sw.send_data(b"partial").await.unwrap();
            // 不发 close_notify 直接关
        });

        let cs = TcpStream::connect(addr).await.unwrap();
        let (r, w) = cs.into_split();
        let reader = CryptoReader::new(TunnelRead::Tcp(r), &master, true);
        let writer = CryptoWriter::new(TunnelWrite::Tcp(w), &master, true);
        let mut ms = MirageStream::from_tunnel(Tunnel::new(reader, writer));
        srv.await.unwrap();

        let mut got = Vec::new();
        assert!(ms.read_to_end(&mut got).await.is_err(), "无 close_notify 的结束必须报错");
        assert_eq!(&got, b"partial");
    }

    /// 服务端返回 target_unreachable 信号时, 映射为 ConnectionRefused (而不是 panic 或 EOF)。
    #[tokio::test]
    async fn target_unreachable_maps_to_connection_refused() {
        let master = [0x5au8; 32];
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (s, _) = listener.accept().await.unwrap();
            let (_r, w) = s.into_split();
            let mut sw = CryptoWriter::new(w, &master, false);
            sw.send_target_unreachable(crate::crypto::aead::TARGET_UNREACHABLE_CONNECT_FAILED).await.unwrap();
        });

        let cs = TcpStream::connect(addr).await.unwrap();
        let (r, w) = cs.into_split();
        let reader = CryptoReader::new(TunnelRead::Tcp(r), &master, true);
        let writer = CryptoWriter::new(TunnelWrite::Tcp(w), &master, true);
        let mut ms = MirageStream::from_tunnel(Tunnel::new(reader, writer));
        srv.await.unwrap();

        let mut got = Vec::new();
        let err = ms.read_to_end(&mut got).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::ConnectionRefused);
    }

    /// 回归 (审计 P2): poll_shutdown 必须真发 close_notify (旧实现只 flush),
    /// 服务端 recv_data 须收到认证的 close_notify; 第二次 shutdown 幂等。
    #[tokio::test]
    async fn shutdown_sends_close_notify_and_is_idempotent() {
        let master = [12u8; 32];
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (s, _) = listener.accept().await.unwrap();
            let (r, w) = s.into_split();
            let mut sr = CryptoReader::new(r, &master, false);
            let mut sw = CryptoWriter::new(w, &master, false);
            sw.send_data(b"ack").await.unwrap();
            let got = sr.recv_data().await.unwrap();
            assert_eq!(&got, b"payload");
            let err = sr.recv_data().await.unwrap_err();
            assert!(
                crate::crypto::aead::is_close_notify(&err),
                "服务端必须收到 close_notify, 实际: {err:?}"
            );
        });

        let cs = TcpStream::connect(addr).await.unwrap();
        let (r, w) = cs.into_split();
        let reader = CryptoReader::new(TunnelRead::Tcp(r), &master, true);
        let writer = CryptoWriter::new(TunnelWrite::Tcp(w), &master, true);
        let mut ms = MirageStream::from_tunnel(Tunnel::new(reader, writer));

        ms.write_all(b"payload").await.unwrap(); // 刻意不 flush, 验证 shutdown 会刷完在途写
        ms.shutdown().await.unwrap();
        ms.shutdown().await.unwrap(); // 幂等: 不重发 close_notify
        // 读服务端的回帧 (读方向独立于写方向)。
        let mut buf = [0u8; 8];
        let n = ms.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"ack");
        srv.await.unwrap();
    }

    /// 回归 (审计 P2): tokio::io::split 拆到两个 task (一读一写) —— 读路径 drive_write 会
    /// 推进写 task 登记的写 future, 无 DualWaker 合并时 socket 写方 waker 会被读 task 窃走
    /// → writer task 永远等不到唤醒。此处写 4×64KiB 后 shutdown、读侧读到 EOF,
    /// 必须在超时内完成 (无 waker 被窃死锁)。
    #[tokio::test]
    async fn split_across_two_tasks_no_waker_theft_deadlock() {
        let master = [13u8; 32];
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (s, _) = listener.accept().await.unwrap();
            let (r, w) = s.into_split();
            let mut sr = CryptoReader::new(r, &master, false);
            let mut sw = CryptoWriter::new(w, &master, false);
            // 逐帧回显; 客户端 close_notify 结束读循环。
            loop {
                match sr.recv_data().await {
                    Ok(v) => sw.send_data(&v).await.unwrap(),
                    Err(e) => {
                        assert!(
                            crate::crypto::aead::is_close_notify(&e),
                            "预期 close_notify 结束, 实际: {e:?}"
                        );
                        break;
                    }
                }
            }
            sw.send_close_notify().await.unwrap();
        });

        let cs = TcpStream::connect(addr).await.unwrap();
        let (r, w) = cs.into_split();
        let reader = CryptoReader::new(TunnelRead::Tcp(r), &master, true);
        let writer = CryptoWriter::new(TunnelWrite::Tcp(w), &master, true);
        let ms = MirageStream::from_tunnel(Tunnel::new(reader, writer));
        let (mut sr, mut sw) = tokio::io::split(ms);

        let writer_task = tokio::spawn(async move {
            let chunk = vec![0xABu8; 64 * 1024];
            for _ in 0..4 {
                sw.write_all(&chunk).await.unwrap();
            }
            sw.shutdown().await.unwrap();
        });
        let reader_task = tokio::spawn(async move {
            let mut got = Vec::new();
            sr.read_to_end(&mut got).await.unwrap();
            got
        });

        let got = tokio::time::timeout(std::time::Duration::from_secs(20), async {
            writer_task.await.unwrap();
            reader_task.await.unwrap()
        })
        .await
        .expect("跨两个 task 的读写不得死锁");
        assert_eq!(got.len(), 4 * 64 * 1024);
        assert!(got.iter().all(|&b| b == 0xAB));
        srv.await.unwrap();
    }
}
