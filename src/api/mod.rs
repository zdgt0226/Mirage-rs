//! Mirage-rs Web API (Neon Dashboard 后端 + 配置管理 endpoint).
//!
//! 模块拓扑 (v0.4.2 重组, 从 src/gui/ 改名):
//! - `state`: AppState 共享应用状态 + HistoryData 流量历史滑动窗口
//! - `sampler`: 后台 task, 每秒采样上下行流量 / BPF 命中数 Delta 压入 history
//! - `handlers/`: 每个 endpoint 一个文件
//!   - overview: GET /api/overview (Dashboard 顶部汇总)
//!   - connections: GET /api/connections (活跃连接 + 最近关闭, 域名连接信息)
//!   - bpf_tunnels: GET /api/bpf/tunnels (per-tunnel BPF 数据)
//!   - history: GET /api/history (120s 滑动窗口数据)
//!   - logs: GET /api/logs (内存日志)
//!   - proxies: GET /api/proxies + POST /api/proxies/select
//!   - rules: GET + POST /api/rules
//!
//! 设计原则: 自有 API 路径, 不做 Clash 兼容 (见 architecture_decisions).

mod state;
mod sampler;
mod handlers;
mod ratelimit;

use axum::{
    routing::{get, post},
    response::{Html, IntoResponse, Response},
    http::{header, HeaderMap, Method, StatusCode, Uri},
    middleware::{self, Next},
    extract::{Request, State},
    Router,
};
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::{Arc, LazyLock};
use arc_swap::ArcSwap;
use crate::config_watcher::CoreState;

pub use state::AppState;

/// 常量时间比较, 防 token 校验的时序侧信道 (长度不同直接不等; 长度本身不敏感)。
///
/// 用 `subtle::ConstantTimeEq` 而非手写累加器 —— 手写 `diff |= a[i]^b[i]` 虽是正确惯用法, 但
/// Rust/LLVM **不保证**不会在优化时插入短路/向量化破坏常数时间; subtle 带优化屏障。
/// (原用 `ring::constant_time::verify_slices_are_equal`, 已被 ring 标记 deprecated 待移除,
/// 换 subtle 统一全仓常量时间比较。)
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    a.ct_eq(b).into()
}

/// token 来源。CSRF 判定要用: **Bearer header 天然抗 CSRF** (跨站页面发不出自定义
/// Authorization header, 除非 CORS 预检而服务端不放行); Cookie 会被浏览器跨站自动带, 需防护。
#[derive(Clone, Copy, PartialEq)]
enum TokenSrc {
    Bearer,
    Cookie,
    Query,
}

/// 从请求里按优先级提取 token + 来源: Authorization: Bearer → mirage_token cookie → ?token=。
/// `allow_query`: 是否接受 URL `?token=`。仅根路径 `/` 传 true (首访种 cookie 用); `/api/*`
/// 传 false —— token 出现在 URL 会进浏览器历史/Referer/反代日志, 不该作为 API 的长期认证入口。
fn extract_token_src(headers: &HeaderMap, uri: &Uri, allow_query: bool) -> Option<(String, TokenSrc)> {
    // 1. Authorization: Bearer <t> (CLI / 脚本首选)
    if let Some(v) = headers.get(header::AUTHORIZATION).and_then(|h| h.to_str().ok()) {
        if let Some(t) = v.strip_prefix("Bearer ") {
            return Some((t.trim().to_string(), TokenSrc::Bearer));
        }
    }
    // 2. Cookie: mirage_token=<t> (浏览器种一次即自动带)
    if let Some(c) = headers.get(header::COOKIE).and_then(|h| h.to_str().ok()) {
        for kv in c.split(';') {
            if let Some(t) = kv.trim().strip_prefix("mirage_token=") {
                return Some((t.to_string(), TokenSrc::Cookie));
            }
        }
    }
    // 3. ?token=<t> —— 仅根路径 (allow_query) 接受, 供浏览器首访 /?token=XXX 种 cookie。
    if allow_query {
        if let Some(q) = uri.query() {
            for kv in q.split('&') {
                if let Some(t) = kv.strip_prefix("token=") {
                    return Some((t.to_string(), TokenSrc::Query));
                }
            }
        }
    }
    None
}

#[cfg(test)]
fn extract_token(headers: &HeaderMap, uri: &Uri, allow_query: bool) -> Option<String> {
    extract_token_src(headers, uri, allow_query).map(|(t, _)| t)
}

/// 同源判定 (CSRF 防护): Origin (优先) 或 Referer 的 authority 是否等于 Host header。
/// 变更请求两者都无 → 判为非同源 (保守: 合法浏览器同源 POST 会带 Origin)。
fn same_origin(headers: &HeaderMap) -> bool {
    let Some(host) = headers.get(header::HOST).and_then(|h| h.to_str().ok()) else {
        return false;
    };
    let authority_of = |url: &str| -> Option<String> {
        url.split_once("://").map(|(_, rest)| rest.split('/').next().unwrap_or("").to_string())
    };
    if let Some(o) = headers.get(header::ORIGIN).and_then(|h| h.to_str().ok()) {
        return authority_of(o).as_deref() == Some(host);
    }
    if let Some(r) = headers.get(header::REFERER).and_then(|h| h.to_str().ok()) {
        return authority_of(r).as_deref() == Some(host);
    }
    false
}

/// 提取 Host header 或 authority 中的主机部分 (剥除端口号与两端方括号)。
pub(crate) fn extract_host_part(host: &str) -> &str {
    let host = host.trim();
    if host.starts_with('[') {
        if let Some(end) = host.find(']') {
            return &host[1..end];
        }
    }
    if let Some((h, _)) = host.rsplit_once(':') {
        if !h.contains(':') {
            return h;
        }
    }
    host
}

/// DNS rebinding 防护校验: 未配 token 时, Host header 主机部分必须是本机地址或监听 IP。
pub(crate) fn is_valid_host(host_header: &str, listen_ip: Option<std::net::IpAddr>) -> bool {
    let raw = extract_host_part(host_header);
    if raw.is_empty() {
        return false;
    }
    if raw.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let ip_str = raw.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = ip_str.parse::<std::net::IpAddr>() {
        if ip.is_loopback() {
            return true;
        }
        if let Some(lip) = listen_ip {
            if ip == lip {
                return true;
            }
        }
    }
    false
}

/// 未配 token 时的 DNS rebinding 判定 (纯函数, 便于单测)。
/// - 监听 loopback: Host 必须是本机 (localhost / 回环 / 监听 IP), 与旧行为一致。
/// - 监听非 loopback (含 0.0.0.0 / ::): 额外放行任意 **IP 字面量** Host —— 管理员用 LAN IP 访问照常可用;
///   DNS rebinding 必然经攻击者域名, Host 是域名而非 IP 字面量, 因此被拦。用主机名访问需配 gui.token。
pub(crate) fn rebinding_host_ok(host_header: &str, listen_ip: Option<std::net::IpAddr>) -> bool {
    if is_valid_host(host_header, listen_ip) {
        return true;
    }
    let loopback_bind = listen_ip.is_some_and(|ip| ip.is_loopback());
    if loopback_bind {
        return false;
    }
    let raw = extract_host_part(host_header);
    raw.trim_start_matches('[').trim_end_matches(']').parse::<std::net::IpAddr>().is_ok()
}

/// 计算有效客户端 IP (P1-03, 防 X-Forwarded-For 伪造):
/// - 直连源 IP **不在** trusted_proxies 内 → 直接返回直连源 IP, XFF 一律不采信
///   (XFF 可被客户端任意伪造, 采信它等于让攻击者伪造“客户端 IP”绕过 per-IP 认证锁定)。
/// - 在 trusted_proxies 内 (请求确实经反向代理到达) → 解析 X-Forwarded-For, **从右向左**
///   (离服务端最近的第一跳开始) 取第一个不受信任的 IP —— 即原始客户端。最左边的条目是
///   客户端自己写进来的, 绝不能直接用。
///
/// 无 XFF / 全部条目可信 / 无合法条目 → 回退直连源 IP。
fn normalize_ip(ip: std::net::IpAddr) -> std::net::IpAddr {
    match ip {
        std::net::IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(std::net::IpAddr::V4)
            .unwrap_or(std::net::IpAddr::V6(v6)),
        v4 => v4,
    }
}

pub(crate) fn effective_client_ip(
    peer: std::net::IpAddr,
    trusted_proxies: &[ipnet::IpNet],
    headers: &HeaderMap,
) -> std::net::IpAddr {
    let peer = normalize_ip(peer);
    if !trusted_proxies.iter().any(|net| net.contains(&peer)) {
        return peer;
    }
    let Some(xff) = headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
    else {
        return peer;
    };
    for part in xff.split(',').rev() {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let Ok(ip) = part.parse::<std::net::IpAddr>() else {
            continue;
        };
        let ip = normalize_ip(ip);
        if !trusted_proxies.iter().any(|net| net.contains(&ip)) {
            return ip;
        }
    }
    peer
}

/// 鉴权 + CSRF + DNS Rebinding 防护中间件。
/// - **DNS Rebinding**: 未配 gui.token 时校验 Host header (见 `rebinding_host_ok`), 否则 403 (包括 GET)。
///   不校验的话, 恶意网页让 evil.tld 解析到网关地址后 Host 与 Origin 都是 evil.tld, same_origin 被直接
///   绕过 → 借访问者浏览器读日志/配置、改路由/用户。非 loopback 监听同样要防: 没有 rebinding 时远程网页
///   够不到 LAN 上的 API, 有了就能。
/// - **鉴权**: gui.token 设了才拦, 校验 Authorization/cookie/query 任一; 配了 token 时 Host
///   header 校验免除 (信任持有合法 token 的请求)。未配 token 时放行合法本机访问。
/// - **CSRF** (方案 B): 变更方法 (POST/PUT/DELETE/PATCH) 且**非 Bearer-header 认证**时, 要求同源
///   (Origin/Referer 匹配 Host)。理由: Bearer header 跨站发不出 → 抗 CSRF, 直接放行; cookie 会被
///   浏览器跨站自动带, 必须同源防护。
async fn auth_mw(
    State(app): State<AppState>,
    axum::extract::ConnectInfo(peer): axum::extract::ConnectInfo<SocketAddr>,
    req: Request,
    next: Next,
) -> Response {
    // 0. DNS Rebinding 防护: 未配 token 时, 所有请求 (含 GET) 的 Host 须通过 `rebinding_host_ok`。
    if app.gui_token.is_none() {
        let host = req
            .headers()
            .get(header::HOST)
            .and_then(|h| h.to_str().ok())
            .or_else(|| req.uri().authority().map(|a| a.as_str()));
        let host_ok = host.map(|h| rebinding_host_ok(h, app.gui_listen_ip)).unwrap_or(false);
        if !host_ok {
            return (
                StatusCode::FORBIDDEN,
                "dns-rebinding: request host not permitted without api token (use localhost / an IP address, or set gui.token)",
            )
                .into_response();
        }
    }

    // 1. 鉴权 (若配了 token), 记录认证来源供 CSRF 判定。
    let auth_src: Option<TokenSrc> = match app.gui_token.as_ref() {
        None => None, // 未启用鉴权 (无 token = 无暴力面, 不限流)
        Some(expected) => {
            // 有效客户端 IP: 仅直连源为可信反代时才采信 XFF, 且从右向左取最右非可信 IP
            // (最左侧可被客户端伪造, 见 effective_client_ip)。限流按此 IP 聚合。
            let ip = effective_client_ip(peer.ip(), &app.trusted_proxies, req.headers());
            let now = std::time::Instant::now();
            // 先看该 IP 是否已因反复失败被锁定 → 429, 挡在 token 比较之前 (省 CPU + 明确信号)。
            if app
                .rate_limiter
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_locked(ip, now)
            {
                return (
                    StatusCode::TOO_MANY_REQUESTS,
                    "too many failed auth attempts; this IP is temporarily locked out",
                )
                    .into_response();
            }
            // ?token= 仅根路径 + SSE /events 认 (EventSource 无法设 header, 只能查询鉴权; ⚠️ token
            // 会进访问日志, 属该端点取舍)。其余 /api/* 只认 header/cookie, 避免 token 进 URL 日志。
            let path = req.uri().path();
            let allow_query = path == "/" || path.ends_with("/events");
            match extract_token_src(req.headers(), req.uri(), allow_query) {
                Some((t, src)) if ct_eq(t.as_bytes(), expected.as_bytes()) => {
                    // 认证成功 → 清该 IP 失败记录。
                    app.rate_limiter
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .note_success(ip);
                    Some(src)
                }
                _ => {
                    // 认证失败 → 记一次, 累计超阈后续请求会被上面的 is_locked 拦成 429。
                    app.rate_limiter
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .note_failure(ip, now);
                    return (
                        StatusCode::UNAUTHORIZED,
                        "unauthorized: missing/invalid API token (set Authorization: Bearer, mirage_token cookie, or ?token=)",
                    )
                        .into_response();
                }
            }
        }
    };

    // 2. CSRF: 变更方法 + 非 Bearer 认证 → 要求同源。Bearer header 抗 CSRF, 免检。
    let mutating = matches!(*req.method(), Method::POST | Method::PUT | Method::DELETE | Method::PATCH);
    if mutating && auth_src != Some(TokenSrc::Bearer) && !same_origin(req.headers()) {
        return (
            StatusCode::FORBIDDEN,
            "csrf: cross-origin state-changing request rejected (use Authorization: Bearer for automation, or same-origin browser request)",
        )
            .into_response();
    }

    next.run(req).await
}

/// 请求是否经 HTTPS 到达: URI scheme 为 https, 或 (仅当直连源 IP 在 trusted_proxies 内)
/// 反向代理终止 TLS 后透传 `X-Forwarded-Proto: https` (取逗号分隔列表的第一个 token,
/// 去首尾空白, 大小写不敏感)。XFP 可被客户端伪造, 不经可信代理到达时一律不采信 ——
/// 否则攻击者可伪造 XFP 让认证 cookie 带上 Secure 标志 (HTTP 下浏览器拒收 → 登不上)。
fn request_is_https(
    uri: &Uri,
    headers: &HeaderMap,
    peer: std::net::IpAddr,
    trusted_proxies: &[ipnet::IpNet],
) -> bool {
    if uri.scheme_str().is_some_and(|s| s.eq_ignore_ascii_case("https")) {
        return true;
    }
    let peer = normalize_ip(peer);
    if !trusted_proxies.iter().any(|net| net.contains(&peer)) {
        return false;
    }
    headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(',').next())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("https"))
}

/// 构造 mirage_token 的 Set-Cookie 值。**仅 HTTPS 请求才追加 `Secure`** —— 纯 HTTP 的 LAN
/// 访问 (如 http://192.0.2.10:9090) 下浏览器会直接拒收 Secure cookie, 导致永远登不上;
/// 反之 HTTPS 下不追加则 cookie 可能经明文信道发送。
fn build_auth_cookie(token: &str, is_https: bool) -> String {
    let mut cookie = format!("mirage_token={token}; HttpOnly; SameSite=Strict; Path=/");
    if is_https {
        cookie.push_str("; Secure");
    }
    cookie
}

/// 根路由: 服务 SPA。若带合法 ?token= 则顺手种 HttpOnly cookie, 之后 SPA 的 fetch 自动带,
/// 无需改前端。(能走到这里说明 auth_mw 已放行, 即 token 合法或未启用鉴权。)
/// 种 cookie 的响应用 **303 See Other + Location: /** 把浏览器重定向回 `/`: cookie 在 303
/// 响应上生效, 重定向后 URL 栏/历史记录不再含 ?token= (token 不进 Referer/历史/日志)。
async fn serve_root(
    State(app): State<AppState>,
    axum::extract::ConnectInfo(peer): axum::extract::ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    uri: Uri,
) -> Response {
    let html = Html(include_str!("index.html"));
    if let (Some(expected), Some(q)) = (app.gui_token.as_ref(), uri.query()) {
        for kv in q.split('&') {
            if let Some(t) = kv.strip_prefix("token=") {
                if ct_eq(t.as_bytes(), expected.as_bytes()) {
                    // SameSite=Strict + HttpOnly: 防 CSRF 自动带 cookie 到跨站 + 防 JS 读取。
                    // Secure 按请求是否 HTTPS 条件追加 (见 build_auth_cookie); XFP 仅在直连源
                    // 为可信反代时才采信 (见 request_is_https)。
                    let cookie = build_auth_cookie(
                        t,
                        request_is_https(&uri, &headers, peer.ip(), &app.trusted_proxies),
                    );
                    if let Ok(cookie_val) = axum::http::HeaderValue::from_str(&cookie) {
                        let mut res = StatusCode::SEE_OTHER.into_response();
                        let h = res.headers_mut();
                        h.insert(header::SET_COOKIE, cookie_val);
                        h.insert(header::LOCATION, axum::http::HeaderValue::from_static("/"));
                        return res;
                    }
                    // cookie 值含非法 header 字符 (病态 token) → 不重定向, 按普通 SPA 响应处理。
                }
            }
        }
    }
    html.into_response()
}

/// 给所有 API/GUI 响应注入安全 header (P1-03):
/// - `Referrer-Policy: no-referrer`: 不把完整 URL (可能含敏感参数) 经 Referer 泄给第三方。
/// - `X-Frame-Options: DENY`: 禁 iframe 嵌套, 防点击劫持/UI 重绘。
/// - `X-Content-Type-Options: nosniff`: 禁浏览器 MIME 嗅探。
fn with_security_headers(mut res: Response) -> Response {
    use axum::http::HeaderValue;
    let h = res.headers_mut();
    h.insert(
        axum::http::HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(
        axum::http::HeaderName::from_static("x-frame-options"),
        HeaderValue::from_static("DENY"),
    );
    h.insert(
        axum::http::HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    res
}

async fn security_headers_mw(req: Request, next: Next) -> Response {
    with_security_headers(next.run(req).await)
}

/// 标准错误响应 (契约 §03): `{status:"error", code, message, issues}` + 正确 HTTP 状态码。
/// 前端把 `message` 直接弹给用户, 故文案要写成人能看懂的话。
pub(crate) fn err_resp(
    status: StatusCode,
    code: &str,
    message: impl Into<String>,
    issues: Vec<String>,
) -> Response {
    (
        status,
        axum::Json(serde_json::json!({
            "status": "error", "code": code, "message": message.into(), "issues": issues,
        })),
    )
        .into_response()
}

/// 配置版本指纹 (契约 §07 乐观锁): 内容变即变。仅用于变更检测 (非安全), DefaultHasher 足够。
pub(crate) fn config_version(content: &str) -> String {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    content.hash(&mut h);
    format!("cfg-{:x}", h.finish())
}

/// GET /api/v1/version —— 内核版本, 供前端替换硬编码版本号 (契约 §08)。build 时间由构建脚本
/// 经 MIRAGE_BUILD_TIME 注入 (没注入则 null)。
async fn get_version() -> axum::Json<serde_json::Value> {
    axum::Json(serde_json::json!({
        "version": env!("CARGO_PKG_VERSION"),
        "api_version": "v1",
        "build": option_env!("MIRAGE_BUILD_TIME"),
    }))
}

/// SSE `/events` 并发连接上限: 每个挂住的连接占一个 tokio task + 流, 无上限时恶意/
/// 异常 EventSource 重连可无限堆积拖垮资源。达上限后新连接直接 429。
const MAX_SSE_CLIENTS: usize = 32;
static SSE_SEMAPHORE: LazyLock<Arc<tokio::sync::Semaphore>> =
    LazyLock::new(|| Arc::new(tokio::sync::Semaphore::new(MAX_SSE_CLIENTS)));

/// GET /api/v1/events —— SSE 推流 (契约 §08 P3): 每秒推 overview 快照, 替代前端 1s 轮询。
/// EventSource 无法设 header, 故此端点经 `?token=` 查询鉴权 (auth_mw 对 /events 放行 query)。
async fn get_events(State(app): State<AppState>) -> Response {
    use axum::response::sse::{Event, KeepAlive, Sse};
    // 并发上限: try-acquire 一个 permit, 拿不到直接 429。permit 移入 SSE 流持有整个流
    // 生命周期, 客户端断开/流结束即自动释放。
    let Ok(permit) = SSE_SEMAPHORE.clone().try_acquire_owned() else {
        return err_resp(
            StatusCode::TOO_MANY_REQUESTS,
            "too_many_sse_clients",
            "SSE 连接数已达上限",
            vec![],
        );
    };
    let stream = async_stream::stream! {
        let _permit = permit; // 持有整个流生命周期 (客户端断开即自动释放)。
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(1));
        loop {
            tick.tick().await;
            let ov = handlers::overview::build_overview(&app).await;
            yield Ok::<_, std::convert::Infallible>(
                Event::default().event("overview").data(ov.to_string())
            );
        }
    };
    Sse::new(stream).keep_alive(KeepAlive::default()).into_response()
}

/// API 路由 (相对路径)。挂到 `/api` (向后兼容内置 WebUI) 与 `/api/v1` (给独立前端冻契约) 两前缀。
fn api_routes() -> Router<AppState> {
    Router::new()
        .route("/version", get(get_version))
        .route("/events", get(get_events))
        .route("/overview", get(handlers::overview::get_overview))
        .route("/connections", get(handlers::connections::get_connections))
        .route("/stats", get(handlers::stats::get_stats))
        .route("/domains", get(handlers::domains::get_domains))
        .route("/devices", get(handlers::devices::get_devices))
        .route("/clients", get(handlers::clients::get_clients))
        .route("/clients/block", post(handlers::clients::post_block))
        .route("/history", get(handlers::history::get_history))
        .route("/logs", get(handlers::logs::get_logs))
        .route("/proxies", get(handlers::proxies::get_proxies))
        .route("/proxies/select", post(handlers::proxies::select_proxy))
        .route("/rules", get(handlers::rules::get_rules).post(handlers::rules::update_rules))
        .route("/profiles", get(handlers::profiles::get_profiles).post(handlers::profiles::update_profiles))
        .route("/users", get(handlers::users::get_users).post(handlers::users::update_users))
        .route("/bpf/tunnels", get(handlers::bpf_tunnels::get_bpf_tunnels))
        .route("/tls/capture", get(handlers::tls_capture::get_capture).post(handlers::tls_capture::post_capture))
}

/// CORS 层。空 origins = 不发 ACAO (仅同源, 向后兼容); `["*"]` = 任意 origin; 否则精确白名单。
/// 只放行 GET/POST/OPTIONS + Authorization/Content-Type 头。Bearer 鉴权 (非 cookie) 故不配 credentials。
fn build_cors(origins: &[String]) -> tower_http::cors::CorsLayer {
    use tower_http::cors::{AllowOrigin, CorsLayer};
    let base = CorsLayer::new()
        .allow_methods([Method::GET, Method::POST, Method::OPTIONS])
        // X-Requested-With: 前端所有 POST 都带 (跨源 <form> 伪造不出), 预检必须放行否则写接口跨源不可用。
        .allow_headers([
            header::AUTHORIZATION,
            header::CONTENT_TYPE,
            axum::http::HeaderName::from_static("x-requested-with"),
        ]);
    if origins.iter().any(|o| o == "*") {
        base.allow_origin(AllowOrigin::any())
    } else if origins.is_empty() {
        base
    } else {
        let list: Vec<axum::http::HeaderValue> =
            origins.iter().filter_map(|o| o.parse().ok()).collect();
        base.allow_origin(list)
    }
}

/// 装配完整路由栈 (从 start_server 抽出, 保持 start_server 精简)。
/// 层次 (由外到内): security_headers_mw → CorsLayer → 路由 (auth_mw 为 route_layer,
/// 只对已匹配路由生效, 不含 404)。安全响应 header 在最外层, 覆盖所有响应 (含 404/
/// CORS 预检/auth 早退)。返回 Router<()> (状态已 with_state 固化)。
fn build_router(app_state: AppState, cors_origins: &[String]) -> Router {
    Router::new()
        .nest("/api", api_routes())
        .nest("/api/v1", api_routes())
        .route("/", get(serve_root))
        .route_layer(middleware::from_fn_with_state(app_state.clone(), auth_mw))
        .layer(build_cors(cors_origins))
        .layer(middleware::from_fn(security_headers_mw))
        .with_state(app_state)
}

#[allow(clippy::too_many_arguments)]
pub async fn start_server(
    listen_addr: &str,
    state: Arc<ArcSwap<CoreState>>,
    ebpf_engine: Option<Arc<tokio::sync::Mutex<crate::ebpf::EbpfEngine>>>,
    xdp_engine: Option<Arc<crate::ebpf::XdpEngine>>,
    config_path: String,
    token: Option<String>,
    is_server: bool,
    cors_origins: Vec<String>,
    trusted_proxies: Vec<ipnet::IpNet>,
) {
    // 1. 初始化历史数据结构，窗口大小设定为 120 (即记录过去 120 秒 / 2分钟 的数据)
    // 预先填充 0 以避免前端在数据不足时渲染异常
    let history = Arc::new(std::sync::RwLock::new(state::HistoryData {
        up: { let mut v = VecDeque::new(); v.resize(120, 0); v },
        down: { let mut v = VecDeque::new(); v.resize(120, 0); v },
        bpf: { let mut v = VecDeque::new(); v.resize(120, 0); v },
    }));

    let addr: SocketAddr = match listen_addr.parse() {
        Ok(a) => a,
        Err(e) => {
            tracing::error!("GUI listen addr '{}' invalid ({}); GUI not started", listen_addr, e);
            return;
        }
    };
    let gui_listen_ip = Some(addr.ip());

    let gui_token = token.filter(|t| !t.is_empty()).map(Arc::new);
    let auth_enabled = gui_token.is_some();
    let app_state = AppState {
        state,
        ebpf_engine,
        xdp_engine,
        config_path,
        history: history.clone(),
        gui_token,
        rate_limiter: Arc::new(std::sync::Mutex::new(ratelimit::RateLimiter::new())),
        is_server,
        gui_listen_ip,
        trusted_proxies,
    };

    // 2. 启动 1Hz 采样后台 task
    sampler::spawn(app_state.clone());

    // 3. 装配 axum 路由 + 鉴权中间件 (见 build_router: auth 为 route_layer 只对已匹配路由跑,
    // 不含 404; 路由挂在 /api 与 /api/v1 两个前缀 —— 裸 /api 保内置 WebUI 向后兼容,
    // /api/v1 给独立前端冻契约; CorsLayer + 安全响应 header 在更外层)。
    let app = build_router(app_state, &cors_origins);

    if auth_enabled {
        tracing::info!("GUI Server listening on http://{} (API auth enabled; access in browser via /?token=XXX)", addr);
    } else if !addr.ip().is_loopback() {
        tracing::warn!(
            "GUI Server listening on http://{} without gui.token configured - exposed beyond localhost, anyone with network access can read logs/config and modify routing rules! Please configure gui.token or place behind nginx auth",
            addr
        );
    } else {
        tracing::info!("GUI Server listening on http://{} (localhost, no token configured)", addr);
    }

    let listener = match tokio::net::TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(e) => {
            tracing::error!("failed to bind GUI to {} ({}); GUI not started (port already in use?)", addr, e);
            return;
        }
    };
    // into_make_service_with_connect_info: 让 auth_mw 能拿到 TCP peer IP (per-IP 限流用)。
    let app = app.into_make_service_with_connect_info::<SocketAddr>();
    if let Err(e) = axum::serve(listener, app).await {
        tracing::error!("GUI serve exited: {}", e);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ct_eq_basic() {
        assert!(ct_eq(b"secret", b"secret"));
        assert!(!ct_eq(b"secret", b"secreT"));
        assert!(!ct_eq(b"secret", b"secre"));   // 长度不同
        assert!(!ct_eq(b"", b"x"));
        assert!(ct_eq(b"", b""));
    }

    fn headers_with(name: header::HeaderName, val: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(name, val.parse().unwrap());
        h
    }

    #[test]
    fn extract_from_bearer() {
        let h = headers_with(header::AUTHORIZATION, "Bearer abc123");
        let uri: Uri = "/api/x".parse().unwrap();
        assert_eq!(extract_token(&h, &uri, false).as_deref(), Some("abc123"));
    }

    #[test]
    fn extract_from_cookie() {
        let h = headers_with(header::COOKIE, "foo=1; mirage_token=tok42; bar=2");
        let uri: Uri = "/api/x".parse().unwrap();
        assert_eq!(extract_token(&h, &uri, false).as_deref(), Some("tok42"));
    }

    #[test]
    fn extract_from_query_only_when_allowed() {
        let h = HeaderMap::new();
        let uri: Uri = "/?a=1&token=qtok&b=2".parse().unwrap();
        // 根路径放行 query token (首访种 cookie)
        assert_eq!(extract_token(&h, &uri, true).as_deref(), Some("qtok"));
        // /api/* 不放行 query token —— 防 token 进 URL 日志
        assert_eq!(extract_token(&h, &uri, false), None);
    }

    #[test]
    fn extract_precedence_bearer_over_cookie() {
        let mut h = HeaderMap::new();
        h.insert(header::AUTHORIZATION, "Bearer bearer_tok".parse().unwrap());
        h.insert(header::COOKIE, "mirage_token=cookie_tok".parse().unwrap());
        let uri: Uri = "/".parse().unwrap();
        assert_eq!(extract_token(&h, &uri, true).as_deref(), Some("bearer_tok"));
    }

    #[test]
    fn extract_none_when_absent() {
        let h = HeaderMap::new();
        let uri: Uri = "/api/x".parse().unwrap();
        assert_eq!(extract_token(&h, &uri, false), None);
    }

    #[test]
    fn ct_eq_semantics() {
        assert!(ct_eq(b"secret-token", b"secret-token"), "相等应 true");
        assert!(!ct_eq(b"secret-token", b"secret-toXen"), "有差异应 false");
        assert!(!ct_eq(b"short", b"short-longer"), "长度不同应 false");
        assert!(ct_eq(b"", b""), "空 == 空");
    }

    #[test]
    fn token_source_classified() {
        let uri: Uri = "/".parse().unwrap();
        let h = headers_with(header::AUTHORIZATION, "Bearer b");
        assert!(matches!(extract_token_src(&h, &uri, true), Some((_, TokenSrc::Bearer))));
        let h = headers_with(header::COOKIE, "mirage_token=c");
        assert!(matches!(extract_token_src(&h, &uri, true), Some((_, TokenSrc::Cookie))));
        let uri_q: Uri = "/?token=q".parse().unwrap();
        assert!(matches!(extract_token_src(&HeaderMap::new(), &uri_q, true), Some((_, TokenSrc::Query))));
    }

    #[test]
    fn same_origin_checks() {
        // Origin authority 匹配 Host → 同源
        let mut h = HeaderMap::new();
        h.insert(header::HOST, "1.2.3.4:9090".parse().unwrap());
        h.insert(header::ORIGIN, "http://1.2.3.4:9090".parse().unwrap());
        assert!(same_origin(&h));
        // Origin 不匹配 → 非同源
        let mut h = HeaderMap::new();
        h.insert(header::HOST, "1.2.3.4:9090".parse().unwrap());
        h.insert(header::ORIGIN, "http://evil.example".parse().unwrap());
        assert!(!same_origin(&h));
        // 无 Origin 无 Referer → 保守判非同源
        let mut h = HeaderMap::new();
        h.insert(header::HOST, "1.2.3.4:9090".parse().unwrap());
        assert!(!same_origin(&h));
        // 退回 Referer 匹配
        let mut h = HeaderMap::new();
        h.insert(header::HOST, "host:80".parse().unwrap());
        h.insert(header::REFERER, "http://host:80/page".parse().unwrap());
        assert!(same_origin(&h));
    }

    #[test]
    fn dns_rebinding_host_validation() {
        let listen_ip: Option<std::net::IpAddr> = Some("192.168.1.10".parse().unwrap());

        // 合法本机访问
        assert!(is_valid_host("localhost", None));
        assert!(is_valid_host("localhost:9090", None));
        assert!(is_valid_host("127.0.0.1", None));
        assert!(is_valid_host("127.0.0.1:9090", None));
        assert!(is_valid_host("127.0.0.2:80", None));
        assert!(is_valid_host("[::1]", None));
        assert!(is_valid_host("[::1]:9090", None));
        assert!(is_valid_host("::1", None));

        // 匹配 listen_ip
        assert!(is_valid_host("192.168.1.10", listen_ip));
        assert!(is_valid_host("192.168.1.10:9090", listen_ip));
        assert!(!is_valid_host("192.168.1.11:9090", listen_ip));

        // 恶意 Host (DNS rebinding) 必须拦截
        assert!(!is_valid_host("evil.com", None));
        assert!(!is_valid_host("evil.com:9090", None));
        assert!(!is_valid_host("attacker.localhost", None));
        assert!(!is_valid_host("localhost.attacker.com:9090", None));
        assert!(!is_valid_host("1.2.3.4:9090", None));
        assert!(!is_valid_host("", None));
    }

    #[test]
    fn rebinding_host_ok_by_listen_scope() {
        let lo: Option<std::net::IpAddr> = Some("127.0.0.1".parse().unwrap());
        let any4: Option<std::net::IpAddr> = Some("0.0.0.0".parse().unwrap());
        let any6: Option<std::net::IpAddr> = Some("::".parse().unwrap());
        let lan: Option<std::net::IpAddr> = Some("192.0.2.10".parse().unwrap());

        // loopback 监听: 维持严格本机校验, 其他 IP 字面量也拒
        assert!(rebinding_host_ok("localhost:9090", lo));
        assert!(rebinding_host_ok("127.0.0.1:9090", lo));
        assert!(!rebinding_host_ok("192.0.2.10:9090", lo));
        assert!(!rebinding_host_ok("evil.example:9090", lo));

        // 非 loopback 监听: IP 字面量放行 (LAN 管理), 域名拒 (rebinding)
        for l in [any4, any6, lan] {
            assert!(rebinding_host_ok("192.0.2.10:9090", l));
            assert!(rebinding_host_ok("198.51.100.7", l));
            assert!(rebinding_host_ok("[2001:db8::1]:9090", l));
            assert!(rebinding_host_ok("localhost", l));
            assert!(!rebinding_host_ok("evil.example", l));
            assert!(!rebinding_host_ok("evil.example:9090", l));
            assert!(!rebinding_host_ok("192.0.2.10.evil.example", l));
            assert!(!rebinding_host_ok("", l));
        }
    }

    #[test]
    fn auth_cookie_secure_only_on_https() {
        // 纯 HTTP (无 scheme、无 X-Forwarded-Proto) → 不得带 Secure,
        // 否则 LAN http://192.0.2.10:9090 下浏览器拒收 cookie, 登录永远失败。
        let uri: Uri = "/?token=t".parse().unwrap();
        let h = HeaderMap::new();
        let peer: std::net::IpAddr = "203.0.113.5".parse().unwrap();
        assert!(!request_is_https(&uri, &h, peer, &[]));
        let cookie = build_auth_cookie("tok", request_is_https(&uri, &h, peer, &[]));
        assert_eq!(cookie, "mirage_token=tok; HttpOnly; SameSite=Strict; Path=/");
        assert!(!cookie.contains("Secure"), "HTTP 下 cookie 不得带 Secure");

        // 直连 https:// scheme → Secure。
        let uri_tls: Uri = "https://192.0.2.10:9090/?token=t".parse().unwrap();
        assert!(request_is_https(&uri_tls, &HeaderMap::new(), peer, &[]));
        let cookie_tls = build_auth_cookie("tok", request_is_https(&uri_tls, &HeaderMap::new(), peer, &[]));
        assert!(cookie_tls.ends_with("; Secure"), "HTTPS 下 cookie 必须带 Secure");

        // 反代终止 TLS: **仅当直连源在 trusted_proxies 内**才采信 X-Forwarded-Proto: https
        // (含大小写/空白/逗号列表变体)。
        let trusted: Vec<ipnet::IpNet> = ["203.0.113.0/24"].iter().map(|s| s.parse().unwrap()).collect();
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-proto", "https".parse().unwrap());
        assert!(request_is_https(&uri, &h, peer, &trusted));
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-proto", " HTTPS , http".parse().unwrap());
        assert!(request_is_https(&uri, &h, peer, &trusted), "首个 token 为 https (含空白/大小写) 应识别");
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-proto", "http, https".parse().unwrap());
        assert!(!request_is_https(&uri, &h, peer, &trusted), "首个 token 为 http → 非 https");

        // 直连源不在 trusted_proxies 内 → XFP 不采信 (可被客户端伪造)。
        let other: std::net::IpAddr = "198.51.100.7".parse().unwrap();
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-proto", "https".parse().unwrap());
        assert!(!request_is_https(&uri, &h, other, &trusted), "直连源非可信代理不应采信 XFP");
        assert!(!request_is_https(&uri, &h, other, &[]), "trusted_proxies 为空不应采信 XFP");
    }

    #[test]
    fn effective_client_ip_ignores_xff_from_untrusted_peer() {
        let peer_untrusted: std::net::IpAddr = "203.0.113.9".parse().unwrap();
        let trusted: Vec<ipnet::IpNet> = ["10.0.0.0/8"].iter().map(|s| s.parse().unwrap()).collect();
        // 客户端伪造 XFF: 直连源不是可信代理 → 整个 header 忽略, 用直连源 IP。
        let h = headers_with(header::HeaderName::from_static("x-forwarded-for"), "192.0.2.99, 198.51.100.254");
        assert_eq!(effective_client_ip(peer_untrusted, &trusted, &h), peer_untrusted);
        // 未配任何可信代理 → 同样不采信 XFF。
        assert_eq!(effective_client_ip(peer_untrusted, &[], &h), peer_untrusted);
        // 无 XFF → 直连源 IP。
        assert_eq!(effective_client_ip(peer_untrusted, &trusted, &HeaderMap::new()), peer_untrusted);
    }

    #[test]
    fn effective_client_ip_trusted_peer_takes_rightmost_untrusted() {
        let peer: std::net::IpAddr = "10.0.0.1".parse().unwrap(); // 直连源 = 可信反代
        let trusted: Vec<ipnet::IpNet> =
            ["10.0.0.0/8", "192.0.2.0/24"].iter().map(|s| s.parse().unwrap()).collect();
        let xff = |v: &str| headers_with(header::HeaderName::from_static("x-forwarded-for"), v);

        // XFF = "客户端伪造, 真实客户端, 代理跳": 从右向左扫, 第一个非可信 = 198.51.100.1。
        // 最左侧 (客户端自己写的 1.2.3.4) 绝不能直接采用。
        assert_eq!(
            effective_client_ip(peer, &trusted, &xff("1.2.3.4, 198.51.100.1, 10.0.0.9")),
            "198.51.100.1".parse::<std::net::IpAddr>().unwrap(),
            "应取最右非可信 IP, 而非最左 (可伪造) 条目"
        );
        // 全部条目可信 → 回退直连源 IP。
        assert_eq!(effective_client_ip(peer, &trusted, &xff("10.0.0.2, 192.0.2.1")), peer);
        // 无 XFF → 直连源 IP。
        assert_eq!(effective_client_ip(peer, &trusted, &HeaderMap::new()), peer);
        // 非法条目跳过, 继续从右向左扫。
        assert_eq!(
            effective_client_ip(peer, &trusted, &xff("garbage, 2001:db8::9")),
            "2001:db8::9".parse::<std::net::IpAddr>().unwrap()
        );
        // 最右非法、次右非可信 → 取次右。
        assert_eq!(
            effective_client_ip(peer, &trusted, &xff("203.0.113.5, not-an-ip")),
            "203.0.113.5".parse::<std::net::IpAddr>().unwrap()
        );
    }

    /// 构造最小可用 AppState (仅供 serve_root 等不碰 state 的单元测试用)。
    fn test_app_state(token: Option<&str>, trusted: Vec<ipnet::IpNet>) -> AppState {
        let cfg_parsed: crate::config::Config = serde_json::from_str(
            r#"{"schema_version":1,"inbounds":[{"type":"mirage_server","tag":"srv1","listen":"127.0.0.1","port":443,"password":"pass1","users":[{"name":"alice","password":"pa"}]}],"outbounds":[{"type":"direct","tag":"direct"}],"routing":{"default_outbound":"direct","rules":[]}}"#,
        )
        .unwrap();
        let router = crate::router::RouterEngine::new(
            Vec::new(),
            "direct".into(),
            ".",
            &std::collections::HashMap::new(),
        )
        .unwrap();
        let core = Arc::new(arc_swap::ArcSwap::from_pointee(crate::config_watcher::CoreState {
            router: Arc::new(router),
            outbounds: Arc::new(crate::proxy::outbound::OutboundManager::new(&cfg_parsed).unwrap()),
            advanced_dns: None,
            auto_classify: None,
            rate_limiter: Arc::new(crate::proxy::rate_limit::RateLimiter::from_device_profiles(&[])),
        }));
        AppState {
            state: core,
            ebpf_engine: None,
            xdp_engine: None,
            config_path: String::new(),
            history: Arc::new(std::sync::RwLock::new(state::HistoryData {
                up: std::collections::VecDeque::new(),
                down: std::collections::VecDeque::new(),
                bpf: std::collections::VecDeque::new(),
            })),
            gui_token: token.map(|t| Arc::new(t.to_string())),
            rate_limiter: Arc::new(std::sync::Mutex::new(ratelimit::RateLimiter::new())),
            is_server: true,
            gui_listen_ip: None,
            trusted_proxies: trusted,
        }
    }

    #[tokio::test]
    async fn serve_root_valid_token_redirects_303_with_cookie_and_security_headers() {
        let app = test_app_state(Some("secret-token"), Vec::new());
        let uri: Uri = "/?token=secret-token&next=%2Fadmin".parse().unwrap();
        // 与实际路由栈一致: 安全 header 层包在 serve_root 响应外层。
        let resp = with_security_headers(
            serve_root(
                State(app),
                axum::extract::ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 54321))),
                HeaderMap::new(),
                uri,
            )
            .await,
        );
        // 303 See Other + Location: / → 浏览器跟随后 URL 栏/历史不再含 ?token=。
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            resp.headers().get(header::LOCATION).and_then(|v| v.to_str().ok()),
            Some("/")
        );
        let cookie = resp
            .headers()
            .get(header::SET_COOKIE)
            .and_then(|v| v.to_str().ok())
            .unwrap();
        assert!(cookie.contains("mirage_token=secret-token"), "应种 cookie: {cookie}");
        assert!(cookie.contains("HttpOnly") && cookie.contains("SameSite=Strict"));
        assert!(!cookie.contains("Secure"), "纯 HTTP 不应带 Secure");
        // 安全响应 header。
        assert_eq!(
            resp.headers().get("referrer-policy").and_then(|v| v.to_str().ok()),
            Some("no-referrer")
        );
        assert_eq!(
            resp.headers().get("x-frame-options").and_then(|v| v.to_str().ok()),
            Some("DENY")
        );
        assert_eq!(
            resp.headers().get("x-content-type-options").and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
    }

    #[tokio::test]
    async fn serve_root_wrong_token_serves_spa_without_cookie() {
        let app = test_app_state(Some("secret-token"), Vec::new());
        let uri: Uri = "/?token=wrong".parse().unwrap();
        let resp = serve_root(
            State(app),
            axum::extract::ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 1))),
            HeaderMap::new(),
            uri,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(resp.headers().get(header::SET_COOKIE).is_none(), "非法 token 不应种 cookie");
    }

    #[tokio::test]
    async fn serve_root_cookie_secure_gated_by_trusted_proxy_xfp() {
        // 直连源为可信反代 + X-Forwarded-Proto: https → cookie 带 Secure。
        let trusted: Vec<ipnet::IpNet> = ["203.0.113.0/24"].iter().map(|s| s.parse().unwrap()).collect();
        let app = test_app_state(Some("secret-token"), trusted);
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-proto", "https".parse().unwrap());
        let resp = serve_root(
            State(app),
            axum::extract::ConnectInfo("203.0.113.5:54321".parse().unwrap()),
            h,
            "/?token=secret-token".parse().unwrap(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        let cookie = resp
            .headers()
            .get(header::SET_COOKIE)
            .and_then(|v| v.to_str().ok())
            .unwrap()
            .to_string();
        assert!(cookie.ends_with("; Secure"), "可信反代透传 XFP: https 应带 Secure: {cookie}");

        // 同样请求但直连源非可信代理 → XFP 不采信 → 不带 Secure (防客户端伪造)。
        let app2 = test_app_state(Some("secret-token"), Vec::new());
        let mut h2 = HeaderMap::new();
        h2.insert("x-forwarded-proto", "https".parse().unwrap());
        let resp2 = serve_root(
            State(app2),
            axum::extract::ConnectInfo("198.51.100.7:1".parse().unwrap()),
            h2,
            "/?token=secret-token".parse().unwrap(),
        )
        .await;
        let cookie2 = resp2
            .headers()
            .get(header::SET_COOKIE)
            .and_then(|v| v.to_str().ok())
            .unwrap()
            .to_string();
        assert!(!cookie2.contains("Secure"), "直连源非可信代理不应采信 XFP: {cookie2}");
    }

    #[test]
    fn sse_permits_bound_concurrent_clients() {
        // 与 get_events 同一资源: 持满 MAX_SSE_CLIENTS 个 permit (模拟 SSE 连接占满) 后,
        // 新连接拿不到 permit → get_events 走 429 (too_many_sse_clients) 分支。
        let mut permits: Vec<tokio::sync::OwnedSemaphorePermit> = Vec::new();
        for _ in 0..MAX_SSE_CLIENTS {
            permits.push(SSE_SEMAPHORE.clone().try_acquire_owned().expect("应能拿到 permit"));
        }
        assert!(
            SSE_SEMAPHORE.clone().try_acquire_owned().is_err(),
            "占满后 get_events 应返回 429"
        );
        let resp = err_resp(StatusCode::TOO_MANY_REQUESTS, "too_many_sse_clients", "SSE 连接数已达上限", vec![]);
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        // 释放一个 → 恢复访问。
        drop(permits.pop());
        assert!(SSE_SEMAPHORE.clone().try_acquire_owned().is_ok(), "释放后应能拿到 permit");
    }
}
