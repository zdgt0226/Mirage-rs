#!/usr/bin/env bash
# Mirage-rs 回环跨版本兼容性互通测试脚本
# 测试当前源码构建的服务端与上一个已发布的 Release 客户端二进制之间的双向互通性。
set -euo pipefail

REPO="${GITHUB_REPOSITORY:-zdgt0226/Mirage-rs}"
uname_m=$(uname -m)
if [[ "$uname_m" != "x86_64" ]]; then
    echo "[ERROR] 兼容性互通测试仅在 x86_64 Linux 环境运行 (当前: $uname_m)" >&2
    exit 1
fi

# 获取上一个已发布的 Release 标签
PREV_TAG="${PREV_RELEASE_TAG:-}"
if [[ -z "$PREV_TAG" ]]; then
    if command -v gh >/dev/null 2>&1; then
        PREV_TAG=$(gh release list --repo "$REPO" --limit 10 --json tagName,isDraft,isPrerelease \
            -q '[.[] | select(.isDraft == false and .isPrerelease == false)][0].tagName' 2>/dev/null || true)
    fi
fi
if [[ -z "$PREV_TAG" ]]; then
    PREV_TAG=$(curl -sfL -H "Accept: application/vnd.github+json" \
        "https://api.github.com/repos/${REPO}/releases" 2>/dev/null \
        | python3 -c '
import json, sys
try:
    releases = json.load(sys.stdin)
    for r in releases:
        if not r.get("draft") and not r.get("prerelease"):
            print(r.get("tag_name", ""))
            break
except Exception:
    pass
' 2>/dev/null || true)
fi

if [[ -z "$PREV_TAG" ]]; then
    echo "[ERROR] 未能获取到已发布的 Release 版本标签，测试无法进行！" >&2
    exit 1
fi
echo "[*] 目标测试已发布版本: $PREV_TAG"

TMP_DIR=$(mktemp -d -t mirage-interop.XXXXXX)

HTTP_PID=""
SERVER_PID=""
CLIENT_PID=""
SERVER2_PID=""
CLIENT2_PID=""
UDP_ECHO_PID=""

cleanup() {
    local ec=$?
    set +e
    echo "[*] 清理测试进程与临时资源..."
    [[ -n "$CLIENT_PID" ]] && kill "$CLIENT_PID" 2>/dev/null || true
    [[ -n "$SERVER_PID" ]] && kill "$SERVER_PID" 2>/dev/null || true
    [[ -n "$HTTP_PID" ]] && kill "$HTTP_PID" 2>/dev/null || true
    [[ -n "$CLIENT2_PID" ]] && kill "$CLIENT2_PID" 2>/dev/null || true
    [[ -n "$SERVER2_PID" ]] && kill "$SERVER2_PID" 2>/dev/null || true
    [[ -n "$UDP_ECHO_PID" ]] && kill "$UDP_ECHO_PID" 2>/dev/null || true
    wait "$CLIENT_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
    wait "$HTTP_PID" 2>/dev/null || true
    wait "$CLIENT2_PID" 2>/dev/null || true
    wait "$SERVER2_PID" 2>/dev/null || true
    wait "$UDP_ECHO_PID" 2>/dev/null || true
    if [[ -d "$TMP_DIR" ]]; then
        rm -rf "$TMP_DIR"
    fi
    exit "$ec"
}
trap cleanup EXIT INT TERM

# 下载上一版本客户端二进制与 SHA256SUMS
echo "[*] 下载 Release $PREV_TAG 资产 (mirage-rs-amd64 与 SHA256SUMS)..."
download_ok=false
if command -v gh >/dev/null 2>&1; then
    if gh release download "$PREV_TAG" --repo "$REPO" -p "mirage-rs-amd64" -p "SHA256SUMS" -D "$TMP_DIR"; then
        download_ok=true
    fi
fi
if [[ "$download_ok" != true ]]; then
    if curl -sSfL "https://github.com/${REPO}/releases/download/${PREV_TAG}/mirage-rs-amd64" -o "$TMP_DIR/mirage-rs-amd64" \
       && curl -sSfL "https://github.com/${REPO}/releases/download/${PREV_TAG}/SHA256SUMS" -o "$TMP_DIR/SHA256SUMS"; then
        download_ok=true
    fi
fi

if [[ "$download_ok" != true ]]; then
    echo "[ERROR] 下载 Release 资产失败！" >&2
    exit 1
fi

echo "[*] 校验 SHA256SUMS..."
(cd "$TMP_DIR" && sha256sum -c SHA256SUMS --ignore-missing) || {
    echo "[ERROR] SHA256SUMS 校验不匹配！" >&2
    exit 1
}
chmod +x "$TMP_DIR/mirage-rs-amd64"
CLIENT_BIN="$TMP_DIR/mirage-rs-amd64"
echo "[✓] 老版本客户端就绪: $("$CLIENT_BIN" --version)"

# 每次构建当前源码服务端并使用 ./target/release/mirage
echo "[*] 正在编译当前源码服务端 (cargo build --release --bin mirage)..."
cargo build --release --bin mirage
SERVER_BIN="./target/release/mirage"
if [[ ! -x "$SERVER_BIN" ]]; then
    echo "[ERROR] 未能生成服务端二进制: $SERVER_BIN" >&2
    exit 1
fi
echo "[✓] 当前源码服务端就绪: $("$SERVER_BIN" --version)"

# 端口分配与随机密码生成
get_free_port() {
    python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()'
}

HTTP_PORT=$(get_free_port)
SERVER_PORT=$(get_free_port)
SOCKS_PORT=$(get_free_port)

RANDOM_PWD=$(openssl rand -hex 16 2>/dev/null || python3 -c 'import secrets; print(secrets.token_hex(16))')

# 启动本地 HTTP 下载源
mkdir -p "$TMP_DIR/http_root"
PAYLOAD_FILE="$TMP_DIR/http_root/payload.bin"
head -c 8388608 /dev/urandom > "$PAYLOAD_FILE"
EXPECTED_SIZE=$(stat -c%s "$PAYLOAD_FILE")
EXPECTED_SHA=$(sha256sum "$PAYLOAD_FILE" | awk '{print $1}')
echo "[*] 创建测试文件: $EXPECTED_SIZE 字节 (SHA256: $EXPECTED_SHA)"

python3 -m http.server "$HTTP_PORT" --bind 127.0.0.1 --directory "$TMP_DIR/http_root" > "$TMP_DIR/http.log" 2>&1 &
HTTP_PID=$!

for _ in {1..30}; do
    if curl -sf "http://127.0.0.1:${HTTP_PORT}/payload.bin" --head >/dev/null 2>&1; then
        break
    fi
    sleep 0.2
done

# 启动服务端
SERVER_CFG="$TMP_DIR/server_config.json"
cat > "$SERVER_CFG" <<EOF
{
    "schema_version": 1,
    "log_level": "info",
    "inbounds": [
        {
            "type": "mirage_server",
            "tag": "server-in",
            "listen": "127.0.0.1",
            "port": ${SERVER_PORT},
            "password": "${RANDOM_PWD}",
            "camouflage_host": "www.apple.com",
            "allow_local_targets": true
        }
    ],
    "outbounds": [
        {
            "type": "direct",
            "tag": "direct"
        }
    ],
    "routing": {
        "default_outbound": "direct",
        "rules": []
    }
}
EOF

echo "[*] 启动当前源码服务端 (端口: 127.0.0.1:${SERVER_PORT})..."
"$SERVER_BIN" server -c "$SERVER_CFG" > "$TMP_DIR/server.log" 2>&1 &
SERVER_PID=$!

for _ in {1..30}; do
    if python3 -c "import socket; s=socket.socket(); s.connect(('127.0.0.1', ${SERVER_PORT})); s.close()" 2>/dev/null; then
        break
    fi
    sleep 0.2
done

# 启动老版本客户端
CLIENT_CFG="$TMP_DIR/client_config.json"
cat > "$CLIENT_CFG" <<EOF
{
    "schema_version": 1,
    "log_level": "info",
    "inbounds": [
        {
            "type": "socks",
            "tag": "socks-in",
            "listen": "127.0.0.1",
            "port": ${SOCKS_PORT}
        }
    ],
    "outbounds": [
        {
            "type": "mirage",
            "tag": "proxy",
            "server": "127.0.0.1",
            "server_port": ${SERVER_PORT},
            "password": "${RANDOM_PWD}",
            "camouflage_host": "www.apple.com"
        }
    ],
    "routing": {
        "default_outbound": "proxy",
        "rules": []
    }
}
EOF

echo "[*] 启动老版本客户端 (SOCKS 端口: 127.0.0.1:${SOCKS_PORT})..."
"$CLIENT_BIN" client -c "$CLIENT_CFG" > "$TMP_DIR/client.log" 2>&1 &
CLIENT_PID=$!

for _ in {1..30}; do
    if python3 -c "import socket; s=socket.socket(); s.connect(('127.0.0.1', ${SOCKS_PORT})); s.close()" 2>/dev/null; then
        break
    fi
    sleep 0.2
done

# 进行 3 次穿透下载测试
echo "[*] 开始回环互通下载验证 (3 次)..."
for i in 1 2 3; do
    DL_FILE="$TMP_DIR/download_${i}.bin"
    echo "  -> 第 ${i}/3 次下载..."
    if ! curl -sS --fail --max-time 30 --socks5 "127.0.0.1:${SOCKS_PORT}" \
        "http://127.0.0.1:${HTTP_PORT}/payload.bin" -o "$DL_FILE"; then
        echo "[ERROR] 第 ${i} 次下载失败！" >&2
        echo "=== 服务端日志 ===" >&2
        cat "$TMP_DIR/server.log" >&2
        echo "=== 客户端日志 ===" >&2
        cat "$TMP_DIR/client.log" >&2
        exit 1
    fi

    ACTUAL_SIZE=$(stat -c%s "$DL_FILE")
    ACTUAL_SHA=$(sha256sum "$DL_FILE" | awk '{print $1}')
    if [[ "$ACTUAL_SIZE" != "$EXPECTED_SIZE" || "$ACTUAL_SHA" != "$EXPECTED_SHA" ]]; then
        echo "[ERROR] 第 ${i} 次下载校验失败: 尺寸 $ACTUAL_SIZE (预期 $EXPECTED_SIZE), 哈希 $ACTUAL_SHA (预期 $EXPECTED_SHA)" >&2
        exit 1
    fi
    echo "     [✓] 第 ${i} 次下载通过 (大小: $ACTUAL_SIZE 字节, 哈希一致)"
done

echo "[✓] 全部 3 次下载均成功且数据一致！当前服务端与 Release $PREV_TAG 客户端回环互通完全正常。"

# ══════════════════════════════════════════════════════════════════════════
# Phase 2: 跨版本 pfs=true + tls_padding=true TCP 校验 + SOCKS5 UDP 转发校验
# (复用 Phase 1 的 8MB 测试文件与老版本客户端二进制; 另起一套服务端/客户端)
# ══════════════════════════════════════════════════════════════════════════
echo "[*] Phase 2: 启动 pfs+tls_padding 跨版本互通校验..."

SERVER2_PORT=$(get_free_port)
SOCKS2_PORT=$(get_free_port)
UDP_ECHO_PORT=$(get_free_port)

SERVER2_CFG="$TMP_DIR/server2_config.json"
cat > "$SERVER2_CFG" <<EOF
{
    "schema_version": 1,
    "log_level": "info",
    "tuning": {
        "tls_padding": true,
        "block_private_targets": false
    },
    "inbounds": [
        {
            "type": "mirage_server",
            "tag": "server2-in",
            "listen": "127.0.0.1",
            "port": ${SERVER2_PORT},
            "password": "${RANDOM_PWD}",
            "camouflage_host": "www.apple.com",
            "pfs": true,
            "allow_local_targets": true
        }
    ],
    "outbounds": [
        {
            "type": "direct",
            "tag": "direct"
        }
    ],
    "routing": {
        "default_outbound": "direct",
        "rules": []
    }
}
EOF

CLIENT2_CFG="$TMP_DIR/client2_config.json"
cat > "$CLIENT2_CFG" <<EOF
{
    "schema_version": 1,
    "log_level": "info",
    "tuning": {
        "tls_padding": true
    },
    "inbounds": [
        {
            "type": "socks",
            "tag": "socks2-in",
            "listen": "127.0.0.1",
            "port": ${SOCKS2_PORT}
        }
    ],
    "outbounds": [
        {
            "type": "mirage",
            "tag": "proxy2",
            "server": "127.0.0.1",
            "server_port": ${SERVER2_PORT},
            "password": "${RANDOM_PWD}",
            "camouflage_host": "www.apple.com",
            "pfs": true,
            "pool_size": 2
        }
    ],
    "routing": {
        "default_outbound": "proxy2",
        "rules": []
    }
}
EOF

echo "[*] 启动 Phase 2 服务端 (pfs+tls_padding, 端口: 127.0.0.1:${SERVER2_PORT})..."
"$SERVER_BIN" server -c "$SERVER2_CFG" > "$TMP_DIR/server2.log" 2>&1 &
SERVER2_PID=$!

for _ in {1..30}; do
    if python3 -c "import socket; s=socket.socket(); s.connect(('127.0.0.1', ${SERVER2_PORT})); s.close()" 2>/dev/null; then
        break
    fi
    sleep 0.2
done

echo "[*] 启动 Phase 2 老版本客户端 (SOCKS 端口: 127.0.0.1:${SOCKS2_PORT})..."
"$CLIENT_BIN" client -c "$CLIENT2_CFG" > "$TMP_DIR/client2.log" 2>&1 &
CLIENT2_PID=$!

for _ in {1..30}; do
    if python3 -c "import socket; s=socket.socket(); s.connect(('127.0.0.1', ${SOCKS2_PORT})); s.close()" 2>/dev/null; then
        break
    fi
    sleep 0.2
done

# Phase 2 校验 1: 经 pfs+tls_padding 隧道 1 次 8MB TCP 下载, SHA256 一致。
echo "[*] Phase 2 校验 1: pfs+tls_padding 隧道 8MB TCP 下载..."
DL2_FILE="$TMP_DIR/download_pfs.bin"
if ! curl -sS --fail --max-time 60 --socks5 "127.0.0.1:${SOCKS2_PORT}" \
    "http://127.0.0.1:${HTTP_PORT}/payload.bin" -o "$DL2_FILE"; then
    echo "[ERROR] Phase 2 pfs+tls_padding TCP 下载失败！" >&2
    echo "=== Phase 2 服务端日志 ===" >&2
    cat "$TMP_DIR/server2.log" >&2
    echo "=== Phase 2 客户端日志 ===" >&2
    cat "$TMP_DIR/client2.log" >&2
    exit 1
fi
ACTUAL_SIZE2=$(stat -c%s "$DL2_FILE")
ACTUAL_SHA2=$(sha256sum "$DL2_FILE" | awk '{print $1}')
if [[ "$ACTUAL_SIZE2" != "$EXPECTED_SIZE" || "$ACTUAL_SHA2" != "$EXPECTED_SHA" ]]; then
    echo "[ERROR] Phase 2 下载校验失败: 尺寸 $ACTUAL_SIZE2 (预期 $EXPECTED_SIZE), 哈希 $ACTUAL_SHA2 (预期 $EXPECTED_SHA)" >&2
    exit 1
fi
echo "     [✓] Phase 2 8MB TCP 下载通过 (大小: $ACTUAL_SIZE2 字节, 哈希一致)"

# Phase 2 校验 2: SOCKS5 UDP ASSOCIATE 转发 (本地 Python UDP echo 回环)。
UDP_ECHO_PY="$TMP_DIR/udp_echo.py"
cat > "$UDP_ECHO_PY" <<'EOF'
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", int(sys.argv[1])))
while True:
    data, addr = s.recvfrom(65536)
    s.sendto(data, addr)
EOF

UDP_TEST_PY="$TMP_DIR/udp_socks5_test.py"
cat > "$UDP_TEST_PY" <<'EOF'
import socket, struct, sys

socks_port = int(sys.argv[1])
echo_port = int(sys.argv[2])
payload = b"mirage-interop-udp-pfs-padding-probe" * 8

def recvn(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise RuntimeError("connection closed")
        buf += chunk
    return buf

tcp = socket.create_connection(("127.0.0.1", socks_port), timeout=15)
tcp.sendall(b"\x05\x01\x00")
assert recvn(tcp, 2) == b"\x05\x00", "SOCKS5 greeting failed"
# UDP ASSOCIATE (BND 地址让服务端自选)
tcp.sendall(b"\x05\x03\x00\x01" + b"\x00\x00\x00\x00" + b"\x00\x00")
rep = recvn(tcp, 10)
assert rep[0] == 5 and rep[1] == 0, f"UDP ASSOCIATE failed: REP={rep[1]}"
assert rep[2] == 0, "RSV must be 0"
assert rep[3] == 1, f"BND.ATYP must be 0x01 (IPv4), got {rep[3]}"
# 兼容老版本客户端 (v0.17.13 及以前 UDP ASSOCIATE 可能返回 0.0.0.0) 与新版客户端 (127.0.0.1)
assert rep[4:8] in (socket.inet_aton("127.0.0.1"), socket.inet_aton("0.0.0.0")), f"unexpected BND.ADDR: {rep[4:8].hex()}"
relay_port = struct.unpack("!H", rep[8:10])[0]

udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.bind(("127.0.0.1", 0))
udp.settimeout(15)
dgram = b"\x00\x00\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", echo_port) + payload
udp.sendto(dgram, ("127.0.0.1", relay_port))
resp, _ = udp.recvfrom(65536)
assert len(resp) >= 10 + len(payload), f"UDP response too short: {len(resp)}"
assert resp[0:2] == b"\x00\x00", "response RSV must be 0"
assert resp[2] == 0, "response FRAG must be 0"
assert resp[3] == 1, f"response ATYP must be 0x01, got {resp[3]}"
assert resp[10:] == payload, "UDP payload echo mismatch"
print("UDP-OK")
EOF

echo "[*] 启动本地 Python UDP echo 服务 (127.0.0.1:${UDP_ECHO_PORT})..."
python3 "$UDP_ECHO_PY" "$UDP_ECHO_PORT" > "$TMP_DIR/udp_echo.log" 2>&1 &
UDP_ECHO_PID=$!
sleep 0.5

udp_ok=false
for attempt in 1 2 3 4 5; do
    if UDP_OUT=$(python3 "$UDP_TEST_PY" "$SOCKS2_PORT" "$UDP_ECHO_PORT" 2>&1); then
        udp_ok=true
        break
    fi
    echo "  -> UDP 校验第 ${attempt} 次尝试失败, 重试... ($UDP_OUT)"
    sleep 1
done
if [[ "$udp_ok" != true ]]; then
    echo "[ERROR] Phase 2 SOCKS5 UDP 转发校验失败！" >&2
    echo "=== Phase 2 服务端日志 ===" >&2
    cat "$TMP_DIR/server2.log" >&2
    echo "=== Phase 2 客户端日志 ===" >&2
    cat "$TMP_DIR/client2.log" >&2
    echo "=== UDP echo 日志 ===" >&2
    cat "$TMP_DIR/udp_echo.log" >&2
    exit 1
fi
echo "     [✓] Phase 2 SOCKS5 UDP ASSOCIATE 转发通过 (BND.ADDR=127.0.0.1, 载荷原样回环)"

echo "[✓] Phase 2 全部通过: 跨版本 pfs=true + tls_padding=true TCP/UDP 互通正常。"
