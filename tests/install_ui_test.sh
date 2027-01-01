#!/usr/bin/env bash
# install.sh UI helper 单元护甲 (old-coder gauntlet: B1-B4)。
# 零依赖纯 bash。source install.sh (靠 source-guard 不跑 main) 后断言 UI 函数。
# 失败退非零。用法: bash tests/install_ui_test.sh
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INSTALL_SH="${SCRIPT_DIR}/install.sh"
ESC=$'\033'

PASS=0 FAIL=0
ok_()   { PASS=$((PASS+1)); printf '  \033[32mPASS\033[0m %s\n' "$1"; }
bad_()  { FAIL=$((FAIL+1)); printf '  \033[31mFAIL\033[0m %s\n     want: %q\n     got:  %q\n' "$1" "${2-}" "${3-}"; }
eq_()   { if [[ "$2" == "$3" ]]; then ok_ "$1"; else bad_ "$1" "$3" "$2"; fi; }   # name expected actual
has_()  { if [[ "$2" == *"$3"* ]]; then ok_ "$1"; else bad_ "$1" "*$3*" "$2"; fi; }
no_()   { if [[ "$2" != *"$3"* ]]; then ok_ "$1"; else bad_ "$1" "NOT *$3*" "$2"; fi; }
# 在 pty 下 (即 -t 2 为真) 取 _init_color 算出的 USE_COLOR, 使 NO_COLOR 成为唯一变量。
# 非 tty 环境下 USE_COLOR 恒 0, NO_COLOR 分支测不出真伪, 故必须借 pty 隔离。
pty_color() { TERM="${1:-xterm-256color}" script -qec "bash -c 'source \"$INSTALL_SH\"; printf %s \"\$USE_COLOR\"'" /dev/null 2>/dev/null | tr -d '\r\n'; }

# ── B3: source-guard (先验, 因为其余测试都靠 source 安全性) ──────────────
# 安全: 绝不 source 会跑真 main 的东西。用中和 main 的临时副本证明 guard 效果 + 控制可红。
section_b3() {
    echo "[B3] source-guard"
    local tmp_guard tmp_noguard
    tmp_guard=$(mktemp); tmp_noguard=$(mktemp)
    # 中和副本: 无害 main + install.sh 的真实 guard 块
    cat > "$tmp_guard" <<'EOF'
main() { echo "__MAIN_RAN__"; }
if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    main "$@"
fi
EOF
    # 无 guard 变体 (无条件调) —— 证明检测能红 (负向控制)
    cat > "$tmp_noguard" <<'EOF'
main() { echo "__MAIN_RAN__"; }
main "$@"
EOF
    local out_guard out_noguard
    # shellcheck disable=SC1090
    out_guard=$(source "$tmp_guard" 2>&1)
    # shellcheck disable=SC1090
    out_noguard=$(source "$tmp_noguard" 2>&1)
    has_ "B3.ctrl 负向控制: 无 guard → main 运行 (检测可红)" "$out_noguard" "__MAIN_RAN__"
    no_  "B3.1  guard 存在 → source 不跑 main" "$out_guard" "__MAIN_RAN__"
    rm -f "$tmp_guard" "$tmp_noguard"

    # 真 install.sh: source 后不应有 main 的首行输出, 且 _c 可调
    local real_out
    # shellcheck disable=SC1090
    real_out=$(source "$INSTALL_SH" 2>&1; echo "__SOURCED_OK__")
    has_ "B3.2  真 install.sh source 返回成功" "$real_out" "__SOURCED_OK__"
    no_  "B3.3  真 install.sh source 不跑 main (无 init 探测输出)" "$real_out" "检测到 init 系统"
}

# 把真 install.sh 的函数引进本测试 shell (guard 阻止 main; 随后关 -e 免 set -e 干扰)。
load_install() {
    # shellcheck disable=SC1090
    source "$INSTALL_SH"
    set +e +u +o pipefail
}

# ── B1: _c 颜色自动关闭 (tty / NO_COLOR 感知), 配色值不变 ────────────────
section_b1() {
    echo "[B1] _c 颜色门控"
    eq_ "B1.1  USE_COLOR=1 → _c 加 ANSI"        "$(USE_COLOR=1 _c 32 hi)" "${ESC}[32mhi${ESC}[0m"
    eq_ "B1.2  USE_COLOR=0 → _c 纯文本"          "$(USE_COLOR=0 _c 32 hi)" "hi"
    no_ "B1.2b USE_COLOR=0 → 无 ESC 字节"        "$(USE_COLOR=0 _c 31 X)"  "$ESC"
    # B1.3 NO_COLOR 存在即关 (pty 下 -t 2 为真, 隔离出 NO_COLOR 是唯一决定因素)
    eq_ "B1.3  pty + NO_COLOR=1 → 0"      "$(NO_COLOR=1  pty_color)" "0"
    eq_ "B1.3b pty + NO_COLOR='' → 0"     "$(NO_COLOR="" pty_color)" "0"
    # B1.6 pty + 未设 NO_COLOR → 1 (开色正路的正向检测); B1.7 TERM=dumb → 0
    eq_ "B1.6  pty + 未设 NO_COLOR → 1"   "$(unset NO_COLOR; pty_color)" "1"
    eq_ "B1.7  pty + TERM=dumb → 0"       "$(unset NO_COLOR; pty_color dumb)" "0"
    # B1.4 stderr 非 tty → 关 (fd2 指到 /dev/null 即非 tty; 本测试进程本身即非 tty)
    if ( unset NO_COLOR; _init_color 2>/dev/null; [[ "${USE_COLOR:-x}" == 0 ]] ); then ok_ "B1.4  stderr 非 tty → USE_COLOR=0"; else bad_ "B1.4  stderr 非 tty → USE_COLOR=0" 0 "?"; fi
    # B1.5 配色值不变 (UTF-8 字形)
    eq_ "B1.5a info=36"  "$(LC_ALL=C.UTF-8 USE_COLOR=1 info X 2>&1)"  "  ${ESC}[36m›${ESC}[0m X"
    eq_ "B1.5b ok=32"    "$(LC_ALL=C.UTF-8 USE_COLOR=1 ok X 2>&1)"    "  ${ESC}[32m✓${ESC}[0m X"
    eq_ "B1.5c warn=33"  "$(LC_ALL=C.UTF-8 USE_COLOR=1 warn X 2>&1)"  "  ${ESC}[33m!${ESC}[0m X"
    has_ "B1.5d title=1;35" "$(LC_ALL=C.UTF-8 USE_COLOR=1 title T 2>&1)" "${ESC}[1;35m"
}

# ── B2: ask_choice 默认项标记 (渲染与 IO 分离; 测纯渲染函数) ─────────────
section_b2() {
    echo "[B2] _render_choice 默认标记与说明"
    local out; out=$(USE_COLOR=0 _render_choice "选操作" A B C 2>&1)
    has_ "B2.1  第 1 项标 (默认)"     "$out" "1) A (默认)"
    no_  "B2.2  第 2 项不带 (默认)"   "$(printf '%s\n' "$out" | grep '2)')" "(默认)"
    has_ "B2.3a 选项 3 正常渲染"      "$out" "3) C"
    local tab_out; tab_out=$(USE_COLOR=0 _render_choice "选形态" $'完整版\t含分流与看板' $'轻量版\t纯转发' 2>&1)
    has_ "B2.4  TAB 说明渲染"         "$tab_out" "1) 完整版 - 含分流与看板 (默认)"
}

# ── B4: UI v2 格式契约与组件 (回归护甲, USE_COLOR=0 看结构) ─────────────
section_b4() {
    echo "[B4] UI v2 格式契约"
    eq_ "B4.1a info → › (UTF-8)"  "$(LC_ALL=C.UTF-8 USE_COLOR=0 info hi 2>&1)"  "  › hi"
    eq_ "B4.1b ok → ✓ (UTF-8)"    "$(LC_ALL=C.UTF-8 USE_COLOR=0 ok hi 2>&1)"    "  ✓ hi"
    eq_ "B4.1c warn → !"          "$(LC_ALL=C.UTF-8 USE_COLOR=0 warn hi 2>&1)"  "  ! hi"
    eq_ "B4.1d ASCII 降级 info"   "$(LC_ALL=C LANG=C TERM_PROGRAM='' UI_CHARMAP_UTF8=0 USE_COLOR=0 info hi 2>&1)" "  > hi"
    eq_ "B4.1e ASCII 降级 ok"     "$(LC_ALL=C LANG=C TERM_PROGRAM='' UI_CHARMAP_UTF8=0 USE_COLOR=0 ok hi 2>&1)"   "  + hi"
    local ec; (USE_COLOR=0 err boom 2>/dev/null); ec=$?
    eq_ "B4.2  err 退出码=1"  "$ec" "1"
    eq_ "B4.2b err → ✗"       "$(LC_ALL=C.UTF-8 USE_COLOR=0 bash -c "source '$INSTALL_SH'; err boom" 2>&1 || true)" "  ✗ boom"
    local t; t=$(LC_ALL=C.UTF-8 USE_COLOR=0 title T 2>&1)
    has_ "B4.3a title 含 ◆ 标记与标题" "$t" "◆ T"
    has_ "B4.3b title 含 ─ 分隔线"     "$t" "────"
    no_  "B4.3c USE_COLOR=0 时 title 无转义码" "$t" "${ESC}["
    local sec; sec=$(LC_ALL=C.UTF-8 USE_COLOR=0 section S 2>&1)
    has_ "B4.4  section 含 ◇ 标题" "$sec" "◇ S"
    no_  "B4.4b USE_COLOR=0 时 section 无转义码" "$sec" "${ESC}["
    eq_  "B4.5  note 原样逐行输出" "$(printf '  a\n  b\n' | USE_COLOR=0 note 2>&1)" "$(printf '  a\n  b')"
    has_ "B4.5b USE_COLOR=1 时 note 为暗色" "$(echo x | USE_COLOR=1 note 2>&1)" "${ESC}[2m"

    # UI v2 新增组件: phase / kv / summary_box / mask_secret / run_step
    local ph; ph=$(LC_ALL=C.UTF-8 USE_COLOR=0 bash -c "source '$INSTALL_SH'; PHASE_TOTAL=3; phase 第一步; phase 第二步" 2>&1)
    has_ "B4.6a phase 步骤编号 [1/3]" "$ph" "[1/3] 第一步"
    has_ "B4.6b phase 递增 [2/3]"     "$ph" "[2/3] 第二步"
    local sb; sb=$(LC_ALL=C.UTF-8 USE_COLOR=0 summary_box "测试摘要" "端口" "443" "协议" "v0.19" 2>&1)
    has_ "B4.7a summary_box 含标题" "$sb" "┌ 测试摘要"
    has_ "B4.7b summary_box 含键值" "$sb" "│ 端口"
    has_ "B4.7c summary_box 含底线" "$sb" "└────"
    eq_  "B4.8a mask_secret 长串脱敏" "$(mask_secret "abcdefgh1234")" "ab****34"
    eq_  "B4.8b mask_secret 短串全遮" "$(mask_secret "1234567")"      "****"
    local kv_out; kv_out=$(LC_ALL=C.UTF-8 USE_COLOR=0 kv ok "Init" "systemd" 2>&1)
    has_ "B4.9  kv 状态行渲染" "$kv_out" "✓ Init"
    local rs_out; rs_out=$(LC_ALL=C.UTF-8 USE_COLOR=0 run_step "测试步骤" true 2>&1)
    has_ "B4.10 run_step 非交互回退" "$rs_out" "测试步骤..."
}

# ── B5: 服务端上游出口改写 (apply_server_upstream / server_upstream_summary) ──
section_b5() {
    echo "[B5] 服务端上游出口改写"
    command -v python3 >/dev/null 2>&1 || { echo "  SKIP (无 python3)"; return; }
    local d full lite out
    d=$(mktemp -d); full="$d/config_server.json"; lite="$d/lite_server.json"
    cat > "$full" <<'JSON'
{ "inbounds": [
    { "type": "mirage_server", "tag": "t", "port": 443, "password": "p" },
    { "type": "mirage_server", "tag": "q", "port": 443, "password": "p", "transport": "quic" },
    { "type": "socks", "tag": "s", "port": 1080 } ] }
JSON
    printf '{ "port": 443, "password": "p" }\n' > "$lite"
    local ss='{ "type": "shadowsocks", "server": "192.0.2.1", "server_port": 8388, "password": "x", "method": "aes-256-gcm", "udp": "block" }'
    local wg='{ "type": "wireguard", "private_key": "a", "peer_public_key": "b", "endpoint": "198.51.100.1:51820", "address": "10.0.0.2", "mtu": 1420, "udp": "tunnel" }'

    has_ "B5.1  初始无上游 → 直连" "$(server_upstream_summary "$full")" "直连"
    eq_  "B5.2  完整版只改 TCP mirage_server 入站 (1 个)" "$(apply_server_upstream "$full" "$ss")" "1"
    out=$(python3 -c 'import json,sys; ib=json.load(open(sys.argv[1]))["inbounds"]; print([("upstream" in i) for i in ib])' "$full")
    eq_  "B5.3  QUIC / socks 入站不被写入上游" "$out" "[True, False, False]"
    has_ "B5.4  摘要显示 SS 上游" "$(server_upstream_summary "$full")" "Shadowsocks 192.0.2.1:8388"
    eq_  "B5.5  改写后文件权限 600" "$(stat -c %a "$full")" "600"
    apply_server_upstream "$full" "$wg" >/dev/null
    has_ "B5.6  替换为 WG 上游" "$(server_upstream_summary "$full")" "WireGuard 198.51.100.1:51820"
    apply_server_upstream "$full" "" >/dev/null
    has_ "B5.7  空串 → 移除上游恢复直连" "$(server_upstream_summary "$full")" "直连"
    eq_  "B5.8  轻量版写顶层" "$(apply_server_upstream "$lite" "$ss")" "1"
    out=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["upstream"]["server"])' "$lite")
    eq_  "B5.9  轻量版顶层 upstream 落盘" "$out" "192.0.2.1"
    printf '{ "inbounds": [ { "type": "mirage_server", "transport": "quic" } ] }\n' > "$d/q.json"
    apply_server_upstream "$d/q.json" "$ss" >/dev/null 2>&1
    eq_  "B5.10 无可配入站 → 非零退出" "$?" "1"
    no_  "B5.11 无可配入站 → 文件不动" "$(cat "$d/q.json")" "upstream"

    # ── 新增: 迁移旧入站 upstream ──
    apply_server_upstream "$full" "$ss" >/dev/null
    eq_  "B5.12 迁移旧入站 upstream 成功" "$(server_migrate_legacy_upstream "$full")" "1"
    out=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print([("upstream" in i) for i in d["inbounds"]])' "$full")
    eq_  "B5.13 迁移后入站不再包含 upstream" "$out" "[False, False, False]"
    out=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d["routing"]["default_outbound"])' "$full")
    eq_  "B5.14 迁移后默认出站不变 (其它入站行为保持)" "$out" "direct"
    out=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d["routing"]["rules"][0])' "$full")
    eq_  "B5.14b 迁移为按入站 tag 的前插规则" "$out" "{'inbound': ['t'], 'outbound': 'ss-up'}"

    # ── 新增: 顶层出站增删与规则管理 ──
    local wg_ob='{ "type": "wireguard", "tag": "wg-up", "private_key": "a", "peer_public_key": "b", "endpoint": "198.51.100.1:51820", "address": "10.0.0.2", "mtu": 1420, "udp": "tunnel" }'
    server_add_outbound "$full" "$wg_ob" >/dev/null
    out=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print([o["tag"] for o in d["outbounds"]])' "$full")
    has_ "B5.15 新增 WG 顶层出站成功" "$out" "wg-up"

    server_set_default_outbound "$full" "wg-up" >/dev/null
    out=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d["routing"]["default_outbound"])' "$full")
    eq_  "B5.16 设置默认出站成功" "$out" "wg-up"

    local rule='{ "domain_suffix": ["example.com"], "outbound": "wg-up" }'
    server_add_rule "$full" "$rule" >/dev/null
    out=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(len(d["routing"]["rules"]))' "$full")
    eq_  "B5.17 新增分流规则成功 (迁移规则 + 新规则)" "$out" "2"

    server_remove_outbound "$full" "wg-up" >/dev/null
    out=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print([o["tag"] for o in d["outbounds"]])' "$full")
    no_  "B5.18 删除出站成功" "$out" "wg-up"
    out=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d["routing"]["default_outbound"])' "$full")
    eq_  "B5.19 引用被删出站的 default 自动回退为 direct" "$out" "direct"
    out=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(len(d["routing"]["rules"]))' "$full")
    eq_  "B5.20 引用被删出站的规则自动被清理 (只剩迁移规则)" "$out" "1"

    # ── 新增: 密码与密钥自动生成 ──
    local psk_32
    psk_32=$(generate_wg_psk)
    eq_  "B5.21 generate_wg_psk 生成 32 字节 base64" "${#psk_32}" "44"
    local ss_pw_32 ss_pw_16
    ss_pw_32=$(generate_ss_password 32)
    eq_  "B5.22 generate_ss_password 32 生成 44 字符" "${#ss_pw_32}" "44"
    ss_pw_16=$(generate_ss_password 16)
    eq_  "B5.23 generate_ss_password 16 生成 24 字符" "${#ss_pw_16}" "24"

    # ── stage_and_commit: 校验不过时正式配置一字不动; 通过才替换并留 .bak ──
    local sc="$d/stage.json" fake="$d/fake-check"
    printf '{ "inbounds": [ { "type": "mirage_server", "tag": "t" } ] }\n' > "$sc"
    local before; before=$(cat "$sc")
    printf '#!/bin/sh\nexit 1\n' > "$fake"; chmod +x "$fake"
    BIN_PATH="$fake" stage_and_commit "$sc" server_set_default_outbound "x" >/dev/null 2>&1
    eq_  "B5.24 check 失败 → 返回 2" "$?" "2"
    eq_  "B5.25 check 失败 → 正式配置不变" "$(cat "$sc")" "$before"
    printf '#!/bin/sh\nexit 0\n' > "$fake"
    BIN_PATH="$fake" stage_and_commit "$sc" server_set_default_outbound "x" >/dev/null 2>&1
    eq_  "B5.26 check 通过 → 返回 0" "$?" "0"
    has_ "B5.27 通过后已写入" "$(cat "$sc")" '"default_outbound": "x"'
    eq_  "B5.28 通过后留 .bak 为原内容" "$(cat "$sc.bak")" "$before"
    eq_  "B5.29 无残留临时文件" "$(ls "$d" | grep -c 'stage.json.new')" "0"
    server_add_outbound "$sc" '{ "type": "block", "tag": "direct" }' >/dev/null 2>&1
    eq_  "B5.30 不允许覆盖 direct 出站" "$?" "1"
    server_remove_outbound "$sc" "direct" >/dev/null 2>&1
    eq_  "B5.31 不允许删除 direct 出站" "$?" "1"

    rm -rf "$d"
}

# ── B6: 内嵌 python 可编译 / brutal 版本 / wg 配置导入 / tag 去重 / 入口绑定 ──
section_b6() {
    echo "[B6] 安装脚本辅助函数"
    # 内嵌在 bash 单引号里的 python 段: 按 bash 实际传入的内容截取, 必须能编译
    # (代码里出现单引号会让 bash 提前截断字符串, 曾导致菜单 9 SyntaxError)
    local bad
    bad=$(python3 - "$INSTALL_SH" <<'PY'
import re, sys
s = open(sys.argv[1]).read()
bad = []
for m in re.finditer(r"python3 -c '", s):
    st = m.end(); en = s.index("'", st)
    try:
        compile(s[st:en], "blk", "exec")
    except SyntaxError as e:
        bad.append("install.sh:%d %s" % (s[:st].count("\n") + 1, e.msg))
print(";".join(bad))
PY
)
    eq_ "B6.1  内嵌 python 段全部可编译" "$bad" ""

    eq_ "B6.2  dkms 新格式取最高版本" \
        "$(printf 'tcp-brutal/1.0.2, 5.10.0-45-amd64, x86_64: installed\ntcp-brutal/1.0.3, 5.10.0-45-amd64, x86_64: installed\n' | parse_dkms_brutal_version)" "1.0.3"
    eq_ "B6.3  dkms 旧格式" "$(printf 'tcp-brutal, 1.0.3, 5.10.0, x86_64: installed\n' | parse_dkms_brutal_version)" "1.0.3"
    eq_ "B6.4  未完成安装 (added) 不算" "$(printf 'tcp-brutal/1.0.3: added\n' | parse_dkms_brutal_version)" ""

    local d; d=$(mktemp -d)
    cat > "$d/wgcf.conf" <<'CONF'
[Interface]
PrivateKey = cDFhUkZpZ2pQbE1UZ0x0YktTQUpqV3hXWnRiQWdSOWE=
Address = 2001:db8::2/128, 172.16.0.2/32
DNS = 2001:db8::53, 192.0.2.53
MTU = 1280
[Peer]
PublicKey = YlZ4cUxyTXZ4YXdYVXZsRWpZZ0NaT0lMZFJ1bW5jSmw=
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = engage.example.com:2408
PersistentKeepalive = 25
CONF
    local ob
    ob=$(wg_conf_to_outbound "$d/wgcf.conf")
    eq_ "B6.5  wg 配置导入: 退出码 0" "$?" "0"
    local got
    got=$(python3 -c 'import json,sys; o=json.loads(sys.argv[1]); print(o["address"], o["dns"], o["mtu"], o["endpoint"], o["persistent_keepalive"], o["private_key"][-1])' "$ob")
    eq_ "B6.6  取 IPv4 地址 / IPv4 DNS / MTU / 域名端点 / keepalive / 私钥保留 =" "$got" "172.16.0.2 192.0.2.53 1280 engage.example.com:2408 25 ="
    grep -v '^Endpoint' "$d/wgcf.conf" > "$d/noep.conf"
    wg_conf_to_outbound "$d/noep.conf" >/dev/null 2>&1
    eq_ "B6.7  缺 Endpoint → 失败" "$?" "1"

    eq_ "B6.8  unique_tag 不冲突原样" "$(unique_tag wg-up ss-up)" "wg-up"
    eq_ "B6.9  unique_tag 冲突递增" "$(unique_tag wg-up wg-up wg-up-2)" "wg-up-3"
    eq_ "B6.10 unique_tag 不取 direct" "$(unique_tag direct)" "direct-2"

    local cfg="$d/srv.json"
    printf '{ "inbounds": [ { "type": "mirage_server", "tag": "in-a" } ], "routing": { "default_outbound": "direct", "rules": [ { "domain_suffix": ["x.example"], "outbound": "direct" } ] } }\n' > "$cfg"
    server_bind_inbound "$cfg" in-a wg-up >/dev/null
    eq_ "B6.11 绑定前插到最前" "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["routing"]["rules"][0])' "$cfg")" "{'inbound': ['in-a'], 'outbound': 'wg-up'}"
    server_bind_inbound "$cfg" in-a ss-up >/dev/null
    eq_ "B6.12 重复绑定替换而非叠加" "$(python3 -c 'import json,sys; r=json.load(open(sys.argv[1]))["routing"]["rules"]; print(len(r), r[0]["outbound"])' "$cfg")" "2 ss-up"
    server_bind_inbound "$cfg" in-a "" >/dev/null
    eq_ "B6.13 解除绑定只删绑定规则" "$(python3 -c 'import json,sys; r=json.load(open(sys.argv[1]))["routing"]["rules"]; print(len(r), r[0]["outbound"])' "$cfg")" "1 direct"
    rm -rf "$d"
}

section_b7() {
    echo "[B7] 客户端多节点导入与建组"
    local d; d=$(mktemp -d)
    local cfg="$d/config_client.json"
    cat > "$cfg" <<'EOF'
{
    "outbounds": [
        { "type": "mirage", "tag": "proxy", "server": "192.0.2.1", "server_port": 443, "password": "p", "camouflage_host": "example.com" },
        { "type": "direct", "tag": "direct" }
    ],
    "routing": { "default_outbound": "proxy", "rules": [] }
}
EOF

    # 桩二进制: 模拟 mirage-rs import -c <cfg> <uri>
    local mock_bin="$d/mock_mirage"
    cat > "$mock_bin" <<'EOF'
#!/usr/bin/env bash
cfg=""
uri=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        -c) cfg="$2"; shift 2 ;;
        *) uri="$1"; shift ;;
    esac
done
python3 -c '
import json, sys
p = sys.argv[1]
d = json.load(open(p))
d["outbounds"].insert(0, {"type": "selector", "tag": "select", "outbounds": ["auto", "proxy", "node2"]})
d["outbounds"].insert(1, {"type": "urltest", "tag": "auto", "outbounds": ["proxy", "node2"]})
d["outbounds"].append({"type": "mirage", "tag": "node2", "server": "192.0.2.2", "server_port": 443, "password": "p", "camouflage_host": "example.com"})
d["routing"]["default_outbound"] = "select"
with open(p, "w") as f:
    json.dump(d, f)
' "$cfg"
EOF
    chmod +x "$mock_bin"

    local old_bin="$BIN_PATH"
    BIN_PATH="$mock_bin"

    # 模拟输入: 第一次添加 (y), 粘贴 mirage:// 串, 第二次不再添加 (n)
    local test_run
    test_run=$(
        ask_yn() {
            if [[ "${ASK_YN_CALLS:-0}" -eq 0 ]]; then
                ASK_YN_CALLS=1
                return 0
            else
                return 1
            fi
        }
        ask() {
            echo "mirage://secret@192.0.2.2:443?sni=example.com"
        }
        client_import_additional_nodes "$cfg" 2>&1
    )
    BIN_PATH="$old_bin"

    local def_ob
    def_ob=$(python3 -c 'import json; print(json.load(open("'$cfg'"))["routing"]["default_outbound"])')
    eq_ "B7.1  多节点导入完成并更新默认出站为 select" "$def_ob" "select"

    local has_auto
    has_auto=$(python3 -c 'import json; obs=[o["tag"] for o in json.load(open("'$cfg'"))["outbounds"]]; print("yes" if "auto" in obs and "select" in obs else "no")')
    eq_ "B7.2  配置中包含 auto 和 select 出站组" "$has_auto" "yes"

    # B7.3 import 失败 (桩返回 1) 不能让 set -e 中断安装, 循环照常结束
    printf '#!/usr/bin/env bash\nexit 1\n' > "$mock_bin"
    BIN_PATH="$mock_bin"
    local rc=0
    ( set -e
      ask_yn() { if [[ -z "${_once:-}" ]]; then _once=1; return 0; fi; return 1; }
      ask() { echo "mirage://secret@192.0.2.3:443?sni=example.com"; }
      client_import_additional_nodes "$cfg" 2>/dev/null
      echo reached ) > "$d/out" || rc=$?
    BIN_PATH="$old_bin"
    eq_ "B7.3  import 失败不中断安装 (set -e 下继续)" "$rc:$(cat "$d/out")" "0:reached"

    rm -rf "$d"
}

section_b8() {
    echo "[B8] 磁盘空间检查与 journald 上限建议"
    local out rc

    # B8.1 空间充足 (>=256MB) → 静默返回 0
    rc=0
    out=$(check_disk_space "/" 512 2>&1) || rc=$?
    eq_ "B8.1  磁盘 >=256MB 静默通过" "$rc:${out}" "0:"

    # B8.2 空间偏低 (64..255MB) → 告警但返回 0
    rc=0
    out=$(check_disk_space "/" 128 2>&1) || rc=$?
    eq_ "B8.2  磁盘 128MB 返回 0 并告警" "$rc:$(grep -c 'journalctl' <<<"$out")" "0:1"

    # B8.3 空间严重不足 (<64MB) → 返回 1 阻止写入
    rc=0
    out=$(check_disk_space "/" 32 2>&1) || rc=$?
    eq_ "B8.3  磁盘 32MB 返回 1 拦截" "$rc:$(grep -c '严重不足' <<<"$out")" "1:1"

    # B8.4 journald 未配 SystemMaxUse (仅注释行) → 打印建议
    local d; d=$(mktemp -d)
    mkdir -p "$d/journald.conf.d"
    printf '[Journal]\n#SystemMaxUse=\n' > "$d/journald.conf"
    out=$(journald_limit_hint "$d" 2>&1)
    eq_ "B8.4  journald 未设上限时输出 SystemMaxUse 建议" "$(grep -c 'SystemMaxUse=200M' <<<"$out")" "1"

    # B8.5 journald.conf 已设 SystemMaxUse → 静默
    printf '[Journal]\nSystemMaxUse=200M\n' > "$d/journald.conf"
    out=$(journald_limit_hint "$d" 2>&1)
    eq_ "B8.5  journald.conf 已设上限时静默" "$out" ""

    # B8.6 journald.conf.d/*.conf 已设 SystemMaxUse → 静默
    printf '[Journal]\n#SystemMaxUse=\n' > "$d/journald.conf"
    printf '[Journal]\nSystemMaxUse=100M\n' > "$d/journald.conf.d/limit.conf"
    out=$(journald_limit_hint "$d" 2>&1)
    eq_ "B8.6  journald.conf.d 已设上限时静默" "$out" ""

    rm -rf "$d"
}

# ── B9: 配置构建层 (mirage-rs init 接入 + legacy 回退) ──────────────────────────────────────────────────
section_b9() {
    echo "[B9] 配置构建层"
    local d; d=$(mktemp -d)

    # B9.1/2 模块探测: 缺失 / 不支持 init 的二进制 → 不可用; 支持 init --help → 可用
    ( BIN_PATH="$d/none"; INIT_SUPPORTED=""; mirage_init_supported ) && bad_ "B9.1  二进制不存在 → init 不可用" no yes || ok_ "B9.1  二进制不存在 → init 不可用"
    printf '#!/bin/sh\nexit 1\n' > "$d/old"; chmod +x "$d/old"
    ( BIN_PATH="$d/old"; INIT_SUPPORTED=""; mirage_init_supported ) && bad_ "B9.2a 旧二进制 (init --help 失败) → 不可用" no yes || ok_ "B9.2a 旧二进制 (init --help 失败) → 不可用"
    printf '#!/bin/sh\nexit 0\n' > "$d/new"; chmod +x "$d/new"
    if ( BIN_PATH="$d/new"; INIT_SUPPORTED=""; mirage_init_supported ); then ok_ "B9.2b 新二进制 (init --help 成功) → 可用"; else bad_ "B9.2b 新二进制 → 可用" yes no; fi

    # B9.3 legacy 回退: 旧二进制时仍能产出合法 JSON 配置, 且权限 600
    (
        BIN_PATH="$d/old"; INIT_SUPPORTED=""; ETC_DIR="$d/etc-legacy"; LOG_DIR="$d/log"; mkdir -p "$ETC_DIR"
        port=443; pwd='p"w\d'; sni=www.example.com; brutal_line=""; pfs_line=""
        outbound_list='[{"type":"direct","tag":"direct"}]'; routing_default=direct; routing_rules='[]'
        server_gui_enabled=false; server_gui_listen=127.0.0.1:9090; server_gui_token_line=""; log_str=info
        write_server_config "$ETC_DIR/config_server.json" 2>/dev/null
    )
    if command -v python3 >/dev/null 2>&1; then
        eq_ "B9.3  legacy 回退产出合法 JSON 且口令往返" \
            "$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["inbounds"][0]["password"])' "$d/etc-legacy/config_server.json" 2>&1)" 'p"w\d'
    fi
    eq_ "B9.3b legacy 回退配置权限 600" "$(stat -c %a "$d/etc-legacy/config_server.json" 2>/dev/null)" "600"

    # B9.4+ 需要真实二进制 (环境变量 MIRAGE_TEST_BIN 或 target/{debug,release}/mirage); 找不到则跳过
    local real="${MIRAGE_TEST_BIN:-}"
    [[ -z "$real" && -x "$SCRIPT_DIR/target/release/mirage" ]] && real="$SCRIPT_DIR/target/release/mirage"
    [[ -z "$real" && -x "$SCRIPT_DIR/target/debug/mirage" ]] && real="$SCRIPT_DIR/target/debug/mirage"
    if [[ -z "$real" ]] || ! "$real" init --help >/dev/null 2>&1; then
        echo "  SKIP B9.4+ (未找到带 init 子命令的 mirage 二进制; 可设 MIRAGE_TEST_BIN)"
        rm -rf "$d"; return
    fi
    local etc="$d/etc"; mkdir -p "$etc"

    # B9.4 server: 特殊字符口令安全往返 + cap_negotiation 默认开 + 0600 + 通过 check
    (
        BIN_PATH="$real"; INIT_SUPPORTED=""; ETC_DIR="$etc"; STATE_DIR="$d/var"; LOG_DIR="$d/log"
        port=8443; pwd='Zx9"q\$(id)`w-0123456789abcdef'; sni=www.example.com; brutal_rate_mbps=0; pfs_enabled=1
        cap_neg_bool=true; log_str=warn; server_gui_enabled=false; server_gui_listen=127.0.0.1:9090; server_gui_token=-
        routing_default=direct; routing_rules='[]'; up_objs=""
        write_server_config "$etc/config_server.json" 2>/dev/null
    )
    local sj="$etc/config_server.json"
    eq_ "B9.4a server 配置权限 600" "$(stat -c %a "$sj" 2>/dev/null)" "600"
    has_ "B9.4b server 默认开启 cap_negotiation" "$(cat "$sj" 2>/dev/null)" '"cap_negotiation": true'
    no_  "B9.4c server 不写静态 tls_padding (由能力协商动态开启)" "$(cat "$sj" 2>/dev/null)" '"tls_padding"'
    has_ "B9.4d server 开启 PFS" "$(cat "$sj" 2>/dev/null)" '"pfs": true'
    if command -v python3 >/dev/null 2>&1; then
        eq_ "B9.4e server 特殊字符口令完整往返" \
            "$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["inbounds"][0]["password"])' "$sj" 2>&1)" 'Zx9"q\$(id)`w-0123456789abcdef'
    fi
    eq_ "B9.4f server 配置通过 mirage check" "$("$real" check -c "$sj" >/dev/null 2>&1; echo $?)" "0"

    # B9.5 server 关闭 cap_negotiation → 不写该字段 (与 v0.15~v0.18 客户端互通)
    (
        BIN_PATH="$real"; INIT_SUPPORTED=""; ETC_DIR="$etc"; STATE_DIR="$d/var"; LOG_DIR="$d/log"
        port=8443; pwd='plain-password-0123456789abcdef'; sni=www.example.com; brutal_rate_mbps=0; pfs_enabled=0
        cap_neg_bool=false; log_str=info; server_gui_enabled=true; server_gui_listen=0.0.0.0:9090; server_gui_token=tok0123456789abcdef
        routing_default=direct; routing_rules='[]'; up_objs=""
        write_server_config "$etc/config_server2.json" 2>/dev/null
    )
    no_  "B9.5a cap_negotiation=false → 不写该字段" "$(cat "$etc/config_server2.json" 2>/dev/null)" 'cap_negotiation'
    has_ "B9.5b GUI token 写入" "$(cat "$etc/config_server2.json" 2>/dev/null)" '"token": "tok0123456789abcdef"'

    # B9.6 client (本地代理 + cn 分流 + 入站认证)
    (
        BIN_PATH="$real"; INIT_SUPPORTED=""; ETC_DIR="$etc"; STATE_DIR="$d/var"; LOG_DIR="$d/log"
        srv_host=203.0.113.10; srv_port=443; pwd='client-password-0123456789abcdef'; sni=www.example.com
        log_str=info; pool_size=50; inbound_listen=0.0.0.0; inbound_port=1080; ib_user=mirage; ib_auth_pair='mirage:pa:ss'
        client_gui_listen=127.0.0.1:9090; client_gui_enabled=false; client_gui_token=-; udp_mux_bool=true
        pfs_line=""; cht_line=""; routing_preset=1; CLIENT_IS_GATEWAY=false
        write_client_config "$etc/config_client.json" 2>/dev/null
    )
    local cj="$etc/config_client.json"
    eq_ "B9.6a client 配置通过 mirage check" "$("$real" check -c "$cj" >/dev/null 2>&1; echo $?)" "0"
    has_ "B9.6b client 入站认证写入 (口令含冒号不被截断)" "$(cat "$cj" 2>/dev/null)" '"password": "pa:ss"'
    has_ "B9.6c client UDP mux 开启" "$(cat "$cj" 2>/dev/null)" '"udp_mux": true'

    # B9.7 client 用户名含 ':' → 拒绝 (避免 user:pass 拆分歧义)
    local rc
    rc=$( ( BIN_PATH="$real"; INIT_SUPPORTED=""; ib_user='a:b'; write_client_config "$etc/x.json" >/dev/null 2>&1 ); echo $? )
    eq_ "B9.7  代理用户名含 ':' 被拒绝" "$([[ "$rc" != 0 ]] && echo rejected || echo accepted)" "rejected"

    rm -rf "$d"
}

echo "== install.sh UI 护甲 =="
section_b3
load_install
section_b1
section_b2
section_b4
section_b5
section_b6
section_b7
section_b8
section_b9
echo "----"
printf 'PASS=%d FAIL=%d\n' "$PASS" "$FAIL"
[[ "$FAIL" -eq 0 ]]
