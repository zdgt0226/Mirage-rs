#!/usr/bin/env bash
# Mirage-rs 一键安装与配置向导
# 完全遵循 FHS 标准，自动编译并部署到系统目录
set -euo pipefail

# ──────────────────────────────────────────────────────────────────────────────
# 基础 UI 工具 (UI v2)
#
# 设计参考 pi 安装脚本 (pi.dev/install.sh) 与 rustup / uv 一类现代安装器:
#   - 渐进增强: 有 tty + UTF-8 + 彩色 → 方向键菜单 / 单键确认 / spinner / 步骤编号;
#     管道、重定向、NO_COLOR、TERM=dumb、MIRAGE_PLAIN=1 → 纯文本逐行问答, 输出不含转义码;
#   - 交互后折叠: 菜单 / 确认选完后折叠成一行 `✓ 问题 › 答案`, 屏幕只留结论, 不留垃圾;
#   - 安全收尾: 隐藏光标的任何路径 (正常 / Ctrl+C / 报错) 都由 EXIT trap 恢复终端状态。
# 颜色门控: stderr 是 tty 且未设 NO_COLOR 才上色 (no-color.org: NO_COLOR 存在即生效)。
# ──────────────────────────────────────────────────────────────────────────────
USE_COLOR=1
UI_CURSOR_HIDDEN=0
UI_CHARMAP_UTF8=0
_init_color() {
    if [[ -t 2 && -z "${NO_COLOR+x}" && "${TERM:-}" != dumb ]]; then USE_COLOR=1; else USE_COLOR=0; fi
}
_init_color
# locale 变量没写 UTF-8 时再问一次 `locale charmap` (部分 VPS 的 LANG 为空但系统是 UTF-8)。
if [[ "$(LC_ALL='' locale charmap 2>/dev/null || true)" == UTF-8 ]]; then UI_CHARMAP_UTF8=1; fi
_c() {
    if [[ "${USE_COLOR:-1}" == 1 ]]; then printf "\033[%sm%s\033[0m" "$1" "$2"; else printf "%s" "$2"; fi
}
# Unicode 终端判定 (pi 同款: locale 含 UTF-8, 或已知的 UTF-8 终端程序)。
_unicode() {
    case "${LC_ALL:-${LC_CTYPE:-${LANG:-}}}" in
        *UTF-8*|*utf-8*|*UTF8*|*utf8*) return 0 ;;
    esac
    case "${TERM_PROGRAM:-}" in
        Apple_Terminal|iTerm.app|vscode|WezTerm) return 0 ;;
    esac
    [[ "$UI_CHARMAP_UTF8" == 1 ]]
}
# 字形表: 一处定义, 全局一致; 非 Unicode 终端降级为 ASCII。
_glyph() {
    if _unicode; then
        case $1 in
            info) printf '›' ;; ok) printf '✓' ;; warn) printf '!' ;; err) printf '✗' ;;
            ask) printf '?' ;; ptr) printf '❯' ;; mark) printf '◆' ;; sub) printf '◇' ;;
            rule) printf '─' ;; tl) printf '┌' ;; bar) printf '│' ;; bl) printf '└' ;; dot) printf '·' ;;
        esac
    else
        case $1 in
            info) printf '>' ;; ok) printf '+' ;; warn) printf '!' ;; err) printf 'x' ;;
            ask) printf '?' ;; ptr) printf '>' ;; mark) printf '*' ;; sub) printf '-' ;;
            rule) printf -- '-' ;; tl) printf '+' ;; bar) printf '|' ;; bl) printf '+' ;; dot) printf '.' ;;
        esac
    fi
}
# 交互能力: 完整 TTY (stderr + /dev/tty 可读写) 且非 dumb 终端, 且未显式要求纯文本。
_interactive() {
    [[ -z "${MIRAGE_PLAIN:-}" && -t 2 && "${TERM:-}" != dumb ]] && ( : </dev/tty ) 2>/dev/null
}

info()  { echo "  $(_c 36 "$(_glyph info)") $*" >&2; }
ok()    { echo "  $(_c 32 "$(_glyph ok)") $*" >&2; }
warn()  { echo "  $(_c 33 "$(_glyph warn)") $*" >&2; }
err()   { echo "  $(_c 31 "$(_glyph err)") $*" >&2; exit 1; }
UI_WIDTH=56
_rule() { # [count]  (字符随字形表: ─ / -)
    local n=${1:-$UI_WIDTH} out="" g
    g=$(_glyph rule)
    while (( n-- > 0 )); do out+=$g; done
    printf "%s" "$out"
}

# 步骤编号: main 按流程设 PHASE_TOTAL; phase 递增并打印 `◆ [n/N] 标题`。未设总数时等同 title。
PHASE_N=0
PHASE_TOTAL=0
# 主标题: 品红加粗 + 暗色分隔线
title() {
    printf "\n  %s\n  %s\n" "$(_c '1;35' "$(_glyph mark) $*")" "$(_c 2 "$(_rule $((UI_WIDTH - 2)))")" >&2
}
phase() {
    if (( PHASE_TOTAL > 0 )); then
        PHASE_N=$((PHASE_N + 1))
        title "[${PHASE_N}/${PHASE_TOTAL}] $*"
    else
        title "$*"
    fi
}

# 子步骤标题
section() {
    printf "\n  %s\n" "$(_c '1;36' "$(_glyph sub) $*")" >&2
}

# 说明文字 (stdin): 暗色, 与提问区分开; 用于选项前的简短背景说明
note() {
    local l
    while IFS= read -r l; do echo "$(_c 2 "$l")" >&2; done
}

# 子步骤 + 说明 (stdin) 一起输出
section_box() {
    section "$1"
    note
}

# ── 终端 IO 原语 ──────────────────────────────────────────────────────────────
# 读一个按键 (含方向键等转义序列) 到 stdout; Enter 输出空串; EOF/无 tty 返回非 0。
_read_key() {
    local k rest
    IFS= read -rsn1 k </dev/tty || return 1
    if [[ "$k" == $'\033' ]]; then
        IFS= read -rsn2 -t 0.05 rest </dev/tty || true
        k+=$rest
    fi
    printf '%s' "$k"
}
_cursor_hide() { UI_CURSOR_HIDDEN=1; printf '\033[?25l' >&2; }
_cursor_show() { UI_CURSOR_HIDDEN=0; printf '\033[?25h' >&2; }
# EXIT trap: 任何退出路径都恢复光标与自动换行 (main 里注册; 被 source 测试时不注册)。
_ui_cleanup() {
    if [[ "$UI_CURSOR_HIDDEN" == 1 ]]; then printf '\033[?25h\033[?7h' >&2 || true; fi
}
# 显示宽度估算 (按字节: ASCII 1 列, 3 字节 CJK 2 列): 供 CJK 标签对齐。
_dispw() {
    local LC_ALL=C s=$1 a
    a=${s//[! -~]/}
    echo $(( ${#a} + (${#s} - ${#a}) * 2 / 3 ))
}
_pad() { # text width → text + 空格补到 width 列
    local s=$1 w=$2 cur
    cur=$(_dispw "$s")
    printf '%s%*s' "$s" $(( w > cur ? w - cur : 0 )) ''
}

ask() {
    local prompt=$1 default=${2:-} val
    local hint=""
    [[ -n "$default" ]] && hint=" $(_c 2 "($default)")"
    read -rp "  $(_c 36 "$(_glyph ask)") ${prompt}${hint} $(_c 2 "$(_glyph info)") " val </dev/tty
    echo "${val:-$default}"
}

# 是/否: 交互终端下单键即答 (y / n / Enter=默认), 答完折叠成一行结论; 否则按行读取。
ask_yn() {
    local prompt=$1 default=${2:-y} hint val key ans
    hint=$( [[ "$default" == y ]] && echo "Y/n" || echo "y/N" )
    if _interactive; then
        printf '  %s %s %s ' "$(_c 36 "$(_glyph ask)")" "$prompt" "$(_c 2 "[$hint]")" >&2
        while :; do
            key=$(_read_key) || key=$'\003'
            case "$key" in
                y|Y) ans=y; break ;;
                n|N) ans=n; break ;;
                ""|" ") ans=$default; break ;;
                $'\003'|$'\004') printf '\n' >&2; exit 130 ;;
            esac
        done
        printf '\r\033[K  %s %s %s\n' "$(_c 32 "$(_glyph ok)")" "$prompt" \
            "$(_c 2 "$(_glyph info) $([[ "$ans" == y ]] && echo 是 || echo 否)")" >&2
        [[ "$ans" == y ]]
        return
    fi
    read -rp "  ${prompt} (${hint}): " val </dev/tty
    val="${val:-$default}"
    [[ "$val" =~ ^[Yy] ]]
}

# 渲染带序号的选项列表到 stderr (非交互回退 + 单测用); 第 1 项 (默认项) 行尾标 (默认)。
# 选项支持 "名称<TAB>说明" 写法: 说明以暗色附在名称后。
_render_choice() {
    local prompt=$1; shift
    local options=("$@")
    local n=${#options[@]} i mark label desc
    echo "  $prompt" >&2
    for ((i = 0; i < n; i++)); do
        mark=""; (( i == 0 )) && mark=" (默认)"
        label=${options[$i]%%$'\t'*}; desc=""
        [[ "${options[$i]}" == *$'\t'* ]] && desc=" - ${options[$i]#*$'\t'}"
        printf "    %d) %s%s%s\n" $((i + 1)) "$label" "$desc" "$mark" >&2
    done
}

# 菜单重绘: 在原位覆盖 (调用方已把光标移回菜单首行), 行内禁自动换行保证每项恰占一行。
_menu_draw() { # prompt sel options...
    local prompt=$1 sel=$2; shift 2
    local options=("$@") n=$# i label desc
    printf '\033[?7l' >&2
    printf '\r\033[K  %s %s\n' "$(_c 36 "$(_glyph ask)")" "$prompt" >&2
    for ((i = 0; i < n; i++)); do
        label=${options[$i]%%$'\t'*}; desc=""
        [[ "${options[$i]}" == *$'\t'* ]] && desc=${options[$i]#*$'\t'}
        printf '\r\033[K' >&2
        if (( i == sel )); then
            printf '    %s %s' "$(_c '1;36' "$(_glyph ptr)")" "$(_c 1 "$label")" >&2
        else
            printf '      %s' "$label" >&2
        fi
        [[ -n "$desc" ]] && printf '  %s' "$(_c 2 "$desc")" >&2
        printf '\n' >&2
    done
    printf '\r\033[K    %s\n' "$(_c 2 "↑/↓ 选择 $(_glyph dot) Enter 确认 $(_glyph dot) 数字直选")" >&2
    printf '\033[?7h' >&2
}

ask_choice() {
    local prompt=$1; shift
    local options=("$@")
    local n=${#options[@]} val
    if ! _interactive; then
        _render_choice "$prompt" "${options[@]}"
        while :; do
            read -rp "  选择 [1-$n]: " val </dev/tty
            val="${val:-1}"
            if [[ "$val" =~ ^[0-9]+$ ]] && (( val >= 1 && val <= n )); then
                echo "$val"
                return
            fi
            echo "  无效输入, 请输入 1-$n。" >&2
        done
    fi

    local sel=0 key idx lines=$((n + 2)) label
    _cursor_hide
    _menu_draw "$prompt" "$sel" "${options[@]}"
    while :; do
        key=$(_read_key) || key=$'\003'
        case "$key" in
            $'\033[A'|k) sel=$(( (sel + n - 1) % n )) ;;
            $'\033[B'|j) sel=$(( (sel + 1) % n )) ;;
            $'\033[H') sel=0 ;;
            $'\033[F') sel=$((n - 1)) ;;
            ""|" ") break ;;
            [1-9])
                idx=$((key - 1))
                if (( n <= 9 && idx < n )); then sel=$idx; break; fi
                ;;
            $'\003'|$'\004') _cursor_show; printf '\033[?7h\n' >&2; exit 130 ;;
        esac
        printf '\033[%dA' "$lines" >&2
        _menu_draw "$prompt" "$sel" "${options[@]}"
    done
    # 折叠: 回到菜单首行, 清到屏幕尾, 只留一行结论
    printf '\033[%dA\033[J' "$lines" >&2
    label=${options[$sel]%%$'\t'*}
    printf '  %s %s %s\n' "$(_c 32 "$(_glyph ok)")" "$prompt" "$(_c 2 "$(_glyph info) ${label}")" >&2
    _cursor_show
    echo $((sel + 1))
}

# ── 进度反馈 ──────────────────────────────────────────────────────────────────
_spin_frame() { # step
    if _unicode; then
        local f=(⠋ ⠙ ⠹ ⠸ ⠼ ⠴ ⠦ ⠧ ⠇ ⠏)
        printf '%s' "${f[$(( $1 % 10 ))]}"
    else
        local f=('-' '\' '|' '/')
        printf '%s' "${f[$(( $1 % 4 ))]}"
    fi
}
_human_size() { # bytes → 12.3 MiB
    local b=${1:-0}
    if (( b >= 1048576 )); then
        printf '%d.%d MiB' $((b / 1048576)) $(( (b % 1048576) * 10 / 1048576 ))
    else
        printf '%d KiB' $((b / 1024))
    fi
}
# run_step "说明" 命令 参数...  —— 命令输出落临时日志, 前台显示 spinner (+ 已用时, 可选已下载大小);
# 成功折叠为一行 ✓, 失败展开日志尾部并返回原退出码。非交互终端直接透传输出。
# 可选: STEP_WATCH_FILE=<路径> 在 spinner 旁显示该文件当前大小 (用于下载)。
run_step() {
    local label=$1; shift
    if ! _interactive; then
        info "${label}..."
        "$@"
        return
    fi
    local log pid rc i=0 start=$SECONDS extra=""
    log=$(mktemp "${TMPDIR:-/tmp}/mirage-step.XXXXXX") || { "$@"; return; }
    "$@" >"$log" 2>&1 &
    pid=$!
    _cursor_hide
    while kill -0 "$pid" 2>/dev/null; do
        extra=""
        if [[ -n "${STEP_WATCH_FILE:-}" && -f "$STEP_WATCH_FILE" ]]; then
            extra=" $(_human_size "$(stat -c %s "$STEP_WATCH_FILE" 2>/dev/null || echo 0)")"
        fi
        printf '\r\033[K  %s %s %s' "$(_c 36 "$(_spin_frame "$i")")" "$label" \
            "$(_c 2 "$((SECONDS - start))s${extra}")" >&2
        i=$((i + 1))
        sleep 0.1
    done
    wait "$pid" && rc=0 || rc=$?
    printf '\r\033[K' >&2
    _cursor_show
    if (( rc == 0 )); then
        ok "${label} $(_c 2 "($((SECONDS - start))s)")"
    else
        warn "${label} 失败 (exit ${rc}), 输出尾部:"
        tail -n 15 "$log" 2>/dev/null | sed 's/^/      /' >&2
    fi
    rm -f "$log"
    return "$rc"
}

# ── 信息展示 ──────────────────────────────────────────────────────────────────
# 一行带状态的键值 (预检面板): kv ok|warn|info 标签(2 字) 值
kv() {
    local kind=$1 key=$2 val=$3 color=36
    case $kind in ok) color=32 ;; warn) color=33 ;; esac
    local g; g=$(_glyph "$kind")
    printf '  %s %s %s\n' "$(_c "$color" "$g")" "$(_c 2 "$(_pad "$key" 8)")" "$val" >&2
}
# 摘要框: summary_box "标题" 键1 值1 键2 值2 ...  (左侧竖线, 不做右边框, 避免 CJK 宽度错位)
summary_box() {
    local ttl=$1; shift
    printf '\n  %s %s\n' "$(_c 2 "$(_glyph tl)")" "$(_c 1 "$ttl")" >&2
    while (( $# >= 2 )); do
        printf '  %s %s %s\n' "$(_c 2 "$(_glyph bar)")" "$(_c 2 "$(_pad "$1" 12)")" "$2" >&2
        shift 2
    done
    printf '  %s\n' "$(_c 2 "$(_glyph bl)$(_rule $((UI_WIDTH - 3)))")" >&2
}
# 口令脱敏: 前 2 + **** + 后 2 (短于 8 位全遮)。
mask_secret() {
    local s=$1
    if (( ${#s} < 8 )); then printf '%s' '****'; else printf '%s****%s' "${s:0:2}" "${s: -2}"; fi
}

# ──────────────────────────────────────────────────────────────────────────────
# 端口占用检测 + 节点 URI 编解码
# ──────────────────────────────────────────────────────────────────────────────
HAVE_SS=0
command -v ss >/dev/null 2>&1 && HAVE_SS=1

port_in_use() {
    (( HAVE_SS )) || return 1
    local port=$1 proto=${2:-tcp} flag
    case "$proto" in
        tcp) flag="-tlnH" ;;
        udp) flag="-ulnH" ;;
        *) return 1 ;;
    esac
    ss $flag "sport = :$port" 2>/dev/null | grep -q .
}

port_holder() {
    local port=$1 proto=${2:-tcp} flag
    case "$proto" in
        tcp) flag="-tlnpH" ;;
        udp) flag="-ulnpH" ;;
        *) return ;;
    esac
    ss $flag "sport = :$port" 2>/dev/null | head -1
}

# ── 严格白名单校验 (审计 P0-13 / P1-17: 无效输入一律 fail-closed, 绝不带病继续) ──
# 网卡名: 仅字母数字与 _ . : @ - (覆盖 eth0 / wlan0 / br-0 / veth0@ifb0 等; ≤15 字符)
valid_iface_name() { [[ "$1" =~ ^[a-zA-Z0-9_.:@-]{1,15}$ ]]; }
# 设备备注名 (WG peer 配置会用它做文件名): 仅字母数字与 _ - (≤32 字符, 防路径注入)
valid_dev_name() { [[ "$1" =~ ^[a-zA-Z0-9_-]{1,32}$ ]]; }
# 端口: 整数 1..=65535 (10# 前缀防前导 0 被当八进制)
valid_port() { [[ "$1" =~ ^[0-9]+$ ]] && (( 10#$1 >= 1 && 10#$1 <= 65535 )); }
# 是否为 IP 字面量 (v4 点分十进制 / 任意含 ':' 的 v6 形态): 用于判定服务端地址是不是域名
is_ip_literal() {
    local h=$1
    [[ "$h" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] && return 0
    [[ "$h" == *:* ]] && return 0
    return 1
}
# 反复询问直到端口合法 (无效即重问, 绝不拿非法端口继续 = fail closed)
ask_numeric_port() { # prompt [default] → stdout 端口
    local prompt=$1 default=${2:-} p
    while :; do
        p=$(ask "$prompt" "$default")
        if valid_port "$p"; then echo "$p"; return; fi
        warn "无效端口号: $p (须为 1..=65535 的整数)"
    done
}

ask_port() {
    local prompt=$1 default=${2:-} proto=${3:-tcp} p
    while :; do
        p=$(ask "$prompt" "$default")
        if [[ ! "$p" =~ ^[0-9]+$ ]] || (( p < 1 || p > 65535 )); then
            warn "无效端口号: $p"; continue
        fi
        if (( HAVE_SS )) && port_in_use "$p" "$proto"; then
            warn "端口 $p/$proto 已被占用:"
            echo "    $(port_holder "$p" "$proto" || echo '(无法查询占用进程)')" >&2
            if ask_yn "仍然使用该端口? (冲突时服务无法启动)" n; then
                echo "$p"; return
            fi
            continue
        fi
        echo "$p"; return
    done
}

# 询问 GUI 监听配置. 调用方:
#   out=$(ask_gui 9090) || exit 1; read gui_enabled gui_listen gui_token <<< "$out"
#   (不能直接 read <<< "$(ask_gui)": 子 shell 里 err 的 exit 1 会被吞掉, 安装带着空值继续)
# 返回单行: "<enabled> <addr>:<port> <token>", enabled=true|false, token="-" 表示无鉴权。
# 注意不能用全局变量传 enabled, 因为 $(ask_gui) 是子 shell, 出不来.
# 用户拒绝时 listen 用 "127.0.0.1:9090" 占位 (enabled=false 时 mirage 忽略).
# 暴露到 0.0.0.0 时自动生成随机 API token —— 否则任何可达者可读日志/配置+改路由规则。
ask_gui() {
    local default_port=${1:-9090}
    if ! ask_yn "启用 Web GUI 管理面板 (Mirage Console)" y; then
        echo "false 127.0.0.1:9090 -"
        return
    fi
    local scope listen_addr token="-"
    scope=$(ask_choice "GUI 监听范围" \
        $'仅本机\t127.0.0.1 (推荐)' \
        $'全网开放\t0.0.0.0 (LAN/远程，自动生成 API Token)')
    case "$scope" in
        1) listen_addr="127.0.0.1" ;;
        2) listen_addr="0.0.0.0" ;;
    esac
    local port
    port=$(ask_port "GUI 端口" "$default_port" tcp)
    if [[ "$listen_addr" == "0.0.0.0" ]]; then
        # url-safe 32 位随机 token。优先 openssl (无 SIGPIPE 问题); 回落 tr|head 时
        # 在子 shell 里关掉 pipefail —— 否则 head 提前退出把 tr 打成 SIGPIPE, 整条
        # 管线非零, 在 set -euo pipefail 下会把脚本打死 (审计 P1)。
        token=$(openssl rand -hex 16 2>/dev/null || true)
        if [[ ! "$token" =~ ^[a-f0-9]{32}$ ]]; then
            token=$( ( set +o pipefail; tr -dc 'a-zA-Z0-9' </dev/urandom | head -c 32 ) 2>/dev/null || true )
        fi
        [[ ${#token} -lt 16 ]] && err "生成 API token 失败 (openssl 与 /dev/urandom 均不可用或熵不足)"
        info "GUI 开放到 0.0.0.0 —— 已自动生成 API token: ${token}"
        info "  浏览器首次访问 http://<本机IP>:${port}/?token=${token} 即种 cookie, 之后免带"
        info "  CLI: curl -H 'Authorization: Bearer ${token}' http://<本机IP>:${port}/api/overview"
    fi
    echo "true ${listen_addr}:${port} ${token}"
}

url_encode() {
    local LC_ALL=C
    local s=$1 out="" i ch
    for (( i=0; i<${#s}; i++ )); do
        ch="${s:i:1}"
        case "$ch" in
            [a-zA-Z0-9.~_-]) out+="$ch" ;;
            *) out+=$(printf '%%%02X' "'$ch") ;;
        esac
    done
    echo "$out"
}

url_decode() {
    local LC_ALL=C
    local s=$1
    s="${s//+/ }"
    printf '%b' "${s//%/\\x}"
}

# 节点 URI 格式: mirage://<url-encoded-pwd>@<host>:<port>?sni=<sni>
# 注: 不支持带 [] 的 IPv6 主机 (regex 限制), 这种情况手动模式输入。
# Brutal 是服务端单边加速 (下行发送侧), 客户端无需感知, 不进节点串。
build_node_uri() {
    local pwd=$1 host=$2 port=$3 sni=$4 pfs=${5:-}
    local epwd esni base
    epwd=$(url_encode "$pwd")
    esni=$(url_encode "$sni")
    base="mirage://${epwd}@${host}:${port}?sni=${esni}"
    case "${pfs,,}" in
        1|true|yes|on) echo "${base}&pfs=1" ;;
        *)             echo "$base" ;;
    esac
}

# 解析 URI 写入全局 NODE_*。成功返回 0, 失败返回 1。
parse_node_uri() {
    local uri="${1%%#*}"
    NODE_PWD=""; NODE_HOST=""; NODE_PORT=""; NODE_SNI=""; NODE_PFS=""
    if [[ ! "$uri" =~ ^mirage://([^@]+)@([^:/?]+):([0-9]+)/?(\?(.*))?$ ]]; then
        return 1
    fi
    NODE_PWD=$(url_decode "${BASH_REMATCH[1]}")
    NODE_HOST="${BASH_REMATCH[2]}"
    NODE_PORT="${BASH_REMATCH[3]}"
    local query="${BASH_REMATCH[5]:-}"
    local pairs=()
    if [[ -n "$query" ]]; then
        IFS='&' read -r -a pairs <<< "$query"
    fi
    for p in "${pairs[@]}"; do
        local k="${p%%=*}" v="${p#*=}"
        case "${k,,}" in
            sni)    NODE_SNI=$(url_decode "$v") ;;
            pfs)
                case "${v,,}" in
                    1|true|yes|on) NODE_PFS="1" ;;
                    0|false|no|off) NODE_PFS="" ;;
                esac
                ;;
        esac
    done
    [[ -n "$NODE_PWD" && -n "$NODE_HOST" && -n "$NODE_PORT" && -n "$NODE_SNI" ]]
}

# ──────────────────────────────────────────────────────────────────────────────
# 依赖环境与编译
# ──────────────────────────────────────────────────────────────────────────────
# check_env() has been removed because typical end-users will use pre-compiled binaries 
# provided via GitHub Actions. Compilation instructions are now in README.md.

probe_camouflage() {
    local host=$1 port=${2:-443}
    info "探测 $host:$port TLS 1.3 支持..."
    local out
    out=$(timeout 10 openssl s_client -connect "${host}:${port}" -servername "$host" \
          -tls1_3 -no_ign_eof < /dev/null 2>&1 || true)
    if echo "$out" | grep -q "Protocol  : TLSv1.3"; then
        ok "$host 支持 TLS 1.3, 完美兼容。"
        return 0
    fi
    warn "$host 不支持 TLS 1.3 或被墙阻断, 强行使用可能导致被精准识别！"
    return 1
}

ask_camouflage_host() {
    local default=${1:-www.apple.com} val
    while :; do
        val=$(ask "伪装 SNI 域名" "$default")
        if probe_camouflage "$val"; then
            echo "$val"
            return
        fi
        ask_yn "继续使用 $val 吗？（极度不推荐）" n && { echo "$val"; return; }
    done
}

# 自动搜索"与本机同 ASN"的伪装域名候选 (提升 SNI/IP 一致性, 削弱被动关联检测).
# 复用 tools/find_camouflage.py: 本地仓库副本优先, 否则按 MIRAGE_TAG 从 GitHub 拉,
# 不在本脚本里复制一份逻辑 (避免两处漂移).
# 约定: 仅把最终选定的域名写 stdout; 工具表格/提示全部走 stderr, 供调用方 $(...) 捕获.
# 失败/放弃/依赖缺失 → return 1, 调用方回落手动输入.
suggest_camouflage_host() {
    command -v python3 >/dev/null 2>&1 || { warn "未安装 python3, 跳过自动搜索"; return 1; }
    command -v openssl >/dev/null 2>&1 || { warn "未安装 openssl, 跳过自动搜索"; return 1; }

    local ip
    ip=$(detect_public_ip || true)
    ip=$(ask "本机公网 IP (用于确定所属 ASN)" "$ip")
    [[ "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || { warn "IP 无效, 跳过自动搜索"; return 1; }

    # 定位搜索工具
    local finder="" tmp_finder=""
    local self_dir
    self_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" 2>/dev/null && pwd || true)
    if [[ -n "$self_dir" && -f "$self_dir/tools/find_camouflage.py" ]]; then
        finder="$self_dir/tools/find_camouflage.py"
        info "使用本地搜索工具: $finder"
    else
        # 审计 P1-17: 拒绝从可变 main 分支拉脚本默认执行 —— 除非用户明确确认,
        # 或用 MIRAGE_TAG 钉住 release tag (不可变引用)。
        local ref="${MIRAGE_TAG:-}"
        if [[ -z "$ref" ]]; then
            warn "未用 MIRAGE_TAG 钉住版本: 从可变的 main 分支下载搜索工具存在供应链风险 (内容随时可变, 且无法做哈希校验)。"
            if ask_yn "仍要从 main 分支下载并执行 tools/find_camouflage.py 吗?" n; then
                ref="main"
            else
                info "已跳过自动搜索 (可设 MIRAGE_TAG=<release-tag> 后重试)"
                return 1
            fi
        fi
        local url="https://raw.githubusercontent.com/zdgt0226/Mirage-rs/${ref}/tools/find_camouflage.py"
        tmp_finder=$(mktemp /tmp/mirage_find_camouflage.XXXXXX.py) || return 1
        if ! curl -fsSL --max-time 20 "$url" -o "$tmp_finder"; then
            warn "下载搜索工具失败 ($url), 跳过自动搜索"
            rm -f "$tmp_finder"; return 1
        fi
        finder="$tmp_finder"
        warn "即将以 python3 执行下载的工具脚本 (来源: ${ref}${MIRAGE_TAG:+, 已钉住 ${MIRAGE_TAG}}), 下载内容无法做完整性校验; 介意供应链风险请先人工审查该脚本。"
    fi

    # 搜索范围。默认只扫 RIPEstat 给出的通告前缀 (通常 /24); 候选太少时可按掩码扩大 ——
    # 扩出去的段会逐个校验 ASN 归属, 同 ASN 的仍算合格 (跨 ASN 的会被降权标注)。
    note <<'EOM'

  默认只扫本机所在前缀 (通常 /24)。候选太少可扩大掩码:
  相邻网段仍属同一 ASN, 照样可用, 但耗时成倍增加。
EOM
    local range
    range=$(ask_choice "搜索范围" \
        "通告前缀 (最快, 约 256 地址)" \
        "扩到 /22 (约 1024 地址, 慢约 3~4 倍)" \
        "扩到 /20 (约 4096 地址, 慢约 10 倍以上)")
    local scan_args=""
    case "$range" in
        2) scan_args="--prefix 22 --limit 1024" ;;
        3) scan_args="--prefix 20 --limit 4096" ;;
    esac

    info "开始扫描 (期间请勿中断)..."
    # 工具表格既要展示给用户 (stderr), 又要捕获一份以便提取"推荐域名" —— 用 tee 复制。
    # 扩大范围后耗时成倍增长, 超时也要跟着放宽, 否则总在快出结果时被砍掉。
    local scan_timeout=300
    [[ -n "$scan_args" ]] && scan_timeout=1200
    local scan_out
    scan_out=$(timeout "$scan_timeout" python3 "$finder" "$ip" $scan_args | tee /dev/stderr) || \
        warn "搜索未正常结束 (超时或出错), 可参考上面已输出的部分结果"
    [[ -n "$tmp_finder" ]] && rm -f "$tmp_finder"

    # 工具在有理想候选时会打印 "✅ 推荐 camouflage_host: <域名>"; 提取它作默认值。
    # 前缀带 "推荐 " 以避开紧随其后的 'config 改法: "camouflage_host": "..."' 提示行。
    local recommended
    recommended=$(printf '%s\n' "$scan_out" \
        | grep -oE '推荐 camouflage_host: [^[:space:]]+' | head -1 \
        | sed 's/^推荐 camouflage_host: //')

    # ⚠️ 廉价机房同段邻居很可能本身也是代理/空壳站, 选错会连累自己 —— 采用推荐前请先
    #    人工过目上面的表格 (工具输出末尾的告警说明了判据)。
    local chosen
    if [[ -n "$recommended" ]]; then
        # 有推荐值: **回车直接采用推荐域名**, 手动输入则用输入的 (ask 的默认值语义)。
        chosen=$(ask "确认伪装域名 (回车采用推荐值, 或手动输入其它)" "$recommended")
    else
        # 无理想推荐: 只能手动填 (或留空放弃)。
        chosen=$(ask "从上面挑一个域名填入 (留空 = 放弃, 回落手动输入)" "")
    fi
    [[ -n "$chosen" ]] || return 1
    echo "$chosen"
}

readonly BRUTAL_V1_VERSION="v1.0.3"

# 版本比较: $1 >= $2 返回 0, 否则返回 1
version_ge() {
    [[ "$1" == "$2" ]] && return 0
    local lowest
    lowest=$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -n1)
    [[ "$lowest" == "$2" ]]
}

brutal_loaded() {
    [[ -f /proc/sys/net/ipv4/tcp_available_congestion_control ]] && \
        grep -qw brutal /proc/sys/net/ipv4/tcp_available_congestion_control
}

# 从 `dkms status` 输出里取已安装的 tcp-brutal 版本 (多个时取最高)。兼容两种格式:
#   新: tcp-brutal/1.0.3, 6.1.0-21-amd64, x86_64: installed
#   旧: tcp-brutal, 1.0.3, 5.10.0-45-amd64, x86_64: installed
parse_dkms_brutal_version() { # stdin
    grep -i 'installed' | sed -nE 's#^tcp-brutal[/,] *([0-9][0-9.]*)[,:].*#\1#p' | sort -V | tail -1
}

# 已安装的 Brutal 版本。优先取 dkms 记录的包版本 (= 安装时的 release tag): 上游 v1.0.3 源码里的
# MODULE_VERSION 仍写 "1.0.2", 只读已加载模块的 /sys/module/brutal/version 分不出这两版。
# 没有 dkms 记录 (手动 insmod 等) 时才退回模块自报版本。
brutal_version() {
    local ver=""
    if command -v dkms >/dev/null 2>&1; then
        ver=$(dkms status tcp-brutal 2>/dev/null | parse_dkms_brutal_version)
    fi
    if [[ -z "$ver" && -r /sys/module/brutal/version ]]; then
        ver=$(tr -d '[:space:]' < /sys/module/brutal/version 2>/dev/null)
    fi
    echo "${ver:-未知}"
}

# 已加载的 brutal 模块是否就是磁盘上已安装的那个 (srcversion 比对)。装了新版但没重新加载时返回 1。
brutal_loaded_is_installed() {
    local loaded disk
    loaded=$(tr -d '[:space:]' < /sys/module/brutal/srcversion 2>/dev/null) || return 0
    disk=$(modinfo -F srcversion brutal 2>/dev/null | tr -d '[:space:]')
    [[ -z "$loaded" || -z "$disk" || "$loaded" == "$disk" ]]
}

# 探测本机公网 IP. 顺序尝试多个公共 echo 服务, 取第一个返回合法 IPv4 的.
# IPv6 / 域名 / NAT 后端: 用户手动输入覆盖. 探测失败 (网络断 / 服务全挂) 返
# 回空字符串, 不阻塞流程.
detect_public_ip() {
    local services=(
        "https://api.ipify.org"
        "https://ifconfig.me/ip"
        "https://ipv4.icanhazip.com"
        "https://checkip.amazonaws.com"
    )
    local ip
    for svc in "${services[@]}"; do
        ip=$(curl -4 -sfL --max-time 3 "$svc" 2>/dev/null | tr -d '[:space:]' || true)
        if [[ "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
            echo "$ip"
            return 0
        fi
    done
    return 1
}

handle_brutal_optional() {
    info "Brutal 是给单条连接定速的内核模块 (Hysteria2 思路), 极大地优化高丢包线路"
    local was_loaded=0 cur_ver=""
    if brutal_loaded; then
        was_loaded=1
        cur_ver=$(brutal_version)
        ok "已检测到 Brutal 内核模块 (版本: ${cur_ver})"
        if ! brutal_loaded_is_installed; then
            warn "当前加载的 brutal 模块不是磁盘上已安装的版本 (装了新版但未重新加载), 重启或执行 rmmod brutal && modprobe brutal 后生效"
        fi
        if [[ "$cur_ver" =~ ^1\. ]]; then
            warn "当前为 v1.x 版本, 无客户端分组限速 (多连接并发会叠加超发)"
        fi
        if ! ask_yn "是否更换 Brutal 版本?" n; then
            return 0
        fi
    fi

    local kernel_ver
    kernel_ver=$(uname -r)
    local opt1_text="v2 最新 (推荐: 按客户端分组限总速, 需内核 ≥ 5.10)"
    if ! version_ge "$kernel_ver" "5.10"; then
        opt1_text="v2 最新 (本机内核 ${kernel_ver} 不支持, 需内核 ≥ 5.10)"
    fi

    local choice
    choice=$(ask_choice "选择 Brutal 安装版本" \
        "$opt1_text" \
        "${BRUTAL_V1_VERSION} (兼容内核 < 5.10; 每条连接独立限速, 多连接会叠加)" \
        "不安装 (使用系统默认 BBR)")

    case "$choice" in
        1)
            if ! version_ge "$kernel_ver" "5.10"; then
                warn "本机内核 ${kernel_ver} 低于 5.10 不支持 v2, 自动改用 ${BRUTAL_V1_VERSION}"
                choice=2
            fi
            ;;
        2)
            ;;
        3)
            if (( was_loaded == 1 )); then
                info "保持当前已加载的 Brutal (版本: ${cur_ver})"
                return 0
            fi
            info "已跳过 Brutal 安装, 将使用系统默认拥塞控制 (BBR)"
            return 1
            ;;
    esac

    local install_args=()
    if (( choice == 2 )); then
        install_args+=(--version "$BRUTAL_V1_VERSION")
    fi
    if (( was_loaded == 1 )); then
        install_args+=(-f)
    fi

    local desc_args=""
    if (( ${#install_args[@]} > 0 )); then
        desc_args=" -s -- ${install_args[*]}"
    fi
    local script_file
    script_file=$(mktemp) || err "创建临时文件失败"
    info "下载官方一键脚本到临时文件..."
    if ! curl -fsSL https://tcp.hy2.sh/ -o "$script_file"; then
        rm -f "$script_file"
        warn "安装脚本下载失败, 请查阅 https://github.com/apernet/tcp-brutal 手动安装。"
        return 1
    fi

    local script_hash
    script_hash=$(sha256sum "$script_file" 2>/dev/null | cut -d' ' -f1) || script_hash="(sha256sum 不可用)"
    info "脚本 SHA256: ${script_hash}"
    # 审计 P1-17: tcp.hy2.sh 是可变地址, 官方未发布钉住的哈希 —— 上面的值只能留档事后
    # 审计, 不能证明本次下载未被篡改。明确告知, 不假装能校验 (不硬编码易过期的假哈希)。
    warn "该脚本来自可变地址 https://tcp.hy2.sh/, 无官方钉住哈希可交叉验证; 执行前请自行核实 (如对照官方仓库源码)。"

    if [[ ! -t 0 && ! -t 1 ]] || [[ ! -r /dev/tty ]] || [[ -n "${NONINTERACTIVE:-}" ]] || [[ "${DEBIAN_FRONTEND:-}" == "noninteractive" ]]; then
        rm -f "$script_file"
        warn "非交互模式下拒绝执行外部脚本, 跳过 Brutal 安装。"
        return 1
    fi

    if ! ask_yn "是否确认执行上述 Brutal 安装脚本?" n; then
        rm -f "$script_file"
        info "已取消执行安装脚本, 跳过 Brutal 安装。"
        return 1
    fi

    local run_ret=0
    if bash "$script_file" ${install_args[@]+"${install_args[@]}"} >&2; then
        run_ret=1
    fi
    rm -f "$script_file"

    if (( run_ret == 1 )); then
        if brutal_loaded; then
            local new_ver want_major=2
            new_ver=$(brutal_version)
            (( choice == 2 )) && want_major=1
            if [[ "$new_ver" =~ ^${want_major}\. ]]; then
                ok "Brutal 内核模块装好并已加载 (版本: ${new_ver})"
            else
                # 更换版本时旧模块可能仍被占用 (运行中的服务持有引用), 内核里仍是旧版
                warn "已安装所选版本, 但当前加载的仍是 ${new_ver}: 需重启服务器, 或停止使用 brutal 的服务后执行 rmmod brutal && modprobe brutal"
            fi
            return 0
        else
            warn "安装完成但未检测到 brutal, 可能是内核不兼容或需要重启。"
        fi
    else
        warn "安装脚本执行失败, 请查阅 https://github.com/apernet/tcp-brutal 手动安装。"
    fi
    return 1
}

# ──────────────────────────────────────────────────────────────────────────────
# 二进制完整性校验 (防 release 资产被劫持)
# ──────────────────────────────────────────────────────────────────────────────
# 策略 (进阶档): 优先走 GitHub API 拿 release digest, 与 CDN 走的下载链路
# 不同 (api.github.com vs objects.githubusercontent.com), 两通道都对才认.
# API 不可用或 digest 缺失 (旧 release / GH 新功能未铺开) 时, 回落到同 CDN
# 拿 .sha256 文件 (单通道, 仍能防大部分 MITM/CDN 缓存污染).
verify_binary_integrity() {
    local binary_path=$1 download_url=$2
    local binary_name; binary_name=$(basename "$download_url")
    local expected_sha="" sha_source=""

    # 审计 P0: 没有任何 SHA256 工具时 fail-closed —— 静默跳过校验等于没校验。
    local sha_cmd=()
    if command -v sha256sum >/dev/null 2>&1; then
        sha_cmd=(sha256sum)
    elif command -v shasum >/dev/null 2>&1; then
        sha_cmd=(shasum -a 256)
    else
        err "sha256sum 与 shasum 均不可用, 无法校验二进制完整性 (fail-closed)。请安装 coreutils (或 perl) 后重试。"
    fi

    local actual_sha
    actual_sha=$("${sha_cmd[@]}" "$binary_path" | cut -d' ' -f1)

    # 进阶: GitHub API 双通道 (需 python3 解 JSON)
    if command -v python3 >/dev/null 2>&1; then
        info "向 GitHub API 取期望 digest..."
        # 指定了 tag 走 releases/tags/<tag>, 否则 releases/latest.
        local api_url="https://api.github.com/repos/zdgt0226/Mirage-rs/releases/latest"
        [[ -n "$MIRAGE_TAG" ]] && api_url="https://api.github.com/repos/zdgt0226/Mirage-rs/releases/tags/${MIRAGE_TAG}"
        local api_resp
        api_resp=$(curl -sfL --max-time 10 \
            -H "Accept: application/vnd.github+json" \
            "$api_url" 2>/dev/null || true)
        if [[ -n "$api_resp" ]]; then
            expected_sha=$(BINARY_NAME="$binary_name" python3 -c '
import json, os, sys
name = os.environ["BINARY_NAME"]
try:
    data = json.loads(sys.stdin.read())
    for a in data.get("assets", []):
        if a.get("name") == name:
            d = a.get("digest") or ""
            if d.startswith("sha256:"):
                print(d[7:])
                break
except Exception:
    pass
' <<< "$api_resp")
            [[ -n "$expected_sha" ]] && sha_source="GitHub API (api.github.com)"
        fi
    fi

    # 入门 fallback: 同 release 的 .sha256
    if [[ -z "$expected_sha" ]]; then
        info "API digest 不可用, fallback 到 release .sha256 文件..."
        local sha_url="${download_url}.sha256"
        local sha_tmp; sha_tmp=$(mktemp)
        if curl -sfL --max-time 30 -o "$sha_tmp" "$sha_url" 2>/dev/null; then
            expected_sha=$(cut -d' ' -f1 "$sha_tmp" 2>/dev/null || true)
            [[ -n "$expected_sha" ]] && sha_source="release .sha256 文件"
        fi
        rm -f "$sha_tmp"
    fi

    if [[ -z "$expected_sha" ]]; then
        warn "无法获取期望 SHA256 (旧 release 或 GitHub 限流)"
        if ! ask_yn "跳过校验继续? (生产环境不推荐)" n; then
            rm -f "$binary_path"
            err "用户取消安装"
        fi
        return 0
    fi

    info "实际 SHA256: $actual_sha"
    info "期望 SHA256: $expected_sha"
    info "来源:        $sha_source"
    if [[ "$expected_sha" != "$actual_sha" ]]; then
        rm -f "$binary_path"
        err "★ SHA256 校验失败! 二进制可能被劫持, 已删除可疑文件 ★"
    fi
    ok "SHA256 校验通过 ($sha_source)"
}

# ──────────────────────────────────────────────────────────────────────────────
# FHS 路径与文件部署
# ──────────────────────────────────────────────────────────────────────────────
BIN_PATH="/usr/local/bin/mirage-rs"
ETC_DIR="/etc/mirage-rs"
STATE_DIR="/var/lib/mirage-rs"
LOG_DIR="/var/log/mirage-rs"

# 安装版本: 空 = 最新 release; 可用环境变量 MIRAGE_TAG=v0.4.5 预设 (跳过交互).
MIRAGE_TAG="${MIRAGE_TAG:-}"
# init 系统: main 启动时 detect_init 填充 (systemd / openrc / none).
INIT_SYS=""
# 客户端是否配成透明网关 (config_client 里按用户选择置位, main 据此决定是否配 NAT).
CLIENT_IS_GATEWAY=false
# 网关本机自身流量是否走代理 (cgroup/connect4)。开启则 setup 时把本机 DNS 指向 mirage.
CLIENT_PROXY_LOCAL=false
RESOLV_BAK=/etc/resolv.conf.mirage-bak
# resolv.conf 守卫脚本: 由 client service 的 ExecStartPost/ExecStopPost 调用, 把"本机 DNS 指向
# mirage"这个改动**绑定到服务生命周期**。此前该改动只在【安装时】做、【卸载时】还原 —— 导致
# systemctl stop / 崩溃 / 被杀 之后 resolv.conf 仍指着已死的 mirage, **整台机器彻底没 DNS**。
# systemd 即便主进程被 SIGKILL 也会跑 ExecStopPost, 故绑到服务上能兜住所有非卸载的退出路径。
RESOLV_GUARD=/usr/local/sbin/mirage-resolv-guard

# 写出 resolv.conf 守卫脚本 (apply/restore 两个子命令, 逻辑集中在此一处)。
write_resolv_guard() {
    cat > "$RESOLV_GUARD" <<'GUARD'
#!/bin/sh
# mirage-resolv-guard —— 由**完整版**客户端服务 (mirage-rs-client.service) 的
# ExecStartPost/ExecStopPost 调用。轻量模式无透明网关, 不会用到本脚本。
# apply:   备份原 resolv.conf (含 symlink 目标), 指向 mirage (127.0.0.1)
# restore: 从备份还原 (服务停止/崩溃/被杀时, systemd 保证跑到这里 → 机器不会没 DNS)
# 备份文件不在 restore 时删除 —— 反复 start/stop 都能正常工作; 只有卸载才清。
RESOLV_BAK=/etc/resolv.conf.mirage-bak

# 每次 apply 都刷新备份, 但**只在当前 resolv.conf 不是我们自己写的 stub 时**。
#   为什么要刷新: 只备份第一次会让备份随时间腐坏 —— 换网络/新 DHCP 租约/重配
#   systemd-resolved 之后, restore 会把几个月前的上游 DNS 写回去, 机器照样解析不了。
#   为什么要门控: 若在自己的 stub 上再 apply 一次 (重启服务、ExecStartPost 重跑),
#   无脑刷新会把 "nameserver 127.0.0.1" 存成备份, restore 就把机器指回已死的
#   mirage —— 正是本守卫存在的意义所在。判据: 存在任一非 127.0.0.1 的 nameserver
#   即视为真实配置 (systemd-resolved 的 127.0.0.53 也算, 它确实是真上游)。
is_our_stub() {
    [ -L /etc/resolv.conf ] && return 1
    [ -f /etc/resolv.conf ] || return 1
    grep -qE '^[[:space:]]*nameserver[[:space:]]+' /etc/resolv.conf 2>/dev/null || return 1
    grep -E '^[[:space:]]*nameserver[[:space:]]+' /etc/resolv.conf 2>/dev/null \
      | grep -qvE '^[[:space:]]*nameserver[[:space:]]+127\.0\.0\.1[[:space:]]*$' && return 1
    return 0
}

backup_now() {
    if [ -L /etc/resolv.conf ]; then
        readlink /etc/resolv.conf > "${RESOLV_BAK}.symlink" 2>/dev/null || true
    else
        # 上次备份的是 symlink、这次是普通文件 → 必须清掉旁挂记录, 否则 restore 会
        # 用陈旧的 symlink 目标覆盖掉本次的真实内容。
        rm -f "${RESOLV_BAK}.symlink"
    fi
    # 先删再 cp -aL: ① -a 遇 symlink 源会**保留 symlink**, 备份文件自己就成了指向
    # 上游文件的软链, 之后每次备份都写穿到目标去、restore 又把软链复制回来 —— 备份
    # 存的必须是**内容** (symlink 目标另记在 .symlink 旁挂里), 故用 -L 解引用;
    # ② 不先 rm, cp 会沿着已存在的旧软链写穿, -L 也救不回来。
    rm -f "$RESOLV_BAK"
    cp -aL /etc/resolv.conf "$RESOLV_BAK" 2>/dev/null || true
}

case "$1" in
  apply)
    if is_our_stub; then
      # 已经是我们的 stub: 保留既有备份 (它才是真实的上游配置), 什么都不备。
      [ -e "$RESOLV_BAK" ] || echo "mirage-resolv-guard: resolv.conf 已是 mirage stub 且无备份, 无法保护原配置" >&2
    else
      backup_now
    fi
    chattr -i /etc/resolv.conf 2>/dev/null || true
    rm -f /etc/resolv.conf
    printf 'nameserver 127.0.0.1\n' > /etc/resolv.conf
    ;;
  restore)
    [ -e "$RESOLV_BAK" ] || exit 0
    chattr -i /etc/resolv.conf 2>/dev/null || true
    rm -f /etc/resolv.conf
    if [ -f "${RESOLV_BAK}.symlink" ]; then
      ln -sf "$(cat "${RESOLV_BAK}.symlink")" /etc/resolv.conf 2>/dev/null \
        || cp -a "$RESOLV_BAK" /etc/resolv.conf
    else
      cp -a "$RESOLV_BAK" /etc/resolv.conf
    fi
    ;;
  *) echo "usage: $0 {apply|restore}" >&2; exit 1 ;;
esac
exit 0
GUARD
    chmod 755 "$RESOLV_GUARD"
}

# 让用户选择安装的 release tag (留空装 latest). 已通过环境变量指定则不交互.
select_version() {
    if [[ -n "$MIRAGE_TAG" ]]; then
        info "使用环境变量指定的版本: $MIRAGE_TAG"
        return
    fi
    echo "" >&2
    info "安装版本 (留空 = 最新 release):"
    echo "    可在 https://github.com/zdgt0226/Mirage-rs/releases 查看; 例: v0.4.5" >&2
    MIRAGE_TAG=$(ask "指定版本 tag (留空装最新)" "")
    if [[ -n "$MIRAGE_TAG" ]]; then
        info "将安装指定版本: $MIRAGE_TAG"
    else
        info "将安装最新 release (latest)"
    fi
}

# 探测服务管理器. 优先级: systemd (需真正在跑, 光有二进制不算) > OpenRC
# (Alpine/Gentoo) > SysV init (老 Debian/CentOS6/精简系统) > none.
detect_init() {
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        echo systemd
    elif command -v rc-service >/dev/null 2>&1 || command -v openrc-run >/dev/null 2>&1 \
        || [ -x /sbin/openrc-run ]; then
        echo openrc
    elif [ -d /etc/init.d ] && { command -v update-rc.d >/dev/null 2>&1 \
        || command -v chkconfig >/dev/null 2>&1 || command -v service >/dev/null 2>&1; }; then
        echo sysvinit
    else
        echo none
    fi
}

# 输出 init-aware 的启动/日志命令提示 (供安装完成后打印).
svc_start_hint() { # role
    local n
    n=$(svc_name "$1")
    case "$INIT_SYS" in
        openrc)   echo "rc-service $n start" ;;
        sysvinit) echo "service $n start" ;;
        *)        echo "systemctl start $n" ;;
    esac
}
svc_restart_hint() { # role
    local n
    n=$(svc_name "$1")
    case "$INIT_SYS" in
        openrc)   echo "rc-service $n restart" ;;
        sysvinit) echo "service $n restart" ;;
        *)        echo "systemctl restart $n" ;;
    esac
}
svc_log_hint() { # role
    # 仅 systemd 有 journald; OpenRC/SysV 落到日志文件.
    if [ "$INIT_SYS" = systemd ]; then echo "journalctl -u $(svc_name "$1") -f"; else echo "tail -f ${LOG_DIR}/$1.log"; fi
}

# uname -m → release 资产架构名. 32 位映射到 alpha.19 起发布的纯用户态产物.
detect_arch() {
    case $(uname -m) in
        x86_64) echo "amd64" ;;
        aarch64|arm64) echo "arm64" ;;
        i386|i486|i586|i686)
            warn "32 位 x86: 纯用户态代理, 内核 <5.9 无 sk_lookup 透明模式。"
            echo "i386" ;;
        armv7l|armv7)
            warn "32 位 ARMv7: 纯用户态代理, 内核 <5.9 无 sk_lookup 透明模式。"
            echo "armv7" ;;
        *) err "不支持的系统架构: $(uname -m)" ;;
    esac
}

# 探测架构并从 Release 下载二进制到 $1, 带完整性校验. MIRAGE_TAG 空=latest.
# 下载成功(且校验通过)返回 0; 下载失败返回 1 (由调用方决定回退).
fetch_release_binary() {
    local dest=$1 arch label
    arch=$(detect_arch)
    # 文件名跟 release.yml 上传命名严格一致 (mirage-rs-<arch>-musl).
    local download_url
    if [[ -n "$MIRAGE_TAG" ]]; then
        download_url="https://github.com/zdgt0226/Mirage-rs/releases/download/${MIRAGE_TAG}/mirage-rs-${arch}-musl"
        label="Mirage-rs ${MIRAGE_TAG} (${arch})"
    else
        download_url="https://github.com/zdgt0226/Mirage-rs/releases/latest/download/mirage-rs-${arch}-musl"
        label="Mirage-rs latest (${arch})"
    fi
    if ! STEP_WATCH_FILE="$dest" run_step "下载 ${label}" curl -fsSL -o "$dest" "$download_url"; then
        warn "从 GitHub Releases 下载失败, 请检查网络或手动下载编译。"
        return 1
    fi
    verify_binary_integrity "$dest" "$download_url"
}

# 本机已装二进制的版本 (CARGO_PKG_VERSION). 无/损坏返回非 0.
# `mirage --version` 输出: "mirage-rs 0.4.5 (v0.4.5-...)"
local_version() {
    [[ -x "$BIN_PATH" ]] || return 1
    local out ver
    out=$("$BIN_PATH" --version 2>/dev/null) || return 1
    ver=$(awk '{print $2}' <<< "$out")
    [[ -n "$ver" ]] || return 1
    echo "$ver"
}

# 仓库目标版本 (去前导 v). MIRAGE_TAG 非空直接返回它, 否则查 GitHub latest.
remote_version() {
    if [[ -n "$MIRAGE_TAG" ]]; then
        echo "${MIRAGE_TAG#v}"; return 0
    fi
    local resp
    resp=$(curl -sfL --max-time 10 -H "Accept: application/vnd.github+json" \
        "https://api.github.com/repos/zdgt0226/Mirage-rs/releases/latest" 2>/dev/null || true)
    [[ -n "$resp" ]] || return 1
    grep -m1 '"tag_name"' <<< "$resp" \
        | sed -E 's/.*"tag_name"[[:space:]]*:[[:space:]]*"v?([^"]+)".*/\1/'
}

# init-aware 服务控制 (start/stop/restart) 与运行状态查询. 未装服务时静默.
svc_ctl() { # action role
    local action=$1 svc
    svc=$(svc_name "$2")
    case "$INIT_SYS" in
        openrc)   rc-service "$svc" "$action" 2>/dev/null || true ;;
        sysvinit) service "$svc" "$action" 2>/dev/null || "/etc/init.d/$svc" "$action" 2>/dev/null || true ;;
        systemd)  systemctl "$action" "$svc" 2>/dev/null || true ;;
        *) : ;;
    esac
}
service_active() { # role
    local svc
    svc=$(svc_name "$1")
    case "$INIT_SYS" in
        systemd)  systemctl is-active --quiet "$svc" 2>/dev/null ;;
        openrc)   rc-service "$svc" status >/dev/null 2>&1 ;;
        sysvinit) [[ -x "/etc/init.d/$svc" ]] && "/etc/init.d/$svc" status >/dev/null 2>&1 ;;
        *) return 1 ;;
    esac
}

# 从 config JSON 取字段 (先查 inbounds[0], 再查顶层). python3 优先, 否则 grep.
# 把字符串转义成可安全嵌入 JSON 字符串字面量的形式。
# 密码里出现 " 或 \ 时, 不转义会直接生成非法 JSON → 服务起不来且报错难懂。
# 只处理 JSON 字符串必须转义的字符: 反斜杠、双引号、控制字符里最常见的制表/换行。
json_escape() {
    local s=$1
    s=${s//\\/\\\\}   # 反斜杠必须先转, 否则会把后面转出来的再转一遍
    s=${s//\"/\\\"}
    s=${s//$'\t'/\\t}
    s=${s//$'\n'/\\n}
    s=${s//$'\r'/\\r}
    # 审计 P1: 其余控制字符 (0x01..0x1f, 除 \t \n \r) 一律转 \\u00xx —— 否则生成的
    # JSON 非法 (服务起不来), 且密码里的控制字符可能干扰日志/解析。0x00 在 bash
    # 字符串中无法存在, 无需处理。
    local ch esc ctl
    for (( ch=1; ch<32; ch++ )); do
        (( ch == 9 || ch == 10 || ch == 13 )) && continue
        printf -v ctl "%b" "\\x$(printf '%02x' "$ch")"
        printf -v esc '\\u%04x' "$ch"
        s=${s//"$ctl"/"$esc"}
    done
    printf '%s' "$s"
}

# ──────────────────────────────────────────────────────────────────────────────
# 配置构建层 (config build layer)
#
# 配置文件统一交给二进制自身的 `mirage-rs init` 生成: serde 序列化 (引号/换行/反斜杠天然安全)、
# 写盘前走与 `check` 同一套校验闸门、0600 原子落盘 + .bak 备份、小内存机型自动套 low_* 档位。
# 口令 / GUI token / 入站认证只经环境变量传入 (不进 argv, `ps` 不可见);
# 出站 / 规则 / 上游等复杂片段经 0700 临时目录里的 JSON 文件传入。
#
# 仅当本机二进制过旧 (无 `init` 子命令, 例如 MIRAGE_TAG 钉住旧版或 main 先于 release) 时,
# 才回退到下方 legacy_write_* (bash 拼 JSON, 已知局限: 不含 v0.19 新配置项)。
# 各 write_*_config 读取调用方 (config_*) 的局部变量 —— bash 动态作用域。
# ──────────────────────────────────────────────────────────────────────────────
INIT_SUPPORTED=""
mirage_init_supported() {
    if [[ -z "$INIT_SUPPORTED" ]]; then
        if [[ -x "$BIN_PATH" ]] && "$BIN_PATH" init --help >/dev/null 2>&1; then
            INIT_SUPPORTED=1
        else
            INIT_SUPPORTED=0
        fi
    fi
    [[ "$INIT_SUPPORTED" == 1 ]]
}

# 正整数输入 (带默认值), 非法重问; 防止把 "abc" / 空值写进 JSON 数值字段。
ask_uint() { # prompt default
    local v
    while :; do
        v=$(ask "$1" "$2")
        [[ "$v" =~ ^[0-9]+$ ]] && { echo "$v"; return; }
        warn "请输入非负整数 (收到: ${v:-空})" >&2
    done
}

# 调用 `mirage-rs init`; 机密经全局 INIT_PWD / INIT_GUI_TOKEN / INIT_IB_AUTH 以环境变量传入。
run_mirage_init() { # args...
    MIRAGE_INIT_PASSWORD="${INIT_PWD:-}" \
    MIRAGE_INIT_GUI_TOKEN="${INIT_GUI_TOKEN:-}" \
    MIRAGE_INIT_INBOUND_AUTH="${INIT_IB_AUTH:-}" \
        "$BIN_PATH" init --force --etc-dir "$ETC_DIR" --state-dir "$STATE_DIR" --log-dir "$LOG_DIR" "$@"
}

init_tmpdir() { # → stdout 0700 临时目录 (调用方负责 rm -rf)
    local d
    d=$(mktemp -d "${TMPDIR:-/tmp}/mirage-init.XXXXXX") || return 1
    chmod 700 "$d"
    echo "$d"
}

# 生成后用 `check` 再核一次 (init 已校验; 此处同时覆盖 legacy 回退路径与手改残留), 失败须用户确认才继续。
verify_config_file() { # file
    local f=$1 out
    [[ -x "$BIN_PATH" ]] || return 0
    if out=$("$BIN_PATH" check -c "$f" 2>&1); then
        ok "配置校验通过 (mirage-rs check)"
        return 0
    fi
    warn "配置校验未通过:"
    printf '%s\n' "$out" | sed 's/^/      /' >&2
    ask_yn "仍要继续注册服务?" n || err "已中止: 请修正 ${f} 后重试 (mirage-rs check -c ${f})"
}

write_server_config() { # file  (读 config_server 局部变量)
    local f=$1
    if ! mirage_init_supported; then
        warn "本机二进制不支持 \`init\` 子命令, 回退旧版 bash 模板 (不含 v0.19 新配置项, 升级二进制后可重跑)。"
        legacy_write_server_config
        chmod 600 "$f"
        return
    fi
    local tmp
    tmp=$(init_tmpdir) || err "无法创建临时目录"
    printf '[%s]\n' "${up_objs#,}" > "${tmp}/outbounds.json"
    printf '%s\n' "$routing_rules" > "${tmp}/rules.json"
    local -a a=(--role server -o "$f" --port "$port" --camouflage-host "$sni"
        --log-level "$log_str" --default-outbound "$routing_default"
        --outbounds-file "${tmp}/outbounds.json" --rules-file "${tmp}/rules.json"
        --cap-negotiation "$cap_neg_bool" --gui-listen "$server_gui_listen")
    [[ "$brutal_rate_mbps" =~ ^[0-9]+$ ]] && (( brutal_rate_mbps > 0 )) && a+=(--brutal-rate-mbps "$brutal_rate_mbps")
    (( pfs_enabled )) && a+=(--pfs)
    [[ "$server_gui_enabled" == true ]] && a+=(--gui)
    local tok=""; [[ "$server_gui_token" != "-" ]] && tok=$server_gui_token
    INIT_PWD=$pwd INIT_GUI_TOKEN=$tok run_mirage_init "${a[@]}" \
        || { rm -rf "$tmp"; err "服务端配置生成失败 (见上方原因)"; }
    rm -rf "$tmp"
}

write_client_config() { # file  (读 config_client 局部变量)
    local f=$1
    if ! mirage_init_supported; then
        warn "本机二进制不支持 \`init\` 子命令, 回退旧版 bash 模板 (不含 v0.19 新配置项, 升级二进制后可重跑)。"
        legacy_write_client_config
        chmod 600 "$f"
        return
    fi
    [[ "${ib_user:-}" == *:* ]] && err "代理用户名不能包含冒号 ':' (RFC 1929 user:pass 拆分歧义)"
    local tmp
    tmp=$(init_tmpdir) || err "无法创建临时目录"
    local -a a=(--role client -o "$f" --server "$srv_host" --server-port "$srv_port"
        --camouflage-host "$sni" --log-level "$log_str" --pool-size "$pool_size"
        --listen "$inbound_listen" --port "$inbound_port" --gui-listen "$client_gui_listen")
    [[ "$client_gui_enabled" == true ]] && a+=(--gui)
    [[ "$udp_mux_bool" == true ]] && a+=(--udp-mux)
    [[ -n "$pfs_line" ]] && a+=(--pfs)
    [[ -n "${rmb:-}" ]] && a+=(--log-rotate-mb "$rmb" --log-keep-archives "${rkeep:-10}")
    [[ -n "$cht_line" ]] && a+=(--client-hello-template "$cht_path")
    case "$routing_preset" in
        1) a+=(--routing cn) ;;
        2) a+=(--routing global) ;;
        4) a+=(--routing none) ;;
        3)
            local rules_inner="" r
            for r in "${ROUTE_ADV_RULES[@]}"; do rules_inner+="${rules_inner:+,}${r}"; done
            printf '[%s]\n' "$rules_inner" > "${tmp}/rules.json"
            a+=(--routing custom --rules-file "${tmp}/rules.json" --default-outbound "$ROUTE_ADV_DEFAULT")
            ;;
    esac
    if [[ "$CLIENT_IS_GATEWAY" == true ]]; then
        a+=(--gateway --transparent-port "$transparent_port" --lan-iface "$lan_iface"
            --dns-listen "$dns_listen" --dns-port "$dns_port" --fakeip-range "$fakeip_range"
            --direct-dns "$direct_dns" --remote-dns "$remote_dns")
        [[ -n "${direct_dns2:-}" ]] && a+=(--direct-dns "$direct_dns2")
        [[ "$proxy_local" == true ]] && a+=(--proxy-local)
        [[ "$dns_hijack" == true ]] && a+=(--dns-hijack)
    fi
    local tok=""; [[ "$client_gui_token" != "-" ]] && tok=$client_gui_token
    INIT_PWD=$pwd INIT_GUI_TOKEN=$tok INIT_IB_AUTH=${ib_auth_pair:-} run_mirage_init "${a[@]}" \
        || { rm -rf "$tmp"; err "客户端配置生成失败 (见上方原因)"; }
    rm -rf "$tmp"
}

write_lite_server_config() { # file  (读 config_lite_server 局部变量)
    local f=$1
    if ! mirage_init_supported; then
        legacy_write_lite_server_config
        chmod 600 "$f"
        return
    fi
    local tmp
    tmp=$(init_tmpdir) || err "无法创建临时目录"
    local -a a=(--role lite-server -o "$f" --port "$port" --camouflage-host "$sni")
    (( pfs_enabled )) && a+=(--pfs)
    if [[ -n "$ss_up" ]]; then
        printf '%s\n' "$ss_up" > "${tmp}/upstream.json"
        a+=(--upstream-file "${tmp}/upstream.json")
    fi
    INIT_PWD=$pwd run_mirage_init "${a[@]}" || { rm -rf "$tmp"; err "轻量服务端配置生成失败 (见上方原因)"; }
    rm -rf "$tmp"
}

write_lite_client_config() { # file  (读 config_lite_client 局部变量)
    local f=$1
    if ! mirage_init_supported; then
        legacy_write_lite_client_config
        chmod 600 "$f"
        return
    fi
    [[ "${u:-}" == *:* ]] && err "代理用户名不能包含冒号 ':' (RFC 1929 user:pass 拆分歧义)"
    local -a a=(--role lite-client -o "$f" --server "$server" --server-port "$server_port"
        --camouflage-host "$sni" --listen "$listen" --port "$lport")
    [[ -n "$pfs_line" ]] && a+=(--pfs)
    INIT_PWD=$pwd INIT_IB_AUTH=${ib_auth_pair:-} run_mirage_init "${a[@]}" \
        || err "轻量客户端配置生成失败 (见上方原因)"
}

# ── 旧版 bash 拼 JSON 模板 (仅回退使用; 勿在此新增配置项) ──
legacy_write_server_config() {  # 读取调用方局部变量 (动态作用域); 仅旧二进制无 `init` 子命令时回退使用
    install -m 600 /dev/null "${ETC_DIR}/config_server.json"
    cat > "${ETC_DIR}/config_server.json" <<EOF
{
    "schema_version": 1,
    "log_level": "${log_str}",
    "log_file": "${LOG_DIR}/server.log",
    "inbounds": [
        {
            "type": "mirage_server",
            "tag": "mirage-in",
            "listen": "0.0.0.0",
            "port": ${port},
            "password": "$(json_escape "$pwd")",
            "camouflage_host": "$(json_escape "$sni")"${brutal_line}${pfs_line}
        }
    ],
    "outbounds": ${outbound_list},
    "gui": {
        "enabled": ${server_gui_enabled},
        "listen": "${server_gui_listen}"${server_gui_token_line},
        "stats_persist_path": "/var/lib/mirage-rs/stats_server.json"
    },
    "routing": {
        "default_outbound": "$(json_escape "$routing_default")",
        "rules": ${routing_rules}
    },
    "tuning": {
        "geodata_dir": "${ETC_DIR}/geosite",
        "block_private_targets": true
    }
}
EOF
    # 审计 P1: block_private_targets 默认开 —— 多用户公网服务端防认证客户端借机跳向内网。
    chmod 600 "${ETC_DIR}/config_server.json"
}

legacy_write_client_config() {  # 读取调用方局部变量 (动态作用域); 仅旧二进制无 `init` 子命令时回退使用
    install -m 600 /dev/null "${ETC_DIR}/config_client.json"
    cat > "${ETC_DIR}/config_client.json" <<EOF
{
    "schema_version": 1,
    "log_level": "${log_str}",
    "log_file": "${LOG_DIR}/client.log",${log_rotate_line}${cht_line}
    "inbounds": [
        ${inbounds_json}
    ],
    "outbounds": [
        {
            "type": "mirage",
            "tag": "proxy",
            "server": "$(json_escape "$srv_host")",
            "server_port": ${srv_port},
            "password": "$(json_escape "$pwd")",
            "camouflage_host": "$(json_escape "$sni")",
            "pool_size": ${pool_size}${pfs_line}
        },
        {
            "type": "direct",
            "tag": "direct"
        },
        {
            "type": "block",
            "tag": "block"
        }
    ],
    "gui": {
        "enabled": ${client_gui_enabled},
        "listen": "${client_gui_listen}"${client_gui_token_line},
        "stats_persist_path": "/var/lib/mirage-rs/stats_client.json"
    },
    ${routing_json},
    ${advanced_dns_line}
    "tuning": {
        "ebpf_mode": "auto",
        "udp_mux": ${udp_mux_bool},
        "geodata_dir": "${ETC_DIR}/geosite",
        "geo_sources": [
            {
                "name": "geosite",
                "kind": "geosite",
                "url": "https://github.com/v2fly/domain-list-community/releases/latest/download/dlc.dat",
                "via": "proxy"
            },
            {
                "name": "geoip",
                "kind": "geoip",
                "url": "https://github.com/v2fly/geoip/releases/latest/download/geoip.dat",
                "via": "proxy"
            }
        ]
    }
}
EOF
}

legacy_write_lite_server_config() {  # 读取调用方局部变量 (动态作用域); 仅旧二进制无 `init` 子命令时回退使用
    install -m 600 /dev/null "${ETC_DIR}/lite_server.json"
    cat > "${ETC_DIR}/lite_server.json" <<EOF
{
    "listen": "0.0.0.0",
    "port": ${port},
    "password": "$(json_escape "$pwd")",
    "sni": "$(json_escape "$sni")",
    "auth_ts_tolerance_secs": 60,
    "log_level": "info"${upstream_line}${pfs_line}
}
EOF
}

legacy_write_lite_client_config() {  # 读取调用方局部变量 (动态作用域); 仅旧二进制无 `init` 子命令时回退使用
    install -m 600 /dev/null "${ETC_DIR}/lite_client.json"
    cat > "${ETC_DIR}/lite_client.json" <<EOF
{
    "listen": "${listen}",
    "port": ${lport},
    "server": "$(json_escape "$server")",
    "server_port": ${server_port},
    "password": "$(json_escape "$pwd")",
    "sni": "$(json_escape "$sni")",
    "pool_size": 4,
    "log_level": "info"${auth_json}${pfs_line}
}
EOF
}

json_get() { # file key
    local file=$1 key=$2
    if command -v python3 >/dev/null 2>&1; then
        FILE="$file" KEY="$key" python3 -c '
import json, os
try:
    d = json.load(open(os.environ["FILE"]))
    ib = (d.get("inbounds") or [{}])[0]
    v = ib.get(os.environ["KEY"])
    if v is None: v = d.get(os.environ["KEY"])
    if v is not None: print(v)
except Exception:
    pass'
    else
        grep -oE "\"$key\"[[:space:]]*:[[:space:]]*(\"[^\"]*\"|[0-9]+|true|false)" "$file" | head -1 \
            | sed -E "s/\"$key\"[[:space:]]*:[[:space:]]*//; s/^\"//; s/\"$//"
    fi
}

# ── 并行迁移: 老版本 (< v0.15.0) 保持运行, 新版本部署到另一端口 ──
migrate_parallel_v15() {
    local lv=$1 rv=${2:-}
    title "Mirage-rs 跨版本并行迁移部署"

    local old_cfg="" is_lite=false old_port=""
    if [[ -f "${ETC_DIR}/config_server.json" ]]; then
        old_cfg="${ETC_DIR}/config_server.json"
        old_port=$(json_get "$old_cfg" port)
    elif [[ -f "${ETC_DIR}/lite_server.json" ]]; then
        old_cfg="${ETC_DIR}/lite_server.json"
        is_lite=true
        old_port=$(json_get "$old_cfg" port)
    fi
    [[ -z "$old_port" ]] && old_port="443"
    info "检测到老版本服务监听端口: ${old_port} (老服务将保持运行)"

    # 寻找默认未占用的候选端口
    local p suggested_port=""
    for p in 9443 8443 8444 10443 20443 30443; do
        if [[ "$p" != "$old_port" ]] && ! port_in_use "$p" tcp; then
            suggested_port="$p"
            break
        fi
    done
    [[ -z "$suggested_port" ]] && suggested_port="9443"

    local new_port
    new_port=$(ask_port "新版本监听端口" "$suggested_port" tcp)

    # 下载新版本二进制到独立路径
    local new_bin="/usr/local/bin/mirage-rs-v15"
    local tmp_bin
    tmp_bin=$(mktemp "${new_bin}.new.XXXXXX")
    info "下载新版本二进制 (${rv:-最新版})..."
    if ! fetch_release_binary "$tmp_bin"; then
        rm -f "$tmp_bin"
        err "下载失败, 老版本服务未受任何影响。"
    fi
    chmod 755 "$tmp_bin"
    mv -f "$tmp_bin" "$new_bin"
    ok "新版本二进制已就绪: ${new_bin}"

    # 生成新版本配置文件
    local new_cfg="${ETC_DIR}/config_server_v15.json"
    if [[ "$is_lite" == true ]]; then
        new_cfg="${ETC_DIR}/lite_server_v15.json"
    fi

    if [[ -f "$old_cfg" ]]; then
        if command -v python3 >/dev/null 2>&1; then
            OLD_CFG="$old_cfg" NEW_CFG="$new_cfg" NEW_PORT="$new_port" python3 -c '
import json, os
old_cfg = os.environ["OLD_CFG"]
new_cfg = os.environ["NEW_CFG"]
new_port = int(os.environ["NEW_PORT"])
try:
    with open(old_cfg, "r") as f:
        d = json.load(f)
    if "inbounds" in d and len(d["inbounds"]) > 0:
        d["inbounds"][0]["port"] = new_port
    if "port" in d:
        d["port"] = new_port
    if "log_file" in d:
        d["log_file"] = "/var/log/mirage-rs/server_v15.log"
    if "gui" in d and isinstance(d["gui"], dict) and d["gui"].get("enabled"):
        listen = d["gui"].get("listen", "")
        if ":" in listen:
            addr, port = listen.rsplit(":", 1)
            try:
                d["gui"]["listen"] = f"{addr}:{int(port)+1}"
            except ValueError:
                pass
        if "stats_persist_path" in d["gui"]:
            d["gui"]["stats_persist_path"] = "/var/lib/mirage-rs/stats_server_v15.json"
    with open(new_cfg, "w") as f:
        json.dump(d, f, indent=4)
except Exception:
    import shutil
    shutil.copyfile(old_cfg, new_cfg)
'
        else
            cp "$old_cfg" "$new_cfg"
            sed -i -E "s/\"port\"[[:space:]]*:[[:space:]]*[0-9]+/\"port\": ${new_port}/" "$new_cfg"
        fi
        chmod 600 "$new_cfg"
        ok "新版本配置已创建: ${new_cfg}"
    else
        warn "未找到老版本配置, 请使用新端口手动配置 ${new_cfg}"
    fi

    local subcmd="server"
    local old_svc_name="mirage-rs-server"
    if [[ "$is_lite" == true ]]; then
        subcmd="lite-server"
        old_svc_name="mirage-rs-lite-server"
    fi

    # 注册并启动新版本独立服务
    case "$INIT_SYS" in
        systemd)
            local unit_path="/etc/systemd/system/mirage-rs-server-v15.service"
            cat > "$unit_path" <<EOF
[Unit]
Description=Mirage-rs High-Performance Proxy (server v15 parallel)
After=network.target

[Service]
Type=simple
User=root
WorkingDirectory=${STATE_DIR}
ExecStart=${new_bin} ${subcmd} -c ${new_cfg}
Restart=on-failure
RestartSec=5s
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF
            systemctl daemon-reload 2>/dev/null || true
            systemctl enable --now mirage-rs-server-v15 2>/dev/null || true
            ;;
        openrc)
            local rc_path="/etc/init.d/mirage-rs-server-v15"
            cat > "$rc_path" <<EOF
#!/sbin/openrc-run
description="Mirage-rs Proxy (server v15 parallel)"
supervisor=supervise-daemon
command="${new_bin}"
command_args="${subcmd} -c ${new_cfg}"
directory="${STATE_DIR}"
output_log="${LOG_DIR}/server_v15.log"
error_log="${LOG_DIR}/server_v15.log"
EOF
            chmod 755 "$rc_path"
            rc-update add mirage-rs-server-v15 default 2>/dev/null || true
            rc-service mirage-rs-server-v15 start 2>/dev/null || true
            ;;
        sysvinit)
            local init_path="/etc/init.d/mirage-rs-server-v15"
            cat > "$init_path" <<EOF
#!/bin/sh
# chkconfig: 2345 20 80
# description: Mirage-rs Proxy (server v15 parallel)
### BEGIN INIT INFO
# Provides:          mirage-rs-server-v15
# Required-Start:    \$network \$remote_fs
# Required-Stop:     \$network \$remote_fs
# Default-Start:     2 3 4 5
# Default-Stop:      0 1 6
# Short-Description: Mirage-rs Proxy (server v15 parallel)
### END INIT INFO

NAME="mirage-rs-server-v15"
BIN="${new_bin}"
ARGS="${subcmd} -c ${new_cfg}"
PIDFILE="/var/run/mirage-rs-server-v15.pid"
LOGFILE="${LOG_DIR}/server_v15.log"
WORKDIR="${STATE_DIR}"

is_running() {
    [ -f "\$PIDFILE" ] && kill -0 "\$(cat "\$PIDFILE" 2>/dev/null)" 2>/dev/null
}

start() {
    if is_running; then echo "\$NAME already running (pid \$(cat "\$PIDFILE"))"; return 0; fi
    echo "Starting \$NAME..."
    cd "\$WORKDIR" 2>/dev/null || true
    ulimit -n 1048576 2>/dev/null || true
    ulimit -l unlimited 2>/dev/null || true
    nohup "\$BIN" \$ARGS >> "\$LOGFILE" 2>&1 &
    echo \$! > "\$PIDFILE"
    sleep 1
    if is_running; then echo "\$NAME started (pid \$(cat "\$PIDFILE"))"; else
        echo "\$NAME failed to start, see \$LOGFILE"; rm -f "\$PIDFILE"; return 1; fi
}

stop() {
    if ! is_running; then echo "\$NAME not running"; rm -f "\$PIDFILE"; return 0; fi
    echo "Stopping \$NAME..."
    kill "\$(cat "\$PIDFILE")" 2>/dev/null
    i=0; while is_running && [ \$i -lt 5 ]; do sleep 1; i=\$((i+1)); done
    is_running && kill -9 "\$(cat "\$PIDFILE")" 2>/dev/null
    rm -f "\$PIDFILE"
    echo "\$NAME stopped"
}

case "\$1" in
    start)   start ;;
    stop)    stop ;;
    restart) stop; start ;;
    status)  if is_running; then echo "\$NAME running (pid \$(cat "\$PIDFILE"))"; else echo "\$NAME stopped"; exit 3; fi ;;
    *)       echo "Usage: \$0 {start|stop|restart|status}"; exit 1 ;;
esac
EOF
            chmod 755 "$init_path"
            if command -v update-rc.d >/dev/null 2>&1; then
                update-rc.d mirage-rs-server-v15 defaults >/dev/null 2>&1 || true
            elif command -v chkconfig >/dev/null 2>&1; then
                chkconfig --add mirage-rs-server-v15 >/dev/null 2>&1 || true
                chkconfig mirage-rs-server-v15 on >/dev/null 2>&1 || true
            else
                warn "无 update-rc.d/chkconfig, 已装 init 脚本但未注册开机自启。"
            fi
            service mirage-rs-server-v15 start 2>/dev/null || "$init_path" start 2>/dev/null || true
            ;;
        *)
            info "未识别 init 系统, 可前台运行: ${new_bin} ${subcmd} -c ${new_cfg}"
            ;;
    esac

    ok "新版本服务部署完成并尝试启动 (端口: ${new_port})"
    info "老版本服务 (${old_svc_name}, 端口: ${old_port}) 保持运行中"
    warn "请在防火墙 / 云安全组放行新端口: ${new_port} (TCP；用 QUIC 传输时还需 UDP)"

    # 打印迁移步骤与停老服务命令
    title "并行迁移部署完成"
    cat >&2 <<EOM
  老版本: 端口 ${old_port}  保持运行, 现有客户端不受影响
  新版本: 端口 ${new_port}  已启动, 供 ≥ v0.15 客户端接入

  迁移步骤:
    1. 防火墙 / 云安全组放行 ${new_port} (TCP; 用 QUIC 时还需 UDP)
    2. 所有客户端 (PC / 网关 / Android) 升级到 ≥ v0.15
    3. 客户端节点端口改为 ${new_port}, 逐台确认能用
    4. 全部换完后停用老服务:
EOM
    case "$INIT_SYS" in
        systemd)
            echo "       systemctl stop ${old_svc_name} && systemctl disable ${old_svc_name}" >&2
            ;;
        openrc)
            echo "       rc-service ${old_svc_name} stop && rc-update del ${old_svc_name} default" >&2
            ;;
        sysvinit)
            echo "       service ${old_svc_name} stop && chkconfig ${old_svc_name} off" >&2
            ;;
        *)
            echo "       killall mirage-rs" >&2
            ;;
    esac
    cat >&2 <<'EOM'
    5. (可选) 想换回原端口: 改新版配置里的端口后重启新服务
EOM
}

# 按**服务名**控制/查询 (svc_ctl/service_active 按 role 走 svc_name; 更新/卸载需要
# 跨形态命中 lite-* 与并行迁移的 *-v15 服务)。
svc_ctl_by_name() { # action svc
    local action=$1 svc=$2
    case "$INIT_SYS" in
        openrc)   rc-service "$svc" "$action" 2>/dev/null || true ;;
        sysvinit) service "$svc" "$action" 2>/dev/null || "/etc/init.d/$svc" "$action" 2>/dev/null || true ;;
        systemd)  systemctl "$action" "$svc" 2>/dev/null || true ;;
        *) : ;;
    esac
}
service_active_by_name() { # svc
    local svc=$1
    case "$INIT_SYS" in
        systemd)  systemctl is-active --quiet "$svc" 2>/dev/null ;;
        openrc)   rc-service "$svc" status >/dev/null 2>&1 ;;
        sysvinit) [[ -x "/etc/init.d/$svc" ]] && "/etc/init.d/$svc" status >/dev/null 2>&1 ;;
        *) return 1 ;;
    esac
}

# 检查目标路径所在文件系统剩余空间 (MB)。
# 参数: $1=目录 (默认 BIN_PATH 所在目录, 不存在则回退 /); $2=可选测试注入剩余 MB。
# 阈值: <64MB 返回 1 (硬拦, 防 0 字节写坏配置/二进制); <256MB 打告警并返回 0; >=256MB 静默通过。
check_disk_space() {
    local target_dir="${1:-$(dirname "$BIN_PATH")}"
    local avail_mb="${2:-}"
    local min_mb=64
    local warn_mb=256

    if [[ -z "$avail_mb" ]]; then
        while [[ ! -d "$target_dir" && "$target_dir" != "/" ]]; do
            target_dir=$(dirname "$target_dir")
        done
        if ! command -v df >/dev/null 2>&1; then
            return 0
        fi
        avail_mb=$(df -Pm "$target_dir" 2>/dev/null | awk 'NR==2 {print $4}')
    fi
    [[ "$avail_mb" =~ ^[0-9]+$ ]] || return 0

    if (( avail_mb < min_mb )); then
        warn "磁盘剩余空间严重不足 (${avail_mb}MB < ${min_mb}MB, 路径: ${target_dir})。建议先清理日志 (如 journalctl --vacuum-size=100M 或 /var/log)。"
        return 1
    elif (( avail_mb < warn_mb )); then
        warn "磁盘剩余空间偏低 (${avail_mb}MB < ${warn_mb}MB, 路径: ${target_dir})。小容量 VPS 建议定期清理日志 (如 journalctl --vacuum-size=100M)。"
    fi
    return 0
}

# 检查 systemd journald 是否配置了 SystemMaxUse 上限; 未配置时仅打印一条非侵入建议,
# 不擅自修改宿主机 /etc/systemd/journald.conf。
# 参数: $1=可选 systemd 配置根目录 (默认 /etc/systemd, 供单测注入)。
journald_limit_hint() {
    local base="${1:-/etc/systemd}"
    local f
    for f in "${base}/journald.conf" "${base}/journald.conf.d"/*.conf; do
        [[ -f "$f" ]] || continue
        if grep -qE '^[[:space:]]*SystemMaxUse[[:space:]]*=' "$f" 2>/dev/null; then
            return 0
        fi
    done
    note <<< "  小容量 VPS 建议在 ${base}/journald.conf 中设置 SystemMaxUse=200M 并重启 systemd-journald, 防系统日志打满磁盘。"
}

# ── 二进制更新: 识别本地版本 → 对比仓库版本 → 校验下载 → 原子替换 → 重启活动服务 ──
update_binary() {
    title "Mirage-rs 二进制更新"
    if [[ ! -f "$BIN_PATH" ]]; then
        warn "未检测到已安装的二进制 ($BIN_PATH)。请先运行部署 (菜单 1/2/3)。"
        return
    fi
    check_disk_space "$(dirname "$BIN_PATH")" || {
        err "磁盘空间不足 (<64MB), 已中止更新以防损坏现有二进制。"
    }

    local lv
    if lv=$(local_version); then
        info "本地版本: $lv"
    else
        lv=""
        warn "无法识别本地版本 (二进制损坏或占位文件)。"
    fi

    # 允许指定目标 tag (留空=latest). 复用 select_version 填充 MIRAGE_TAG.
    select_version

    local rv
    if ! rv=$(remote_version) || [[ -z "$rv" ]]; then
        rv=""
        warn "无法获取仓库版本 (GitHub 限流 / 网络断)。"
        ask_yn "仍要强制重新下载并覆盖?" n || { info "已取消更新。"; return; }
    else
        info "仓库版本: $rv"
        if [[ -n "$lv" && "$lv" == "$rv" ]]; then
            ok "已是最新版本 ($lv)。"
            ask_yn "仍要强制重新下载覆盖?" n || return
        else
            local newest=""
            newest=$(printf '%s\n%s\n' "$lv" "$rv" | sort -V 2>/dev/null | tail -1) || true
            if [[ -z "$lv" || -z "$newest" ]]; then
                info "将安装仓库版本: $rv"
            elif [[ "$newest" == "$rv" ]]; then
                info "发现新版本: $lv → $rv"
            else
                warn "本地版本 ($lv) 似乎比仓库 ($rv) 更新 (开发构建?)。"
            fi
            ask_yn "确认更新到 ${rv:-仓库版本} ?" y || { info "已取消更新。"; return; }
        fi
    fi

    # 检测从 < v0.15.0 升级到 ≥ v0.15.0 的协议断代升级 (本机 < v0.15.0 且目标未知或目标 ≥ v0.15.0)
    if [[ -n "$lv" ]] && ! version_ge "${lv#v}" "0.15.0" && { [[ -z "$rv" ]] || version_ge "${rv#v}" "0.15.0"; }; then
        warn "本机已安装的 mirage 版本 ($lv) < v0.15.0"
        warn "协议不兼容, 所有客户端 (含 Android) 必须同步升级到 ≥ v0.15"
        if [[ -t 0 || -t 1 ]] && [[ -r /dev/tty ]] && [[ -z "${NONINTERACTIVE:-}" ]] && [[ "${DEBIAN_FRONTEND:-}" != "noninteractive" ]]; then
            local mig_choice
            mig_choice=$(ask_choice "检测到老版本升级, 请选择升级方案" \
                "原地升级 (继续现有流程, 停用老服务并替换)" \
                "并行迁移 (新版装到另一端口, 老服务保持运行)" \
                "取消更新")
            case "$mig_choice" in
                1)
                    info "选择原地升级, 继续现有流程..."
                    ;;
                2)
                    migrate_parallel_v15 "$lv" "$rv"
                    return 0
                    ;;
                3)
                    info "已取消更新。"
                    return 0
                    ;;
            esac
        fi
    fi

    # 下到同目录临时文件 → 校验通过再 rename 替换 (同 fs 原子, 避免覆盖运行中二进制的 ETXTBSY)
    local tmp
    tmp=$(mktemp "${BIN_PATH}.new.XXXXXX")
    if ! fetch_release_binary "$tmp"; then
        rm -f "$tmp"
        err "下载失败, 现有二进制保持不变。"
    fi
    chmod 755 "$tmp"
    mv -f "$tmp" "$BIN_PATH"
    ok "二进制已更新: $BIN_PATH"
    local nv; nv=$(local_version 2>/dev/null || true)
    [[ -n "$nv" ]] && ok "当前版本: $nv"

    # 重启当前活动的服务以加载新二进制 (未运行的不动)。审计 P2: 必须覆盖**所有形态** ——
    # 完整版 / 轻量版 (svc_name 随 LITE_MODE 变, 但另一种形态的服务可能也在跑) /
    # 并行迁移的 mirage-rs-server-v15。去重后逐个重启。
    local restarted=0 c uniq=()
    for role in server client; do
        c=$(svc_name "$role")
        [[ " ${uniq[*]-} " == *" $c "* ]] || uniq+=("$c")
    done
    for c in mirage-rs-server mirage-rs-client mirage-rs-lite-server mirage-rs-lite-client mirage-rs-server-v15; do
        [[ " ${uniq[*]-} " == *" $c "* ]] || uniq+=("$c")
    done
    for c in "${uniq[@]}"; do
        if service_active_by_name "$c"; then
            info "重启 $c 以加载新二进制 ..."
            svc_ctl_by_name restart "$c"
            restarted=1
        fi
    done
    (( restarted )) || info "未发现运行中的 mirage-rs 服务, 无需重启。"
}

# ── 显示服务端节点配置 (供复制到客户端做节点配置) ──
show_server_node() {
    title "服务端节点配置信息"
    local cfg="${ETC_DIR}/config_server.json"
    local export_file="${ETC_DIR}/node-export.txt"

    if [[ ! -f "$cfg" && ! -f "$export_file" ]]; then
        warn "未找到服务端配置 ($cfg)。请先在本机部署服务端 (菜单 1)。"
        return
    fi

    local node_uri=""
    [[ -f "$export_file" ]] && node_uri=$(cat "$export_file")

    if [[ -f "$cfg" ]]; then
        local port pwd sni brutal pfs
        port=$(json_get "$cfg" port)
        pwd=$(json_get "$cfg" password)
        sni=$(json_get "$cfg" camouflage_host)
        brutal=$(json_get "$cfg" brutal_rate_mbps); [[ -n "$brutal" ]] || brutal=0
        pfs=$(json_get "$cfg" pfs)

        echo "  监听端口:   $(_c 36 "${port:-?}")" >&2
        echo "  认证密码:   $(_c 36 "${pwd:-?}")" >&2
        echo "  伪装 SNI:   $(_c 36 "${sni:-?}")" >&2
        [[ "${pfs,,}" == "true" || "$pfs" == "1" ]] && \
            echo "  前向保密:   $(_c 32 "PFS 已开启")" >&2
        [[ "$brutal" =~ ^[0-9]+$ ]] && (( brutal > 0 )) && \
            echo "  Brutal:     $(_c 36 "${brutal} Mbps")" >&2
        echo >&2

        # 若配置里有 WireGuard 出站或旧 WG upstream, 额外显示出口信息与推导的公钥
        if command -v python3 >/dev/null 2>&1; then
            local wg_out_lines
            wg_out_lines=$(CFG="$cfg" python3 -c '
import json, os
try:
    d = json.load(open(os.environ["CFG"]))
    res = []
    for ob in d.get("outbounds", []):
        if ob.get("type") == "wireguard":
            res.append("%s\t%s\t%s\t%s" % (ob.get("tag", "wg-up"), ob.get("endpoint", ""), ob.get("address", ""), ob.get("private_key", "")))
    for ib in d.get("inbounds", []):
        u = ib.get("upstream")
        if isinstance(u, dict) and u.get("type") == "wireguard":
            res.append("inbound:%s\t%s\t%s\t%s" % (ib.get("tag", "mirage-in"), u.get("endpoint", ""), u.get("address", ""), u.get("private_key", "")))
    up = d.get("upstream")
    if isinstance(up, dict) and up.get("type") == "wireguard":
        res.append("lite-upstream\t%s\t%s\t%s" % (up.get("endpoint", ""), up.get("address", ""), up.get("private_key", "")))
    for line in res:
        print(line)
except Exception:
    pass
')
            if [[ -n "$wg_out_lines" ]]; then
                echo "  $(_c "1;35" "WireGuard 出口节点:")" >&2
                while IFS=$'\t' read -r w_tag w_ep w_addr w_priv; do
                    local w_pub="<无法推导公钥>"
                    if [[ -n "$w_priv" ]]; then
                        w_pub=$(derive_wg_pubkey "$w_priv")
                        [[ -z "$w_pub" ]] && w_pub="<未找到推导工具>"
                    fi
                    echo "    • 出站标签 (tag): $(_c 36 "$w_tag")" >&2
                    echo "      Endpoint:       $(_c 36 "$w_ep")" >&2
                    echo "      隧道内地址:     $(_c 36 "$w_addr")" >&2
                    echo "      本机公钥:       $(_c 32 "$w_pub")" >&2
                    echo "      (提示: 私钥已保密隐藏, 请将上述本机公钥登记至对端 WG peer 列表)" >&2
                done <<< "$wg_out_lines"
                echo >&2
            fi
        fi

        # 无现成导出串 → 现场探测公网 IP 重建
        if [[ -z "$node_uri" && -n "$pwd" && -n "$port" && -n "$sni" ]]; then
            local ip host
            ip=$(detect_public_ip || true)
            host=$(ask "公网地址 (域名/IP, 用于生成节点串)" "$ip")
            [[ -n "$host" ]] && node_uri=$(build_node_uri "$pwd" "$host" "$port" "$sni" "$pfs")
        fi
    fi

    if [[ -n "$node_uri" ]]; then
        section "客户端节点导入串 (复制到客户端)"
        echo "  $(_c 32 "$node_uri")" >&2
        echo >&2
        if command -v qrencode >/dev/null 2>&1; then
            qrencode -t UTF8 "$node_uri" >&2
            echo >&2
        fi
    else
        warn "未能生成节点串 (缺公网地址)。手动格式:"
        echo "      mirage://<密码>@<host>:<port>?sni=<sni>" >&2
    fi
}

setup_fhs() {
    check_disk_space "$(dirname "$BIN_PATH")" || {
        err "磁盘空间不足 (<64MB), 已中止安装以防损坏配置或二进制。"
    }
    info "创建 FHS 标准目录..."
    mkdir -p "$ETC_DIR" "$ETC_DIR/geosite" "$STATE_DIR" "$LOG_DIR"
    # 审计 P1: 权限收紧 —— STATE_DIR 内有 fakeip.cache / selector 状态等运行态数据 (700),
    # LOG_DIR 内有业务日志 (750); ETC_DIR 保持 755 (内含 600 的配置文件)。
    chmod 755 "$ETC_DIR" "$ETC_DIR/geosite"
    chmod 700 "$STATE_DIR"
    chmod 750 "$LOG_DIR"

    info "正在部署 Mirage-rs 核心二进制 (包含 CO-RE eBPF 模块)..."
    # 审计 P0: 只有用户**显式**设置 MIRAGE_LOCAL_BIN 才使用本地产物 —— 绝不再自动
    # 拷贝 CWD 下的 ./mirage 或 target/release/mirage (恶意目录里的同名文件会被当成
    # "本地构建" 直接提权安装)。
    if [[ -n "${MIRAGE_LOCAL_BIN:-}" ]]; then
        [[ -f "$MIRAGE_LOCAL_BIN" ]] || err "MIRAGE_LOCAL_BIN 指向的文件不存在: $MIRAGE_LOCAL_BIN"
        local tmp_local; tmp_local=$(mktemp "${BIN_PATH}.new.XXXXXX") || err "创建临时文件失败"
        if ! cp -f "$MIRAGE_LOCAL_BIN" "$tmp_local"; then
            rm -f "$tmp_local"; err "拷贝 $MIRAGE_LOCAL_BIN 失败"
        fi
        chmod 755 "$tmp_local"
        mv -f "$tmp_local" "$BIN_PATH"
        ok "已使用用户指定的本地二进制: $MIRAGE_LOCAL_BIN"
        return
    fi

    info "从 GitHub Release 下载预编译产物..."
    # 审计 P0: 先下载到 mktemp 临时文件 → verify_binary_integrity 校验 → 原子 mv 落位。
    # 下载/校验失败一律 fail-closed (err 退出), **绝不** touch 空占位文件再 chmod 755
    # —— 那会留下一个 "看似装好" 的空壳二进制。
    local tmp; tmp=$(mktemp "${BIN_PATH}.new.XXXXXX") || err "创建临时文件失败"
    if ! fetch_release_binary "$tmp"; then
        rm -f "$tmp"
        err "二进制下载或完整性校验失败。请检查网络后重试, 或显式指定 MIRAGE_LOCAL_BIN=/path/to/mirage 使用本地产物。"
    fi
    chmod 755 "$tmp"
    mv -f "$tmp" "$BIN_PATH"
    ok "核心程序部署完毕 (Aya CO-RE eBPF Ready)。"
}

# 按探测到的 init 系统分派服务注册. 未识别则打印手动启动命令.
# 轻量模式开关 (main 里询问后置位)。轻量 = 只做 SOCKS5→隧道全部转发,
# 不装分流/DNS/透明网关/看板。服务名仍是 mirage-rs-{server,client} —— 一个角色
# 一个服务, 避免完整版与轻量版两个 unit 抢同一个端口。
LITE_MODE=false

# 轻量模式下走 lite-server/lite-client 子命令 + 平铺的 lite_*.json 配置,
# 服务名也带 lite- 前缀以便与完整版区分 (systemctl status 一眼看出装的是哪个模式)。
#
# ⚠️ 两个模式的 unit 因此可以**并存**, 而它们默认监听同一端口 —— 装新模式前必须处理
#    旧模式的残留, 否则后启动的那个会 bind 失败。见 stop_other_mode_service。
svc_name() { [[ "$LITE_MODE" == true ]] && echo "mirage-rs-lite-$1" || echo "mirage-rs-$1"; }
svc_other_name() { [[ "$LITE_MODE" == true ]] && echo "mirage-rs-$1" || echo "mirage-rs-lite-$1"; }
svc_subcmd() { [[ "$LITE_MODE" == true ]] && echo "lite-$1" || echo "$1"; }
svc_cfg() {
    if [[ "$LITE_MODE" == true ]]; then
        echo "${ETC_DIR}/lite_$1.json"
    else
        echo "${ETC_DIR}/config_$1.json"
    fi
}

# 装某模式前, 处理另一模式遗留的同角色服务。
#
# 服务名区分后两个 unit 可以并存, 而它们默认监听**同一端口** —— 若旧模式的服务还开机
# 自启, 重启后两个抢一个端口, 后启动的 bind 失败, 表现为"装完却时好时坏"。这里主动
# 停掉并 disable 旧的 (不删配置, 用户想切回去只需重新跑安装)。
stop_other_mode_service() {
    local role=$1
    local other
    other=$(svc_other_name "$role")
    local found=false
    case "$INIT_SYS" in
        systemd)  [[ -f "/etc/systemd/system/${other}.service" ]] && found=true ;;
        openrc)   [[ -f "/etc/init.d/${other}" ]] && found=true ;;
        sysvinit) [[ -f "/etc/init.d/${other}" ]] && found=true ;;
    esac
    [[ "$found" == true ]] || return 0

    warn "检测到另一部署形态的同角色服务: ${other}"
    warn "两者默认监听同一端口, 并存会互抢 —— 将停止并禁用它 (配置文件保留, 不删)。"
    case "$INIT_SYS" in
        systemd)
            systemctl stop "$other" 2>/dev/null || true
            systemctl disable "$other" 2>/dev/null || true
            ;;
        openrc)
            rc-service "$other" stop 2>/dev/null || true
            rc-update del "$other" default 2>/dev/null || true
            ;;
        sysvinit)
            service "$other" stop 2>/dev/null || "/etc/init.d/$other" stop 2>/dev/null || true
            command -v chkconfig >/dev/null 2>&1 && chkconfig "$other" off 2>/dev/null || true
            command -v update-rc.d >/dev/null 2>&1 && update-rc.d -f "$other" remove 2>/dev/null || true
            ;;
    esac
    ok "已停用 ${other} (如需切回, 重新运行安装并选择对应形态即可)"
}

# 优先用二进制内置的 `mirage-rs service install` 注册 (systemd / OpenRC / init.d 统一模板, 安装前配置预检,
# 启动失败自动输出根因诊断)。以下情形回退到脚本自带的 setup_systemd/openrc/sysv:
#   - 二进制无 `service` 子命令 (旧版本);
#   - proxy_local 客户端需要 resolv.conf 守护的 ExecStartPost/ExecStopPost (内置模板不支持)。
setup_service_via_cli() { # role → 0=已处理, 1=需回退
    local role=$1 init_arg svc _subcmd _cfgpath
    [[ -x "$BIN_PATH" ]] && "$BIN_PATH" service --help >/dev/null 2>&1 || return 1
    [[ "$role" == "client" && "$CLIENT_PROXY_LOCAL" == true ]] && return 1
    case "$INIT_SYS" in
        systemd) init_arg=systemd ;;
        openrc)  init_arg=openrc ;;
        sysvinit) init_arg=initd ;;
        *) return 1 ;;
    esac
    svc=$(svc_name "$role")
    _subcmd=$(svc_subcmd "$role")
    _cfgpath=$(svc_cfg "$role")
    mkdir -p "$LOG_DIR" "$STATE_DIR"
    # 配置已在生成阶段校验过, 这里 --skip-check 避免重复报错 (lite 配置格式也不走完整 check)。
    "$BIN_PATH" service --init "$init_arg" --name "$svc" install \
        --role "$_subcmd" -c "$_cfgpath" --bin "$BIN_PATH" --workdir "$STATE_DIR" --enable --skip-check \
        || return 1
    # restart 兼容首装与升级 (已运行时让新配置生效); 失败会自动检索启动错误并给出排障建议。
    if "$BIN_PATH" service --init "$init_arg" --name "$svc" restart; then
        ok "服务已创建并启用: ${svc} (${INIT_SYS})"
    else
        warn "服务 ${svc} 已安装但未能启动, 上方为自动诊断; 可用 \`${BIN_PATH} service --name ${svc} errors\` 再次查看。"
    fi
    [[ "$INIT_SYS" == systemd ]] && journald_limit_hint
    [[ "$INIT_SYS" == sysvinit ]] && warn "SysV 无进程守护, 崩溃不会自动重启 (如需守护请用 systemd/OpenRC 系统)。"
    return 0
}

setup_service() {
    local role=$1
    stop_other_mode_service "$role"
    local _subcmd _cfgpath
    _subcmd=$(svc_subcmd "$role")
    _cfgpath=$(svc_cfg "$role")
    setup_service_via_cli "$role" && return 0
    case "$INIT_SYS" in
        systemd)  setup_systemd "$role" ;;
        openrc)   setup_openrc  "$role" ;;
        sysvinit) setup_sysv    "$role" ;;
        *)
            warn "未识别的 init 系统 (非 systemd/OpenRC/SysV), 跳过服务注册。"
            info "可手动前台运行: ${BIN_PATH} ${_subcmd} -c ${_cfgpath}"
            ;;
    esac
}

# SysV init (老 Debian/CentOS6/精简系统). LSB 头 + 自包含 nohup+pidfile 管理,
# 不依赖 start-stop-daemon 或 RHEL /etc/init.d/functions, 最大可移植性.
# 注意: SysV 无 supervisor, 崩溃不自动重启 (systemd/OpenRC 才有). 可接受降级.
setup_sysv() {
    local role=$1
    local _subcmd _cfgpath svc
    _subcmd=$(svc_subcmd "$role")
    _cfgpath=$(svc_cfg "$role")
    svc=$(svc_name "$role")
    local init_path="/etc/init.d/${svc}"

    cat > "$init_path" <<EOF
#!/bin/sh
# chkconfig: 2345 20 80
# description: Mirage-rs High-Performance Proxy (${role})
### BEGIN INIT INFO
# Provides:          ${svc}
# Required-Start:    \$network \$remote_fs
# Required-Stop:     \$network \$remote_fs
# Default-Start:     2 3 4 5
# Default-Stop:      0 1 6
# Short-Description: Mirage-rs High-Performance Proxy (${role})
### END INIT INFO

NAME="${svc}"
BIN="${BIN_PATH}"
ARGS="${_subcmd} -c ${_cfgpath}"
# /var/run 而非 /run: 老系统 (CentOS6) 只有 /var/run; 新系统 /var/run→/run symlink, 通吃.
PIDFILE="/var/run/${svc}.pid"
LOGFILE="${LOG_DIR}/${role}.log"
WORKDIR="${STATE_DIR}"

is_running() {
    [ -f "\$PIDFILE" ] && kill -0 "\$(cat "\$PIDFILE" 2>/dev/null)" 2>/dev/null
}

start() {
    if is_running; then echo "\$NAME already running (pid \$(cat "\$PIDFILE"))"; return 0; fi
    echo "Starting \$NAME..."
    cd "\$WORKDIR" 2>/dev/null || true
    ulimit -n 1048576 2>/dev/null || true
    ulimit -l unlimited 2>/dev/null || true
    nohup "\$BIN" \$ARGS >> "\$LOGFILE" 2>&1 &
    echo \$! > "\$PIDFILE"
    sleep 1
    if is_running; then echo "\$NAME started (pid \$(cat "\$PIDFILE"))"; else
        echo "\$NAME failed to start, see \$LOGFILE"; rm -f "\$PIDFILE"; return 1; fi
}

stop() {
    if ! is_running; then echo "\$NAME not running"; rm -f "\$PIDFILE"; return 0; fi
    echo "Stopping \$NAME..."
    kill "\$(cat "\$PIDFILE")" 2>/dev/null
    i=0; while is_running && [ \$i -lt 5 ]; do sleep 1; i=\$((i+1)); done
    is_running && kill -9 "\$(cat "\$PIDFILE")" 2>/dev/null
    rm -f "\$PIDFILE"
    echo "\$NAME stopped"
}

case "\$1" in
    start)   start ;;
    stop)    stop ;;
    restart) stop; start ;;
    status)  if is_running; then echo "\$NAME running (pid \$(cat "\$PIDFILE"))"; else echo "\$NAME stopped"; exit 3; fi ;;
    *)       echo "Usage: \$0 {start|stop|restart|status}"; exit 1 ;;
esac
EOF
    chmod 755 "$init_path"

    # 注册开机自启: Debian 系 update-rc.d, RHEL 系 chkconfig, 都没有则仅装脚本
    if command -v update-rc.d >/dev/null 2>&1; then
        update-rc.d "$svc" defaults >/dev/null 2>&1 || true
    elif command -v chkconfig >/dev/null 2>&1; then
        chkconfig --add "$svc" >/dev/null 2>&1 || true
        chkconfig "$svc" on >/dev/null 2>&1 || true
    else
        warn "无 update-rc.d/chkconfig, 已装 init 脚本但未注册开机自启。"
    fi

    "$init_path" restart >/dev/null 2>&1 || "$init_path" start >/dev/null 2>&1 || true
    ok "SysV init 服务已创建并启用: ${svc} (${init_path})"
    warn "SysV 无进程守护, 崩溃不会自动重启 (如需守护请用 systemd/OpenRC 系统)。"
}

# OpenRC (Alpine / Gentoo) 服务. 用 supervise-daemon 实现崩溃自动重启 (对齐
# systemd Restart=on-failure). memlock unlimited 供 eBPF 用.
setup_openrc() {
    local role=$1
    local _subcmd _cfgpath svc
    _subcmd=$(svc_subcmd "$role")
    _cfgpath=$(svc_cfg "$role")
    svc=$(svc_name "$role")
    local init_path="/etc/init.d/${svc}"

    cat > "$init_path" <<EOF
#!/sbin/openrc-run

name="Mirage-rs (${role})"
description="Mirage-rs High-Performance Proxy (${role})"

supervisor=supervise-daemon
command="${BIN_PATH}"
command_args="${_subcmd} -c ${_cfgpath}"
directory="${STATE_DIR}"
pidfile="/run/${svc}.pid"
respawn_delay=3
output_log="${LOG_DIR}/${role}.log"
error_log="${LOG_DIR}/${role}.log"

# 高 fd 上限 + memlock 无限 (eBPF map 分配需要, 老内核尤其)
rc_ulimit="-n 1048576 -l unlimited"

depend() {
    need net
    after firewall
}
EOF
    chmod 755 "$init_path"
    rc-update add "$svc" default >/dev/null 2>&1 || true
    # restart 兼容首次安装 (未运行时 restart 等价 start)
    if rc-service "$svc" restart >/dev/null 2>&1; then
        ok "OpenRC 服务已创建并启用: ${svc} (/etc/init.d/${svc})"
    else
        rc-service "$svc" start >/dev/null 2>&1 || true
        ok "OpenRC 服务已创建: ${svc}。若未自动启动请查看 ${LOG_DIR}/${role}.log"
    fi
}

setup_systemd() {
    local role=$1
    local _subcmd _cfgpath service_path
    _subcmd=$(svc_subcmd "$role")
    _cfgpath=$(svc_cfg "$role")
    service_path="/etc/systemd/system/$(svc_name "$role").service"

    # proxy_local 客户端: 把 resolv.conf 的改动绑到服务生命周期。ExecStopPost 即便主进程被
    # SIGKILL 也会执行 → 服务一停就还原, 不会留下"指着死 mirage 的 resolv.conf = 机器没 DNS"。
    local resolv_lines=""
    if [[ "$role" == "client" && "$CLIENT_PROXY_LOCAL" == true ]]; then
        write_resolv_guard
        resolv_lines="ExecStartPost=${RESOLV_GUARD} apply
ExecStopPost=${RESOLV_GUARD} restore"
    fi

    cat > "$service_path" <<EOF
[Unit]
Description=Mirage-rs High-Performance Proxy (${role})
After=network.target

[Service]
Type=simple
User=root
WorkingDirectory=${STATE_DIR}
ExecStart=${BIN_PATH} ${_subcmd} -c ${_cfgpath}
${resolv_lines}
Restart=on-failure
RestartSec=3
LimitNOFILE=1048576
LimitMEMLOCK=infinity

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable "$(svc_name "$role").service" --now
    ok "Systemd 服务已创建并启用: $(svc_name "$role").service"
    journald_limit_hint
}

# ──────────────────────────────────────────────────────────────────────────────
# 交互式配置生成
# ──────────────────────────────────────────────────────────────────────────────
generate_password() {
    head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n'
}

# 询问是否配置 Shadowsocks 上游出口 (中转站模式)。
# 输出: 配了则把 JSON 对象写到 stdout (供调用方拼进配置), 不配则输出空串。
# 提示与告警走 stderr, 不污染返回值。
# 上游出口引导。返回一段 JSON (不配则返回空串)。
ask_upstream() {
    section_box "上游出口 (可选, 本机做中转)" <<'EOM'
  默认服务端直接连目标。配了上游, 流量改为:
    客户端 ─(Mirage)─▶ 本机 ─(SS / WireGuard)─▶ 上游出口 ─▶ 目标
  用于本机只做中转、出口在另一台机器 (如落地解锁机)。
EOM
    # $1=force: 调用方已确认要配 (菜单「修改服务端上游出口」), 跳过是否询问
    [[ "${1:-}" == force ]] || ask_yn "是否配置上游出口?" n || { echo ""; return; }

    local kind
    kind=$(ask_choice "上游类型" \
        "Shadowsocks (仅 TCP)" \
        "WireGuard (TCP + UDP 同一出口)")
    if [[ "$kind" == "2" ]]; then
        ask_wg_upstream
        return
    fi

    local ss_server ss_port ss_pwd ss_method ss_udp
    ss_server=$(ask "上游 SS 服务器地址 (域名或 IP)" "")
    if [[ -z "$ss_server" ]]; then
        warn "未填服务器地址, 跳过上游配置 (仍走直连)"
        echo ""; return
    fi
    ss_port=$(ask "上游 SS 端口" "8388")
    local m
    m=$(ask_choice "上游 SS 加密方式" \
        "aes-256-gcm                    兼容性最好" \
        "chacha20-ietf-poly1305         无 AES 硬件加速时更快" \
        "aes-128-gcm" \
        "2022-blake3-aes-256-gcm        SIP022, 安全性最好" \
        "2022-blake3-chacha20-poly1305  SIP022, 无 AES 加速时更快" \
        "2022-blake3-aes-128-gcm        SIP022")
    case "$m" in
        1) ss_method="aes-256-gcm" ;;
        2) ss_method="chacha20-ietf-poly1305" ;;
        3) ss_method="aes-128-gcm" ;;
        4) ss_method="2022-blake3-aes-256-gcm" ;;
        5) ss_method="2022-blake3-chacha20-poly1305" ;;
        6) ss_method="2022-blake3-aes-128-gcm" ;;
    esac

    if [[ "$ss_method" == 2022-* ]]; then
        local psk_bytes=32
        [[ "$ss_method" == *aes-128* ]] && psk_bytes=16
        note <<EOM
  SIP022 密码必须是 base64 编码的 ${psk_bytes} 字节密钥, 不是任意字符串。
EOM
        local pwd_choice
        pwd_choice=$(ask_choice "上游 SS 密码选择" "自动生成 ${psk_bytes} 字节密钥" "手动粘贴已有密钥")
        if [[ "$pwd_choice" == "1" ]]; then
            ss_pwd=$(generate_ss_password "$psk_bytes")
            ok "已自动生成密码: $(_c 36 "$ss_pwd")"
        else
            ss_pwd=$(ask "上游 SS 密码 (${psk_bytes} 字节 base64)" "")
        fi
    else
        ss_pwd=$(ask "上游 SS 密码" "")
    fi
    if [[ -z "$ss_pwd" ]]; then
        warn "未填密码, 跳过上游配置 (仍走直连)"
        echo ""; return
    fi
    # legacy 流式加密 (aes-256-cfb 等) 不提供选项: 无完整性校验、已废弃、易被主动探测识别。

    note <<'EOM'
  SS 上游不转发 UDP。阻断 (推荐): QUIC 自动回落 TCP, 游戏 / WebRTC 不可用。
  直连: UDP 从本机 IP 出去, 与 TCP 出口不一致, 落地解锁会时灵时不灵。
EOM
    if ask_yn "让 UDP 从本机直连? (不推荐, n = 阻断)" n; then
        ss_udp="direct"
        warn "UDP 将从本机 IP 出去, 与 TCP 出口不一致 —— 请确认你不介意"
    else
        ss_udp="block"
    fi

    ok "上游出口: ${ss_server}:${ss_port} (${ss_method}, udp=${ss_udp})"
    printf '{ "type": "shadowsocks", "server": "%s", "server_port": %s, "password": "%s", "method": "%s", "udp": "%s" }' \
        "$(json_escape "$ss_server")" "$ss_port" "$(json_escape "$ss_pwd")" "$ss_method" "$ss_udp"
}

generate_ss_password() {
    local bytes="${1:-32}"
    if command -v openssl >/dev/null 2>&1; then
        openssl rand -base64 "$bytes"
    elif command -v python3 >/dev/null 2>&1; then
        python3 -c "import secrets, base64; print(base64.b64encode(secrets.token_bytes($bytes)).decode())"
    else
        head -c "$bytes" /dev/urandom | base64
    fi
}

generate_wg_keypair() {
    local priv="" pub=""
    if [[ -x "$BIN_PATH" ]]; then
        local out
        if out=$("$BIN_PATH" wg-keygen 2>/dev/null); then
            priv=$(echo "$out" | awk -F': ' '/private_key/{print $2}')
            pub=$(echo "$out" | awk -F': ' '/public_key/{print $2}')
        fi
    fi
    if [[ -z "$priv" ]] && command -v wg >/dev/null 2>&1; then
        priv=$(wg genkey 2>/dev/null)
        [[ -n "$priv" ]] && pub=$(printf "%s" "$priv" | wg pubkey 2>/dev/null)
    fi
    if [[ -n "$priv" && -n "$pub" ]]; then
        printf "%s\t%s" "$priv" "$pub"
        return 0
    fi
    return 1
}

derive_wg_pubkey() {
    local priv="$1"
    local pub=""
    if [[ -x "$BIN_PATH" ]]; then
        pub=$(printf "%s" "$priv" | "$BIN_PATH" wg-pubkey 2>/dev/null || true)
    elif command -v wg >/dev/null 2>&1; then
        pub=$(printf "%s" "$priv" | wg pubkey 2>/dev/null || true)
    fi
    echo "$pub"
}

generate_wg_psk() {
    if [[ -x "$BIN_PATH" ]]; then
        local out
        out=$("$BIN_PATH" wg-keygen --psk 2>/dev/null)
        echo "$out" | awk -F': ' '/preshared_key/{print $2}'
    elif command -v openssl >/dev/null 2>&1; then
        openssl rand -base64 32
    elif command -v python3 >/dev/null 2>&1; then
        python3 -c "import secrets, base64; print(base64.b64encode(secrets.token_bytes(32)).decode())"
    else
        head -c 32 /dev/urandom | base64
    fi
}

# WireGuard 上游引导。
# 把 wg-quick 格式的配置文件 (含 wgcf 生成的 wgcf-profile.conf) 转成 WireGuard 出站 JSON (无 tag)。
# 取第一个 IPv4 Address 作隧道内地址 (隧道内只支持单个地址), 第一个 IPv4 DNS 作隧道内 DNS。
# 缺私钥 / 对端公钥 / Endpoint / IPv4 地址时返回 1。纯 awk, 不依赖 python3。
wg_conf_to_outbound() { # file
    awk -F'=' '
        function trim(x) { gsub(/^[ \t]+|[ \t\r]+$/, "", x); return x }
        function esc(x) { gsub(/\\/, "\\\\", x); gsub(/"/, "\\\"", x); return x }
        /^[ \t]*#/ { next }
        /^[ \t]*\[/ { sec = tolower(trim($0)); next }
        NF < 2 { next }
        {
            key = tolower(trim($1)); val = trim(substr($0, index($0, "=") + 1))
            if (sec == "[interface]") {
                if (key == "privatekey") priv = val
                else if (key == "mtu") mtu = val
                else if (key == "address" || key == "dns") {
                    n = split(val, parts, ",")
                    for (i = 1; i <= n; i++) {
                        p = trim(parts[i]); sub(/\/.*/, "", p)
                        if (p ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) {
                            if (key == "address" && addr == "") addr = p
                            if (key == "dns" && dns == "") dns = p
                        }
                    }
                }
            } else if (sec == "[peer]") {
                if (key == "publickey") pub = val
                else if (key == "presharedkey") psk = val
                else if (key == "endpoint") ep = val
                else if (key == "persistentkeepalive") ka = val
            }
        }
        END {
            if (priv == "" || pub == "" || ep == "" || addr == "") exit 1
            if (mtu !~ /^[0-9]+$/) mtu = 1420
            out = sprintf("{ \"type\": \"wireguard\", \"private_key\": \"%s\", \"peer_public_key\": \"%s\", \"endpoint\": \"%s\", \"address\": \"%s\", \"mtu\": %s, \"udp\": \"tunnel\"", esc(priv), esc(pub), esc(ep), addr, mtu)
            if (psk != "") out = out sprintf(", \"preshared_key\": \"%s\"", esc(psk))
            if (dns != "") out = out sprintf(", \"dns\": \"%s\"", dns)
            if (ka ~ /^[0-9]+$/ && ka > 0) out = out sprintf(", \"persistent_keepalive\": %s", ka)
            print out " }"
        }
    ' "$1"
}

# 从 wg-quick 配置文件 (或现场用 wgcf 注册 Cloudflare WARP) 导入 WireGuard 上游。输出出站 JSON 或空串。
import_wg_conf_upstream() {
    local conf=""
    if command -v wgcf >/dev/null 2>&1 && ask_yn "检测到 wgcf, 是否现场注册 Cloudflare WARP 并生成配置?" n; then
        local wdir="${ETC_DIR}/wgcf"
        mkdir -p "$wdir"
        # wgcf 在当前目录读写 wgcf-account.toml / wgcf-profile.conf; 已注册过则只重新生成
        if ( cd "$wdir" && { [[ -f wgcf-account.toml ]] || wgcf register --accept-tos >&2; } && wgcf generate >&2 ); then
            conf="${wdir}/wgcf-profile.conf"
            chmod 600 "$wdir"/* 2>/dev/null || true
        else
            warn "wgcf 注册 / 生成失败"
        fi
    fi
    [[ -z "$conf" ]] && conf=$(ask "WireGuard 配置文件路径 (如 wgcf 生成的 wgcf-profile.conf)" "./wgcf-profile.conf")
    if [[ ! -r "$conf" ]]; then
        warn "读不到 ${conf}"
        echo ""; return
    fi
    local ob
    if ! ob=$(wg_conf_to_outbound "$conf"); then
        warn "${conf} 缺少 PrivateKey / PublicKey / Endpoint / IPv4 Address, 无法导入"
        echo ""; return
    fi
    ok "已从 ${conf} 导入 WireGuard 上游 (隧道内 IPv4 地址; 配置里的 IPv6 地址不使用)"
    info "该配置的密钥已在对端登记 (wgcf 注册时已完成), 无需再登记本机公钥"
    echo "$ob"
}

ask_wg_upstream() {
    note <<'EOM'
  WireGuard 上游: TCP 与 UDP 同一出口 IP。需在上游 WG 服务端登记本机公钥,
  或直接导入 wg-quick 配置文件 (如 wgcf 生成的 Cloudflare WARP 配置)。
EOM
    local src
    src=$(ask_choice "WireGuard 上游来源" "手动填写 (自建 WG 服务端)" "导入配置文件 (wgcf-profile.conf 等 wg-quick 格式)")
    if [[ "$src" == "2" ]]; then
        import_wg_conf_upstream
        return
    fi
    local wg_priv="" wg_local_pub=""
    local priv_choice
    priv_choice=$(ask_choice "本机 WireGuard 私钥" "自动生成" "粘贴已有私钥")
    if [[ "$priv_choice" == "1" ]]; then
        local kp
        if kp=$(generate_wg_keypair); then
            wg_priv=$(echo "$kp" | cut -f1)
            wg_local_pub=$(echo "$kp" | cut -f2)
            ok "已自动生成 WireGuard 密钥对"
        else
            warn "未找到 mirage wg-keygen 或 wg 工具, 请手动输入私钥"
            wg_priv=$(ask "本机私钥 (base64)" "")
            [[ -n "$wg_priv" ]] && wg_local_pub=$(derive_wg_pubkey "$wg_priv")
        fi
    else
        wg_priv=$(ask "本机私钥 (base64)" "")
        [[ -n "$wg_priv" ]] && wg_local_pub=$(derive_wg_pubkey "$wg_priv")
    fi

    if [[ -z "$wg_priv" ]]; then
        warn "未填私钥, 跳过上游配置 (仍走直连)"
        echo ""; return
    fi

    if [[ -n "$wg_local_pub" ]]; then
        echo >&2
        echo "  本机公钥: $(_c 32 "$wg_local_pub")" >&2
        warn "请把上面的公钥登记到上游 WireGuard 服务端的 peer 列表"
        echo >&2
    fi

    local wg_pub wg_ep wg_addr wg_dns wg_psk="" wg_udp mtu
    wg_pub=$(ask "对端公钥 (base64)" "")
    wg_ep=$(ask "对端 endpoint (host:port)" "")
    wg_addr=$(ask "本机在隧道内的地址 (不带掩码, 如 10.0.0.2)" "")
    if [[ -z "$wg_pub" || -z "$wg_ep" || -z "$wg_addr" ]]; then
        warn "WireGuard 上游信息不完整, 跳过 (仍走直连)"
        echo ""; return
    fi

    local psk_choice
    psk_choice=$(ask_choice "预共享密钥 (PSK, 可选)" "不使用 PSK" "自动生成 32 字节 PSK" "粘贴已有 PSK")
    case "$psk_choice" in
        2)
            wg_psk=$(generate_wg_psk)
            ok "已生成 PSK: $(_c 36 "$wg_psk") (上游 WG 服务端需配同一个)"
            ;;
        3)
            wg_psk=$(ask "粘贴对端 PSK (base64)" "")
            ;;
        *)
            wg_psk=""
            ;;
    esac

    mtu=$(ask "隧道 MTU" "1420")

    note <<'EOM'
  隧道内 DNS 建议填: 域名经隧道解析, CDN / 流媒体才会按对端地区选节点。
  留空则在本机解析, 目标 IP 按本机位置挑选。
EOM
    wg_dns=$(ask "隧道内 DNS 服务器 IP (留空 = 本机解析)" "")

    # WG 隧道能承载 UDP, 出口与 TCP 一致, 所以默认 tunnel —— 不像 SS 那样需要 block 兜底。
    wg_udp="tunnel"

    ok "上游出口: WireGuard ${wg_ep} (隧道内 ${wg_addr}, udp=${wg_udp})"
    local extra=""
    [[ -n "$wg_psk" ]] && extra="${extra}, \"preshared_key\": \"$(json_escape "$wg_psk")\""
    [[ -n "$wg_dns" ]] && extra="${extra}, \"dns\": \"$(json_escape "$wg_dns")\""
    printf '{ "type": "wireguard", "private_key": "%s", "peer_public_key": "%s", "endpoint": "%s", "address": "%s", "mtu": %s, "udp": "%s"%s }' \
        "$(json_escape "$wg_priv")" "$(json_escape "$wg_pub")" "$(json_escape "$wg_ep")" \
        "$(json_escape "$wg_addr")" "$mtu" "$wg_udp" "$extra"
}

# 一行描述配置里当前的上游出口 (完整版与轻量版通用)。需 python3。
server_upstream_summary() { # file
    CFG="$1" python3 -c '
import json, os
d = json.load(open(os.environ["CFG"]))

def desc_u(u):
    if not u: return ""
    tag_str = (" [tag=%s]" % u["tag"]) if "tag" in u else ""
    if u.get("type") == "shadowsocks":
        return "Shadowsocks %s:%s (%s, udp=%s)%s" % (u.get("server"), u.get("server_port"), u.get("method"), u.get("udp", "block"), tag_str)
    if u.get("type") == "wireguard":
        return "WireGuard %s (隧道内 %s)%s" % (u.get("endpoint"), u.get("address"), tag_str)
    return str(u.get("type"))

if "inbounds" in d:
    obs = d.get("outbounds", [])
    routing = d.get("routing", {})
    def_ob = routing.get("default_outbound", "direct")
    rules = routing.get("rules", [])
    
    up_obs = [desc_u(ob) for ob in obs if ob.get("type") in ("shadowsocks", "wireguard")]
    legacy_ups = [desc_u(ib.get("upstream")) for ib in d.get("inbounds", []) if ib.get("type") == "mirage_server" and ib.get("upstream")]
    
    parts = []
    if up_obs:
        parts.append("; ".join(up_obs))
    if legacy_ups:
        parts.append("旧入站: " + "; ".join(legacy_ups))
    
    if parts:
        summary = "; ".join(parts)
        if rules and len(rules) > 0:
            summary += f" (默认: {def_ob}, {len(rules)}条规则)"
        elif def_ob != "direct":
            summary += f" (默认: {def_ob})"
        print(summary)
    else:
        print("直连 (未配上游)")
else:
    u = d.get("upstream")
    if u:
        print(desc_u(u))
    else:
        print("直连 (未配上游)")
'
}

# 把上游写进服务端配置 (json 为空串 = 移除, 恢复直连)。原子替换, 保留 600 权限。
# 完整版写到每个 TCP 的 mirage_server 入站 (QUIC 入站不支持上游, 跳过); 轻量版写顶层。
# 输出改动的入站数, 0 个可改时返回非零。
apply_server_upstream() { # file json
    CFG="$1" UP="$2" python3 -c '
import json, os, sys, tempfile
path = os.environ["CFG"]
up = json.loads(os.environ["UP"]) if os.environ["UP"] else None
d = json.load(open(path))
if "inbounds" in d:
    targets = [ib for ib in d["inbounds"]
               if ib.get("type") == "mirage_server" and ib.get("transport", "tcp") != "quic"]
else:
    targets = [d]
for t in targets:
    if up is None: t.pop("upstream", None)
    else: t["upstream"] = up
if not targets: sys.exit(1)
fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path) or ".")
with os.fdopen(fd, "w") as f:
    json.dump(d, f, indent=4, ensure_ascii=False)
    f.write("\n")
os.chmod(tmp, 0o600)
os.replace(tmp, path)
print(len(targets))
'
}

# 迁移入站上的旧 upstream 为顶层独立出站
server_migrate_legacy_upstream() { # file
    CFG="$1" python3 -c '
import json, os, sys, tempfile
path = os.environ["CFG"]
d = json.load(open(path))
if "inbounds" not in d:
    sys.exit(1)
obs = d.setdefault("outbounds", [{"type": "direct", "tag": "direct"}])
routing = d.setdefault("routing", {"default_outbound": "direct", "rules": []})

# 每个带 upstream 的入站迁成「独立出站 + 按入站 tag 的规则」(前插, 优先于其它规则),
# 默认出站不动 —— 其它入站 (如不支持上游的 QUIC 入站) 行为保持不变。
migrated = 0
new_rules = []
for ib in d.get("inbounds", []):
    up = ib.pop("upstream", None)
    if up:
        migrated += 1
        tag = "ss-up" if up.get("type") == "shadowsocks" else "wg-up"
        base_tag = tag
        suffix = 1
        while any(o.get("tag") == tag for o in obs):
            tag = f"{base_tag}-{suffix}"
            suffix += 1
        up["tag"] = tag
        obs.append(up)
        new_rules.append({"inbound": [ib.get("tag", "mirage-in")], "outbound": tag})

routing["rules"] = new_rules + routing.get("rules", [])

if migrated == 0:
    sys.exit(1)

fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path) or ".")
with os.fdopen(fd, "w") as f:
    json.dump(d, f, indent=4, ensure_ascii=False)
    f.write("\n")
os.chmod(tmp, 0o600)
os.replace(tmp, path)
print(migrated)
'
}

# 改服务端配置的统一入口: 在同目录临时副本上执行改写函数 → `check` 通过 → 备份原文件为 .bak
# 再原子替换。改写失败或校验不过时正式配置一字不动 —— 若直接改正式文件再校验, 服务端的
# 热重载会先读到这份坏配置。改写函数的 stdout 原样透传 (供调用方取返回值)。
stage_and_commit() { # file func [args...]
    local cfg fn=$2
    # 配置是软链接时改写其真实目标 (mv 到链接路径会把链接替换成普通文件)
    cfg=$(readlink -f "$1" 2>/dev/null) || cfg=$1
    shift 2
    local tmp
    tmp=$(mktemp "${cfg}.new.XXXXXX") || return 3
    chmod 600 "$tmp"
    cp -f "$cfg" "$tmp"
    if ! "$fn" "$tmp" "$@"; then
        rm -f "$tmp"; return 1
    fi
    if [[ -x "$BIN_PATH" ]] && ! "$BIN_PATH" check -c "$tmp" >&2; then
        rm -f "$tmp"; return 2
    fi
    cp -p "$cfg" "${cfg}.bak"
    mv -f "$tmp" "$cfg"
}

# 新增顶层出站
server_add_outbound() { # file outbound_json
    CFG="$1" OB="$2" python3 -c '
import json, os, sys, tempfile
path = os.environ["CFG"]
ob = json.loads(os.environ["OB"])
d = json.load(open(path))
obs = d.setdefault("outbounds", [{"type": "direct", "tag": "direct"}])
d.setdefault("routing", {"default_outbound": "direct", "rules": []})
tag = ob.get("tag")
if not tag or tag == "direct":  # 不允许覆盖内置直连出站
    sys.exit(1)
replaced = False
for i, o in enumerate(obs):
    if o.get("tag") == tag:
        obs[i] = ob
        replaced = True
        break
if not replaced:
    obs.append(ob)

fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path) or ".")
with os.fdopen(fd, "w") as f:
    json.dump(d, f, indent=4, ensure_ascii=False)
    f.write("\n")
os.chmod(tmp, 0o600)
os.replace(tmp, path)
print(1)
'
}

# 删除顶层出站
server_remove_outbound() { # file tag
    CFG="$1" TAG="$2" python3 -c '
import json, os, sys, tempfile
path = os.environ["CFG"]
tag = os.environ["TAG"]
if tag == "direct":  # 直连出站是默认出站的兜底, 不允许删
    sys.exit(1)
d = json.load(open(path))
obs = d.get("outbounds", [])
new_obs = [o for o in obs if o.get("tag") != tag]
if len(new_obs) == len(obs):
    sys.exit(1)
d["outbounds"] = new_obs
routing = d.setdefault("routing", {"default_outbound": "direct", "rules": []})
if routing.get("default_outbound") == tag:
    routing["default_outbound"] = "direct"
routing["rules"] = [r for r in routing.get("rules", []) if r.get("outbound") != tag]

fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path) or ".")
with os.fdopen(fd, "w") as f:
    json.dump(d, f, indent=4, ensure_ascii=False)
    f.write("\n")
os.chmod(tmp, 0o600)
os.replace(tmp, path)
print(1)
'
}

# 设置默认出站
server_set_default_outbound() { # file tag
    CFG="$1" TAG="$2" python3 -c '
import json, os, sys, tempfile
path = os.environ["CFG"]
tag = os.environ["TAG"]
d = json.load(open(path))
routing = d.setdefault("routing", {"default_outbound": "direct", "rules": []})
routing["default_outbound"] = tag

fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path) or ".")
with os.fdopen(fd, "w") as f:
    json.dump(d, f, indent=4, ensure_ascii=False)
    f.write("\n")
os.chmod(tmp, 0o600)
os.replace(tmp, path)
print(1)
'
}

# 新增分流规则
server_add_rule() { # file rule_json
    CFG="$1" RULE="$2" python3 -c '
import json, os, sys, tempfile
path = os.environ["CFG"]
rule = json.loads(os.environ["RULE"])
d = json.load(open(path))
routing = d.setdefault("routing", {"default_outbound": "direct", "rules": []})
rules = routing.setdefault("rules", [])
rules.append(rule)

fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path) or ".")
with os.fdopen(fd, "w") as f:
    json.dump(d, f, indent=4, ensure_ascii=False)
    f.write("\n")
os.chmod(tmp, 0o600)
os.replace(tmp, path)
print(len(rules))
'
}

# 删除分流规则
server_remove_rule() { # file rule_idx (0-based)
    CFG="$1" IDX="$2" python3 -c '
import json, os, sys, tempfile
path = os.environ["CFG"]
idx = int(os.environ["IDX"])
d = json.load(open(path))
routing = d.setdefault("routing", {"default_outbound": "direct", "rules": []})
rules = routing.setdefault("rules", [])
if idx < 0 or idx >= len(rules):
    sys.exit(1)
rules.pop(idx)

fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path) or ".")
with os.fdopen(fd, "w") as f:
    json.dump(d, f, indent=4, ensure_ascii=False)
    f.write("\n")
os.chmod(tmp, 0o600)
os.replace(tmp, path)
print(len(rules))
'
}

# 入口 → 出口绑定 (链式代理指针): 前插一条只按入站匹配的规则 {inbound:[tag], outbound}。
# 同一入站已有的纯绑定规则 (只有 inbound 条件) 先删掉, 保证一个入站只有一个绑定。outbound 为空串 = 解除绑定。
server_bind_inbound() { # file inbound_tag outbound_tag
    CFG="$1" IB="$2" OB="$3" python3 -c '
import json, os, sys, tempfile
path = os.environ["CFG"]
ib, ob = os.environ["IB"], os.environ["OB"]
d = json.load(open(path))
routing = d.setdefault("routing", {"default_outbound": "direct", "rules": []})
rules = routing.setdefault("rules", [])
is_bind = lambda r: set(r) <= {"inbound", "outbound"} and r.get("inbound") == [ib]
rules[:] = [r for r in rules if not is_bind(r)]
if ob:
    rules.insert(0, {"inbound": [ib], "outbound": ob})
fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path) or ".")
with os.fdopen(fd, "w") as f:
    json.dump(d, f, indent=4, ensure_ascii=False)
    f.write("\n")
os.chmod(tmp, 0o600)
os.replace(tmp, path)
print(len(rules))
'
}

# 菜单项: 管理服务端出口与路由
edit_server_upstream() {
    title "管理服务端出口与路由"
    command -v python3 >/dev/null 2>&1 || { warn "需要 python3 来安全改写 JSON 配置, 请先安装 python3"; return; }

    local cfgs=() cfg
    for cfg in "${ETC_DIR}/config_server.json" "${ETC_DIR}/lite_server.json"; do
        [[ -f "$cfg" ]] && cfgs+=("$cfg")
    done
    if [[ ${#cfgs[@]} -eq 0 ]]; then
        warn "在 ${ETC_DIR} 下未找到服务端配置, 请先部署服务端。"
        return
    elif [[ ${#cfgs[@]} -eq 1 ]]; then
        cfg="${cfgs[0]}"
    else
        local choice
        choice=$(ask_choice "检测到多个服务端配置, 请选择要修改的配置" "${cfgs[@]}")
        cfg="${cfgs[$((choice - 1))]}"
    fi
    local is_lite=false
    [[ "$cfg" == */lite_server.json ]] && is_lite=true

    info "配置文件: ${cfg}"

    if [[ "$is_lite" == true ]]; then
        local cur
        cur=$(server_upstream_summary "$cfg" 2>/dev/null) || { warn "读取 ${cfg} 失败 (JSON 格式有误?)"; return; }
        info "当前上游: ${cur}"

        local action up=""
        action=$(ask_choice "要做什么" "配置 / 替换上游出口" "移除上游 (恢复直连)" "取消")
        case "$action" in
            1) up=$(ask_upstream force)
               [[ -z "$up" ]] && { info "未改动配置。"; return; } ;;
            2) ;;
            *) return ;;
        esac

        cp -p "$cfg" "${cfg}.bak"
        local n
        if ! n=$(apply_server_upstream "$cfg" "$up"); then
            mv -f "${cfg}.bak" "$cfg"
            warn "写入失败: JSON 有误。未改动。"
            return
        fi
        ok "已更新轻量服务端上游出口 (原配置备份: ${cfg}.bak)"
        info "现在: $(server_upstream_summary "$cfg")"
        if service_active server; then
            if ask_yn "立即重启 $(svc_name server) 使其生效?" y; then
                svc_ctl restart server
                ok "已重启 $(svc_name server)"
            else
                info "稍后手动重启生效: $(svc_restart_hint server)"
            fi
        fi
        return
    fi

    # 完整版: 循环管理菜单
    while true; do
        CFG="$cfg" COLOR="$USE_COLOR" python3 -c '
import json, os
def c(code, t):
    return "\033[%sm%s\033[0m" % (code, t) if os.environ.get("COLOR") == "1" else t
def head(t):
    print("\n" + c("1;36", "── %s %s" % (t, "─" * 12)))
try:
    d = json.load(open(os.environ["CFG"]))
    obs = d.get("outbounds", [])
    routing = d.get("routing", {})
    def_ob = routing.get("default_outbound", "direct")
    rules = routing.get("rules", [])

    head("出站")
    if not obs:
        print("    (未配置 outbounds, 全部直连)")
    w = max([len(ob.get("tag", "")) for ob in obs] + [6])
    for i, ob in enumerate(obs, 1):
        t = ob.get("type", "unknown")
        tag = ob.get("tag", "")
        if t == "direct":
            info = "直连"
        elif t == "shadowsocks":
            info = "Shadowsocks %s:%s  %s, udp=%s" % (ob.get("server"), ob.get("server_port"), ob.get("method"), ob.get("udp", "block"))
        elif t == "wireguard":
            info = "WireGuard %s  隧道内 %s" % (ob.get("endpoint"), ob.get("address"))
        else:
            info = t
        star = "  " + c("33", "★ 默认") if tag == def_ob else ""
        print("    %d) %s  %s%s" % (i, c("32", tag.ljust(w)), info, star))

    head("路由规则")
    if not rules:
        print("    (无规则, 全部走默认出站 %s)" % c("32", def_ob))
    for i, r in enumerate(rules, 1):
        conds = []
        for k in ("inbound", "domain_suffix", "geosite", "geoip", "ip_cidr", "port", "user"):
            if k in r and r[k]:
                v = r[k] if isinstance(r[k], list) else [r[k]]
                # 本段 python 包在 bash 单引号里: 代码中不能出现单引号, 否则 bash 提前截断字符串
                conds.append("%s: %s" % (k, ", ".join(str(x) for x in v)))
        cond_str = " 且 ".join(conds) if conds else "(全部)"
        print("    %d) %s  →  %s" % (i, cond_str, c("32", r.get("outbound", "direct"))))
    if rules:
        print("    其余  →  %s" % c("32", def_ob))

    legacy = []
    for ib in d.get("inbounds", []):
        u = ib.get("upstream")
        if u:
            legacy.append((ib.get("tag", "mirage-in"), u.get("type", "")))
    if legacy:
        head("旧版 upstream 字段 (优先于路由生效, 建议用操作 6 迁移)")
        for tag, utype in legacy:
            print("    入站 %s: %s" % (tag, utype))
    print()
except Exception as e:
    print("解析配置出错: %s" % e)
'
        local action
        action=$(ask_choice "操作选择" \
            "新增上游出站 (Shadowsocks / WireGuard)" \
            "删除出站" \
            "设置默认出站" \
            "新增分流规则" \
            "删除分流规则" \
            "迁移入站旧 upstream 为独立出站" \
            "入口绑定出口 (某个入站的流量全部走指定出口)" \
            "完成并退出")

        case "$action" in
            1)
               local up_json
               up_json=$(ask_upstream force)
               [[ -z "$up_json" ]] && continue
               local def_tag="ss-up"
               [[ "$up_json" == *'"type": "wireguard"'* || "$up_json" == *'"type":"wireguard"'* ]] && def_tag="wg-up"
               local tag
               tag=$(ask "为该出站指定标签 (tag)" "$def_tag")
               [[ -z "$tag" ]] && tag="$def_tag"
               local full_ob
               full_ob=$(UP="$up_json" TAG="$tag" python3 -c '
import json, os
u = json.loads(os.environ["UP"])
u["tag"] = os.environ["TAG"]
print(json.dumps(u))
')
               if ! stage_and_commit "$cfg" server_add_outbound "$full_ob" >/dev/null; then
                   warn "新配置校验未通过, 原配置未改动"
                   continue
               fi
               ok "已新增出站 \`$tag\` (原配置备份: ${cfg}.bak)"
               if service_active server; then
                   ok "已热重载生效, 无需重启"
               fi
               ;;
            2)
               local non_direct_tags
               non_direct_tags=$(CFG="$cfg" python3 -c '
import json, os
d = json.load(open(os.environ["CFG"]))
tags = [o.get("tag") for o in d.get("outbounds", []) if o.get("tag") and o.get("tag") != "direct"]
print("\n".join(tags))
')
               if [[ -z "$non_direct_tags" ]]; then
                   warn "当前没有非 direct 的出站可删除。"
                   continue
               fi
               local tag_array=()
               while IFS= read -r t; do [[ -n "$t" ]] && tag_array+=("$t"); done <<< "$non_direct_tags"
               local sel_idx
               sel_idx=$(ask_choice "选择要删除的出站" "${tag_array[@]}" "取消")
               if [[ "$sel_idx" -gt "${#tag_array[@]}" ]]; then
                   continue
               fi
               local del_tag="${tag_array[$((sel_idx - 1))]}"
               local is_ref
               is_ref=$(CFG="$cfg" TAG="$del_tag" python3 -c '
import json, os
d = json.load(open(os.environ["CFG"]))
tag = os.environ["TAG"]
routing = d.get("routing", {})
ref = (routing.get("default_outbound") == tag) or any(r.get("outbound") == tag for r in routing.get("rules", []))
print("yes" if ref else "no")
')
               if [[ "$is_ref" == "yes" ]]; then
                   warn "出站 \`$del_tag\` 正被 default_outbound 或规则引用！"
                   if ! ask_yn "确认删除? 引用它的规则会一并删除 (流量改走默认出站); 若它是默认出站, 默认出站改为 direct" y; then
                       info "已取消删除。"
                       continue
                   fi
               fi
               if ! stage_and_commit "$cfg" server_remove_outbound "$del_tag" >/dev/null; then
                   warn "新配置校验未通过, 原配置未改动"
                   continue
               fi
               ok "已删除出站 \`$del_tag\` (原配置备份: ${cfg}.bak)"
               if service_active server; then
                   ok "已热重载生效, 无需重启"
               fi
               ;;
            3)
               local all_tags
               all_tags=$(CFG="$cfg" python3 -c '
import json, os
d = json.load(open(os.environ["CFG"]))
tags = [o.get("tag") for o in d.get("outbounds", []) if o.get("tag")]
if not tags: tags = ["direct"]
print("\n".join(tags))
')
               local tag_array=()
               while IFS= read -r t; do [[ -n "$t" ]] && tag_array+=("$t"); done <<< "$all_tags"
               local sel_idx
               sel_idx=$(ask_choice "选择默认出站" "${tag_array[@]}" "取消")
               if [[ "$sel_idx" -gt "${#tag_array[@]}" ]]; then
                   continue
               fi
               local def_tag="${tag_array[$((sel_idx - 1))]}"
               if ! stage_and_commit "$cfg" server_set_default_outbound "$def_tag" >/dev/null; then
                   warn "新配置校验未通过, 原配置未改动"
                   continue
               fi
               ok "默认出站已设为 \`$def_tag\` (原配置备份: ${cfg}.bak)"
               if service_active server; then
                   ok "已热重载生效, 无需重启"
               fi
               ;;
            4)
               local cond_choice field_name
               cond_choice=$(ask_choice "规则条件类型" \
                   "domain_suffix (域名后缀, 如 example.com)" \
                   "geosite (域名分类, 如 cn, geolocation-!cn)" \
                   "geoip (IP 地理位置, 如 cn, hk, us)" \
                   "ip_cidr (目标 IP 网段, 如 192.0.2.0/24)" \
                   "port (目标端口, 如 443, 80)" \
                   "user (认证用户名)")
               case "$cond_choice" in
                   1) field_name="domain_suffix" ;;
                   2) field_name="geosite" ;;
                   3) field_name="geoip" ;;
                   4) field_name="ip_cidr" ;;
                   5) field_name="port" ;;
                   6) field_name="user" ;;
               esac
               local val
               val=$(ask "匹配值 (多个值逗号隔开)" "")
               if [[ -z "$val" ]]; then
                   warn "未填匹配值, 取消添加规则。"
                   continue
               fi
               local all_tags
               all_tags=$(CFG="$cfg" python3 -c '
import json, os
d = json.load(open(os.environ["CFG"]))
tags = [o.get("tag") for o in d.get("outbounds", []) if o.get("tag")]
if not tags: tags = ["direct"]
print("\n".join(tags))
')
               local tag_array=()
               while IFS= read -r t; do [[ -n "$t" ]] && tag_array+=("$t"); done <<< "$all_tags"
               local sel_idx
               sel_idx=$(ask_choice "选择该规则的目标出站" "${tag_array[@]}")
               local target_tag="${tag_array[$((sel_idx - 1))]}"
               local rule_json
               rule_json=$(FIELD="$field_name" VAL="$val" TAG="$target_tag" python3 -c '
import json, os
field = os.environ["FIELD"]
vals = [v.strip() for v in os.environ["VAL"].split(",") if v.strip()]
if field == "port":
    try: vals = [int(v) for v in vals]
    except Exception: pass
tag = os.environ["TAG"]
rule = {field: vals, "outbound": tag}
print(json.dumps(rule))
')
               if ! stage_and_commit "$cfg" server_add_rule "$rule_json" >/dev/null; then
                   warn "新配置校验未通过, 原配置未改动"
                   continue
               fi
               ok "已新增规则 (原配置备份: ${cfg}.bak)"
               if service_active server; then
                   ok "已热重载生效, 无需重启"
               fi
               ;;
            5)
               local rules_cnt
               rules_cnt=$(CFG="$cfg" python3 -c '
import json, os
d = json.load(open(os.environ["CFG"]))
print(len(d.get("routing", {}).get("rules", [])))
')
               if [[ "$rules_cnt" -eq 0 ]]; then
                   warn "当前没有规则可删除。"
                   continue
               fi
               local rule_descs
               rule_descs=$(CFG="$cfg" python3 -c '
import json, os
d = json.load(open(os.environ["CFG"]))
for i, r in enumerate(d.get("routing", {}).get("rules", []), 1):
    conds = []
    for k in ("inbound", "domain_suffix", "geosite", "geoip", "ip_cidr", "port", "user"):
        if k in r and r[k]:
            v = r[k] if isinstance(r[k], list) else [r[k]]
            conds.append("%s: [%s]" % (k, ", ".join(str(x) for x in v)))
    cond_str = " && ".join(conds) if conds else "any"
    print("[%d] %s -> %s" % (i, cond_str, r.get("outbound", "direct")))
')
               local rule_array=()
               while IFS= read -r rd; do [[ -n "$rd" ]] && rule_array+=("$rd"); done <<< "$rule_descs"
               local sel_idx
               sel_idx=$(ask_choice "选择要删除的规则" "${rule_array[@]}" "取消")
               if [[ "$sel_idx" -gt "${#rule_array[@]}" ]]; then
                   continue
               fi
               local del_idx=$((sel_idx - 1))
               if ! stage_and_commit "$cfg" server_remove_rule "$del_idx" >/dev/null; then
                   warn "新配置校验未通过, 原配置未改动"
                   continue
               fi
               ok "已删除规则 (原配置备份: ${cfg}.bak)"
               if service_active server; then
                   ok "已热重载生效, 无需重启"
               fi
               ;;
            6)
               local mig_n rc=0
               # set -e 下裸赋值的命令替换失败会直接退出脚本, 必须放进条件里取返回码
               if mig_n=$(stage_and_commit "$cfg" server_migrate_legacy_upstream); then :; else rc=$?; fi
               if (( rc == 1 )); then
                   warn "入站上未发现旧 upstream 字段或迁移失败 (正式配置未改动)。"
                   continue
               elif (( rc != 0 )); then
                   warn "迁移后配置校验未通过 (正式配置未改动)。"
                   continue
               fi
               ok "已将 ${mig_n} 个入站的旧 upstream 迁移为独立出站 + 按入站的分流规则, 默认出站不变 (原配置备份: ${cfg}.bak)"
               if service_active server; then
                   warn "由于修改了入站级字段 (移除了入站 upstream), 需要重启服务才能生效。"
                   if ask_yn "立即重启 $(svc_name server) 使其生效?" y; then
                       svc_ctl restart server
                       ok "已重启 $(svc_name server)"
                   else
                       info "稍后手动重启生效: $(svc_restart_hint server)"
                   fi
               fi
               ;;
            7)
               local ib_tags ob_tags
               ib_tags=$(CFG="$cfg" python3 -c '
import json, os
d = json.load(open(os.environ["CFG"]))
print("\n".join(ib.get("tag", "") for ib in d.get("inbounds", []) if ib.get("type") == "mirage_server" and ib.get("tag")))
')
               ob_tags=$(CFG="$cfg" python3 -c '
import json, os
d = json.load(open(os.environ["CFG"]))
print("\n".join(o.get("tag") for o in d.get("outbounds", []) if o.get("tag")))
')
               local ib_arr=() ob_arr=()
               mapfile -t ib_arr <<< "$ib_tags"
               mapfile -t ob_arr <<< "$ob_tags"
               if [[ -z "$ib_tags" ]]; then
                   warn "配置里没有带 tag 的 mirage_server 入站。"
                   continue
               fi
               local ic oc ib_tag ob_tag
               ic=$(ask_choice "选择入口 (服务端入站)" "${ib_arr[@]}")
               ib_tag="${ib_arr[$((ic - 1))]}"
               oc=$(ask_choice "该入口的流量全部走哪个出口" "${ob_arr[@]}" "解除该入口的绑定")
               ob_tag=""
               (( oc <= ${#ob_arr[@]} )) && ob_tag="${ob_arr[$((oc - 1))]}"
               if ! stage_and_commit "$cfg" server_bind_inbound "$ib_tag" "$ob_tag" >/dev/null; then
                   warn "新配置校验未通过 (正式配置未改动)。"
                   continue
               fi
               if [[ -n "$ob_tag" ]]; then
                   ok "已绑定: 入口 \`${ib_tag}\` ──▶ 出口 \`${ob_tag}\` (规则已前插到最前, 原配置备份: ${cfg}.bak)"
               else
                   ok "已解除入口 \`${ib_tag}\` 的绑定"
               fi
               if service_active server; then
                   ok "已热重载生效, 无需重启"
               fi
               ;;
            *)
               break
               ;;
        esac
    done
}

# ──────────────────────────────────────────────────────────────────────────────
# 轻量模式配置 (平铺格式, 无 inbounds/outbounds/routing)
# ──────────────────────────────────────────────────────────────────────────────
config_lite_server() {
    phase "配置 Mirage-rs 服务端 (轻量模式)"
    note <<'EOM'
  只做「收隧道 → 全部转发」, 无看板 / DNS / eBPF; 协议与完整版互通。
EOM
    # 443 伪装效果最好, 但属特权端口; 这里跑在 root 下装 systemd 服务, 故无 bind 问题。
    local port rand_pwd pwd sni ss_up
    port=$(ask_port "监听端口" "443" tcp)
    rand_pwd=$(generate_password)
    pwd=$(ask "认证密码" "$rand_pwd")

    local sni_default="www.apple.com"
    if ask_yn "自动搜索同 ASN 的伪装域名候选? (提升 SNI/IP 一致性)" n; then
        local found
        if found=$(suggest_camouflage_host) && [[ -n "$found" ]]; then
            sni_default="$found"
            ok "已选定候选: $found"
        fi
    fi
    sni=$(ask_camouflage_host "$sni_default")

    ss_up=$(ask_upstream)
    local upstream_line=""
    [[ -n "$ss_up" ]] && upstream_line=",
    \"upstream\": ${ss_up}"

    # 前向保密 (PFS): 安全默认开启 (审计 P1: 服务端应默认安全; 客户端须同样开启)。
    local pfs_line="" pfs_enabled=0
    if ask_yn "开启前向保密 PFS? (客户端须同样开启; 推荐 y)" y; then
        pfs_enabled=1
        pfs_line=",
    \"pfs\": true"
        info "已开启 PFS —— 客户端配置也必须设 \"pfs\": true, 否则连不上。"
    fi

    mkdir -p "$ETC_DIR"
    # 审计 P1: 先以 600 建空文件再写内容, 消除 "已写入但仍是默认权限" 的竞态窗口
    # (密码/SNI 在文件里, 不能先落盘再 chmod)。
    write_lite_server_config "${ETC_DIR}/lite_server.json"
    ok "轻量服务端配置已保存至: ${ETC_DIR}/lite_server.json"

    setup_service "server"

    # 节点导出 (与完整版同一格式, 客户端可直接导入)
    local detected_ip pub_host
    info "正在探测本机公网 IP..."
    detected_ip=$(detect_public_ip || true)
    pub_host=$(ask "公网地址 (域名/IP, 用于生成客户端导入串; 留空跳过)" "$detected_ip")
    if [[ -n "$pub_host" ]]; then
        local node_uri
        node_uri=$(build_node_uri "$pwd" "$pub_host" "$port" "$sni" "$pfs_enabled")
        install -m 600 /dev/null "${ETC_DIR}/node-export.txt"
        echo "$node_uri" > "${ETC_DIR}/node-export.txt"
        section "客户端节点导入串"
        echo "  $(_c 32 "$node_uri")" >&2
        echo "  已保存到: ${ETC_DIR}/node-export.txt (chmod 600), 内含密码请妥善保管。" >&2
        command -v qrencode >/dev/null 2>&1 && { echo >&2; qrencode -t UTF8 "$node_uri" >&2; }
        echo >&2
    fi
}

# 同机部署: 服务端刚导出的节点串 (node-export.txt) 作为客户端导入的默认值, 回车即复用
local_node_uri() {
    [[ -f "${ETC_DIR}/node-export.txt" ]] || return 0
    info "检测到本机刚生成的节点串, 输入时直接回车即可复用。"
    cat "${ETC_DIR}/node-export.txt"
}

config_lite_client() {
    phase "配置 Mirage-rs 客户端 (轻量模式)"
    note <<'EOM'
  本机开一个 SOCKS5 入站, 全部流量走隧道; 不分流 / 无 DNS / 无透明网关 / 无看板。
  仅 TCP: QUIC 会自动回落 TCP, 依赖 UDP 的应用不可用 (需要请用完整版)。
EOM
    # 支持粘贴服务端导出的 mirage:// 串, 免得手抄密码/SNI 出错
    local server server_port pwd sni pfs_default="n" local_node_default
    local_node_default=$(local_node_uri)
    if ask_yn "是否粘贴服务端的 mirage:// 节点串导入?" y; then
        local uri
        while :; do
            uri=$(ask "粘贴 mirage:// 节点串" "$local_node_default")
            if parse_node_uri "$uri"; then
                server="$NODE_HOST"; server_port="$NODE_PORT"
                pwd="$NODE_PWD";     sni="$NODE_SNI"
                [[ "$NODE_PFS" == "1" ]] && pfs_default="y"
                ok "已解析: ${server}:${server_port} (SNI ${sni}${NODE_PFS:+, PFS})"
                break
            fi
            warn "解析失败, 格式应为 mirage://<密码>@<host>:<port>?sni=<域名>"
            ask_yn "重新输入?" y || { uri=""; break; }
        done
    fi
    if [[ -z "${server:-}" ]]; then
        server=$(ask "服务端地址 (域名或 IP)" "")
        server_port=$(ask_numeric_port "服务端端口 (须与服务端配置一致)" "443")
        pwd=$(ask "认证密码 (须与服务端一致)" "")
        sni=$(ask_camouflage_host "www.apple.com")
    fi

    local listen lport
    listen=$(ask "SOCKS5 监听地址 (本机 127.0.0.1 / 局域网共享 0.0.0.0)" "127.0.0.1")
    lport=$(ask_port "本地 SOCKS5 监听端口" "1080" tcp)

    # 与完整版同一策略: 非回环监听必须设认证, 否则是开放代理。
    local auth_json="" ib_auth_pair=""
    if [[ "$listen" != "127.0.0.1" && "$listen" != "::1" && "$listen" != "localhost" ]]; then
        warn "非本机监听必须设认证, 否则任何人都能借你的隧道出网"
        local u p
        u=$(ask "代理用户名" "mirage")
        p=$(ask "代理密码 (留空=自动生成)" "")
        [[ -z "$p" ]] && { p=$(generate_password); info "已自动生成代理密码: $p"; }
        auth_json=",
    \"auth\": { \"username\": \"$(json_escape "$u")\", \"password\": \"$(json_escape "$p")\" }"
        ib_auth_pair="${u}:${p}"
        ok "SOCKS5 认证已启用 (RFC 1929)"
    fi

    # 前向保密 (PFS): opt-in, 必须与服务端一致。
    local pfs_line=""
    if ask_yn "开启前向保密 PFS? (须与服务端一致)" "$pfs_default"; then
        pfs_line=",
    \"pfs\": true"
        info "已开启 PFS —— 服务端配置也必须设 \"pfs\": true, 否则连不上。"
    fi

    mkdir -p "$ETC_DIR"
    # 审计 P1: 先以 600 建空文件再写内容 (内含认证密码), 消除写后 chmod 的竞态窗口。
    write_lite_client_config "${ETC_DIR}/lite_client.json"
    ok "轻量客户端配置已保存至: ${ETC_DIR}/lite_client.json"

    setup_service "client"
    info "使用方式: 把浏览器/系统代理指向 SOCKS5 ${listen}:${lport}"
}

# 在已占用的 tag 之外取一个不重复的 tag: base, base-2, base-3 ...
unique_tag() { # base used...
    local base=$1 t=$1 k=2; shift
    while [[ "$t" == "direct" || " $* " == *" ${t} "* ]]; do
        t="${base}-${k}"; k=$((k + 1))
    done
    echo "$t"
}

# 交互式新建一条分流规则, 输出规则 JSON (纯 bash); 放弃时输出空串。参数: 可选的目标出站 tag。
ask_rule_json() { # targets...
    local targets=("$@") target="$1"
    if (( ${#targets[@]} > 1 )); then
        local tc
        tc=$(ask_choice "命中后走哪个出站" "${targets[@]}")
        target="${targets[$((tc - 1))]}"
    fi
    local cond_choice field_name
    cond_choice=$(ask_choice "规则条件类型" \
        "domain_suffix (域名后缀, 如 example.com)" \
        "geosite (域名分类, 如 cn, geolocation-!cn)" \
        "geoip (IP 地理位置, 如 cn, hk, us)" \
        "ip_cidr (目标 IP 网段, 如 192.0.2.0/24)" \
        "port (目标端口, 如 443, 80)" \
        "user (认证用户名)")
    case "$cond_choice" in
        1) field_name="domain_suffix" ;;
        2) field_name="geosite" ;;
        3) field_name="geoip" ;;
        4) field_name="ip_cidr" ;;
        5) field_name="port" ;;
        *) field_name="user" ;;
    esac
    local val items="" v
    val=$(ask "匹配值 (多个值逗号隔开)" "")
    local _vals=()
    IFS=',' read -ra _vals <<< "$val"
    for v in "${_vals[@]}"; do
        v="${v#"${v%%[![:space:]]*}"}"; v="${v%"${v##*[![:space:]]}"}"
        [[ -z "$v" ]] && continue
        if [[ "$field_name" == "port" && "$v" =~ ^[0-9]+$ ]]; then
            items+="${items:+, }${v}"
        else
            items+="${items:+, }\"$(json_escape "$v")\""
        fi
    done
    if [[ -z "$items" ]]; then
        echo ""; return
    fi
    printf '{ "%s": [ %s ], "outbound": "%s" }' "$field_name" "$items" "$(json_escape "$target")"
}

config_server() {
    phase "配置 Mirage-rs 服务端"
    
    local port rand_pwd pwd
    port=$(ask_port "监听端口" "443" tcp)
    rand_pwd=$(generate_password)
    pwd=$(ask "认证密码" "$rand_pwd")

    # 伪装 SNI: 可先自动搜索"与本机同 ASN"的候选, 搜到的作为默认值,
    # 再走原有的 TLS1.3 探测 + 人工确认流程 (ask_camouflage_host).
    local sni_default="www.apple.com"
    section_box "伪装 SNI 域名" <<'EOM'
  SNI 与本机 IP 同属一个 ASN 更不易被关联。自动搜索会扫本机所在 /24 的 :443,
  从证书里找同 ASN 的域名 (需 python3 + openssl, 约 1~3 分钟, 结果需人工确认)。
  不搜索也可以, 直接填一个支持 TLS 1.3 的大站。
EOM
    if ask_yn "自动搜索同 ASN 的伪装域名候选?" n; then
        local found
        if found=$(suggest_camouflage_host) && [[ -n "$found" ]]; then
            sni_default="$found"
            ok "已选定候选: $found (下一步仍会做 TLS1.3 探测确认)"
        else
            warn "未采用自动搜索结果, 回落手动输入"
        fi
    fi
    local sni
    sni=$(ask_camouflage_host "$sni_default")
    
    local brutal_rate_mbps=0
    if handle_brutal_optional; then
        section_box "Brutal 单连接目标速率" <<'EOM'
  Brutal 按固定速率发送、遇丢包不退让, 适合高 RTT + 丢包的跨境线路。
  取客户端实际跨境带宽 (一般 50~150, 默认 100); 设太高反而重传放大。
  0 = 关闭, 用系统默认 BBR。之后可改配置里的 brutal_rate_mbps。
EOM
        # 默认 100: 跨境丢包线路实测甜点 (50 被硬限在 ~48, 200 重传 ~30%), 见 docs/benchmark-2026-09.md §4
        local default_rate=100
        brutal_rate_mbps=$(ask "Brutal 目标速率 (Mbps, 0 = 关闭)" "$default_rate")
        info "Brutal 速率: ${brutal_rate_mbps} Mbps"
    fi

    local brutal_line=""
    if [[ "$brutal_rate_mbps" =~ ^[0-9]+$ ]] && (( brutal_rate_mbps > 0 )); then
        brutal_line=",\"brutal_rate_mbps\": ${brutal_rate_mbps}"
    fi

    # 上游出口引导 (完整版写顶层 outbounds 与 routing, 不写入 inbound)。可连续添加多个上游,
    # 再用规则分流 (如流媒体走一个落地、其余走另一个)。纯 bash 拼 JSON, 部署流程不依赖 python3。
    local up_json up_objs="" up_tags=()
    up_json=$(ask_upstream)
    while [[ -n "$up_json" ]]; do
        local def_tag="ss-up"
        [[ "$up_json" == *'"type": "wireguard"'* ]] && def_tag="wg-up"
        def_tag=$(unique_tag "$def_tag" "${up_tags[@]}")
        local up_tag
        up_tag=$(ask "上游出口标签 (tag)" "$def_tag")
        [[ -z "$up_tag" ]] && up_tag="$def_tag"
        if [[ "$up_tag" == "direct" || " ${up_tags[*]} " == *" ${up_tag} "* ]]; then
            warn "标签 \`${up_tag}\` 已被占用, 改用 ${def_tag}"
            up_tag="$def_tag"
        fi
        up_tags+=("$up_tag")
        # ask_upstream 输出形如 `{ "type": ...}`, 在开头插入 tag
        up_objs+=",
        { \"tag\": \"$(json_escape "$up_tag")\", ${up_json#\{ }"
        ask_yn "再添加一个上游出口?" n || break
        up_json=$(ask_upstream force)
    done
    local outbound_list="[
        { \"type\": \"direct\", \"tag\": \"direct\" }${up_objs}
    ]"
    local routing_default="direct"
    local routing_rules='[]'

    if (( ${#up_tags[@]} > 0 )); then
        section "出站选路"
        local mode_choice
        mode_choice=$(ask_choice "默认出口" \
            "全部走上游 (规则可把部分流量拉回直连, 适合落地解锁)" \
            "默认直连 (只有命中规则的流量走上游)")
        local rule_targets
        if [[ "$mode_choice" == "1" ]]; then
            routing_default="${up_tags[0]}"
            if (( ${#up_tags[@]} > 1 )); then
                local dc
                dc=$(ask_choice "默认走哪个上游" "${up_tags[@]}")
                routing_default="${up_tags[$((dc - 1))]}"
            fi
            rule_targets=(direct "${up_tags[@]}")
        else
            rule_targets=("${up_tags[@]}")
        fi
        local rules="" rule
        while ask_yn "添加一条分流规则? (按添加顺序匹配)" "$([[ -z "$rules" && "$mode_choice" == "2" ]] && echo y || echo n)"; do
            rule=$(ask_rule_json "${rule_targets[@]}")
            [[ -n "$rule" ]] && rules+="${rules:+, }${rule}"
        done
        [[ -n "$rules" ]] && routing_rules="[ ${rules} ]"
    fi

    # 前向保密 (PFS): 安全默认开启 (审计 P1; 两端必须一致, 客户端侧会按导入串自动对齐)。
    local pfs_line="" pfs_enabled=0
    if ask_yn "开启前向保密 PFS? (客户端须同样开启; 推荐 y)" y; then
        pfs_enabled=1
        pfs_line=",
            \"pfs\": true"
        info "已开启 PFS —— 客户端配置也必须设 \"pfs\": true, 否则连不上。"
    fi

    local log_level
    log_level=$(ask_choice "日志等级" "info" "warn" "debug" "error")
    local log_str="info"
    case $log_level in 1) log_str="info";; 2) log_str="warn";; 3) log_str="debug";; 4) log_str="error";; esac

    # Class 1 能力协商 (v0.19+): 默认开。tls_padding / AES-256-GCM / 空闲回收对齐全在加密信道内自动协商, 无需再写静态 tls_padding。
    local cap_neg_bool=true
    section_box "Class 1 能力协商 (cap_negotiation)" <<'EOM'
  开启后客户端与服务端在加密信道内单轮协商: TLS 记录填充整形 (抗包长序列识别)、
  硬件 AES-256-GCM 切换、空闲回收时长对齐; 明文握手一字不改, 指纹不受影响。
  前提: 所有客户端已升到 >= v0.19.0 (Android/Mac 客户端需已同步内核);
  旧客户端 (v0.15~v0.18) 收到新版本标记会拒连。客户端未全部升级时选 n, 之后可改 tuning.cap_negotiation。
EOM
    if ! ask_yn "开启能力协商? (所有客户端须 >= v0.19.0)" y; then
        cap_neg_bool=false
        info "已关闭 cap_negotiation, 保持与 v0.15~v0.18 客户端完全互通。"
    fi

    local server_gui_enabled server_gui_listen server_gui_token server_gui_token_line=""
    local server_gui_out
    server_gui_out=$(ask_gui 9090) || exit 1  # ask_gui 在子 shell 里, 其中 err 的 exit 只退出子 shell
    read server_gui_enabled server_gui_listen server_gui_token <<< "$server_gui_out"
    [[ "$server_gui_token" != "-" && -n "$server_gui_token" ]] && server_gui_token_line=",
        \"token\": \"$(json_escape "$server_gui_token")\""

    # 写入前打印配置摘要, 一眼确认关键参数
    summary_box "服务端配置摘要" \
        "监听端口" "${port}/tcp" \
        "认证密码" "$(mask_secret "$pwd")" \
        "伪装 SNI" "${sni}" \
        "前向保密" "$( (( pfs_enabled )) && echo "开启 (PFS)" || echo "关闭" )" \
        "能力协商" "$( [[ "$cap_neg_bool" == true ]] && echo "开启 (v0.19+)" || echo "关闭 (兼容 v0.15~v0.18)" )" \
        "默认出站" "${routing_default}" \
        "Web 看板" "$( [[ "$server_gui_enabled" == true ]] && echo "${server_gui_listen}" || echo "关闭" )" \
        "配置文件" "${ETC_DIR}/config_server.json"

    # 先建空文件并设 600 再写: 配置里有口令 / WG 私钥, 不留"已写入但仍是默认权限"的窗口
    write_server_config "${ETC_DIR}/config_server.json"
    
    ok "服务端配置文件已保存至: ${ETC_DIR}/config_server.json"
    verify_config_file "${ETC_DIR}/config_server.json"
    setup_service "server"

    # ── 节点导出 (供客户端导入) ──
    # 自动探测本机公网 IP 作为默认值; 用户可回车采纳 / 输域名覆盖 / 留空跳过
    local detected_ip pub_host
    info "正在探测本机公网 IP..."
    detected_ip=$(detect_public_ip || true)
    if [[ -n "$detected_ip" ]]; then
        ok "探测到公网 IP: $detected_ip"
    else
        warn "公网 IP 探测失败, 请手动输入"
    fi
    pub_host=$(ask "公网地址 (域名或 IP, 生成节点导入串用; 留空跳过)" "$detected_ip")
    if [[ -z "$pub_host" ]]; then
        warn "未输入公网地址, 跳过节点导出. 如需手动构造:"
        echo "      mirage://<密码>@<host>:${port}?sni=${sni}" >&2
    else
        local node_uri
        node_uri=$(build_node_uri "$pwd" "$pub_host" "$port" "$sni" "$pfs_enabled")
        install -m 600 /dev/null "${ETC_DIR}/node-export.txt"
        echo "$node_uri" > "${ETC_DIR}/node-export.txt"

        section "客户端节点导入串"
        echo "  $(_c 32 "$node_uri")" >&2
        echo >&2
        echo "  已保存到: ${ETC_DIR}/node-export.txt (chmod 600)" >&2
        echo "  部署客户端时选「粘贴节点串」即可导入。内含密码, 注意保管。" >&2
        if command -v qrencode >/dev/null 2>&1; then
            echo >&2
            qrencode -t UTF8 "$node_uri" >&2
        fi
        echo >&2
    fi

}

# ──────────────────────────────────────────────────────────────────────────────
# 交互式路由高级分流
# ──────────────────────────────────────────────────────────────────────────────
ROUTE_ADV_RULES=()
ROUTE_ADV_DEFAULT="proxy"

_ask_rule() {
    local label=$1 type=$2 tag=$3 default=$4
    local v
    v=$(ask "  ${label}" "$default")
    case "$v" in
        0|"") ;;
        1) ROUTE_ADV_RULES+=("                {\"${type}\": [\"${tag}\"], \"outbound\": \"direct\"}") ;;
        2) ROUTE_ADV_RULES+=("                {\"${type}\": [\"${tag}\"], \"outbound\": \"proxy\"}") ;;
        3) ROUTE_ADV_RULES+=("                {\"${type}\": [\"${tag}\"], \"outbound\": \"block\"}") ;;
        *) warn "无效输入 '$v', 跳过 $label"; ;;
    esac
}

ask_route_advanced() {
    info "高级路由：逐项配置常用 geo tag"
    info "每项 4 选 1：0=跳过 / 1=direct（直连）/ 2=proxy / 3=block"
    ROUTE_ADV_RULES=()
    # 内网总是 direct（必须）
    ROUTE_ADV_RULES+=('                {"ip_cidr": ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16"], "outbound": "direct"}')
    info "(内网 / 保留地址已固定 direct, 不可关)"

    _ask_rule "广告 (category-ads-all)"          "geosite" "category-ads-all"   "3"
    _ask_rule "国内域名 (geosite:cn)"            "geosite" "cn"                  "1"
    _ask_rule "国内 IP (geoip:cn)"               "geoip"   "cn"                  "1"
    _ask_rule "Apple 中国 (apple-cn)"            "geosite" "apple-cn"            "1"
    _ask_rule "Google 中国 (google-cn)"          "geosite" "google-cn"           "1"
    _ask_rule "Microsoft 中国 (microsoft-cn)"    "geosite" "microsoft-cn"        "1"
    _ask_rule "海外位置 (geolocation-!cn)"       "geosite" "geolocation-!cn"     "2"
    _ask_rule "Netflix"                           "geosite" "netflix"             "0"
    _ask_rule "YouTube"                           "geosite" "youtube"             "0"
    _ask_rule "Telegram"                          "geosite" "telegram"            "0"

    echo >&2
    local d
    d=$(ask "默认出口（未命中规则时；1=direct / 2=proxy）" "2")
    case "$d" in
        1) ROUTE_ADV_DEFAULT="direct" ;;
        *) ROUTE_ADV_DEFAULT="proxy" ;;
    esac
    info "已配 $(( ${#ROUTE_ADV_RULES[@]} )) 条规则, 默认出口: $ROUTE_ADV_DEFAULT"
}

# 客户端部署多节点循环导入 (调用二进制 import 完成交互建组)
client_import_additional_nodes() {
    local cfg="$1"
    while ask_yn "再添加一个节点?" n; do
        local more_uri
        more_uri=$(ask "请粘贴 mirage:// 节点串" "")
        if [[ -z "$more_uri" ]]; then
            warn "未输入节点串"
            continue
        fi
        if ! parse_node_uri "$more_uri"; then
            warn "节点串格式无效. 期望: mirage://<密码>@<host>:<port>?sni=<域名>"
            continue
        fi
        info "正在导入节点: ${NODE_HOST}:${NODE_PORT} (sni=${NODE_SNI})..."
        # import 失败 (tag 冲突取消 / 配置写回失败等) 不能让 set -e 中断整个安装
        local rc=0
        # 实际试开 /dev/tty: 无控制终端时 -r 测试为真但打开会失败
        if { : </dev/tty; } 2>/dev/null; then
            "$BIN_PATH" import -c "$cfg" "$more_uri" </dev/tty || rc=$?
        else
            "$BIN_PATH" import -c "$cfg" "$more_uri" || rc=$?
        fi
        (( rc == 0 )) || warn "节点导入失败 (退出码 $rc), 配置未改动, 可重试或稍后用 mirage-rs import 添加"
    done
}

config_client() {
    phase "配置 Mirage-rs 客户端"

    local srv_host srv_port pwd sni pfs_default="n"

    # ── 节点导入: 优先粘贴 URI ──
    local local_node_default
    local_node_default=$(local_node_uri)

    local source
    source=$(ask_choice "节点参数获取方式" \
        $'粘贴节点串\t导入服务端导出的 mirage:// 链接' \
        $'手动输入\t逐项填写地址、端口、密码与 SNI')

    if [[ "$source" == "1" ]]; then
        while :; do
            local uri
            uri=$(ask "请粘贴 mirage:// 节点串" "$local_node_default")
            if [[ -z "$uri" ]]; then
                warn "未输入. 退回手动模式."
                source="2"; break
            fi
            if parse_node_uri "$uri"; then
                srv_host="$NODE_HOST"
                srv_port="$NODE_PORT"
                pwd="$NODE_PWD"
                sni="$NODE_SNI"
                [[ "$NODE_PFS" == "1" ]] && pfs_default="y"
                ok "节点导入成功: ${srv_host}:${srv_port} (sni=${sni}${NODE_PFS:+, PFS})"
                break
            fi
            warn "节点串格式无效. 期望: mirage://<密码>@<host>:<port>?sni=<域名>"
        done
    fi

    if [[ "$source" == "2" ]]; then
        srv_host=""
        while [[ -z "$srv_host" ]]; do
            srv_host=$(ask "服务端 IP 或域名" "")
            [[ -z "$srv_host" ]] && warn "服务端地址不能为空"
        done
        srv_port=$(ask_numeric_port "服务端端口" "443")
        pwd=$(ask "认证密码" "")
        sni=$(ask_camouflage_host "www.apple.com")
    fi

    local inbound_port inbound_listen
    inbound_port=$(ask_port "本地代理入站监听端口 (mixed 模式同时支持 SOCKS5/HTTP)" "1080" tcp)
    # 默认回环: 监听 0.0.0.0 而不鉴权 = 开放代理, 任何能连到的人都能白嫖隧道,
    # 出口 IP 会被滥用/拉黑 (对抗审查部署尤其致命)。要 LAN 共享就必须设凭据。
    inbound_listen=$(ask "本地代理监听地址 (本机 127.0.0.1 / 局域网共享 0.0.0.0)" "127.0.0.1")
    local inbound_auth_json="" ib_auth_pair=""
    if [[ "$inbound_listen" != "127.0.0.1" && "$inbound_listen" != "::1" && "$inbound_listen" != "localhost" ]]; then
        warn "非本机监听: 不设认证就是开放代理, 出口 IP 可能被滥用甚至拉黑"
        if ask_yn "设置账号密码保护这个入站? (强烈建议 y)" y; then
            local ib_user ib_pass
            ib_user=$(ask "代理用户名" "mirage")
            ib_pass=$(ask "代理密码 (留空=自动生成)" "")
            [[ -z "$ib_pass" ]] && { ib_pass=$(generate_password); info "已自动生成代理密码: $ib_pass"; }
            inbound_auth_json=',
            "auth": { "username": "'"$(json_escape "$ib_user")"'", "password": "'"$(json_escape "$ib_pass")"'" }'
            ib_auth_pair="${ib_user}:${ib_pass}"
            ok "入站认证已启用 (SOCKS5 走 RFC 1929, HTTP 走 Proxy-Authorization: Basic)"
        else
            # 逃生阀: 明确知情后允许开放代理 (例如纯可信 LAN)。二次确认防手滑。
            warn "你选择了不设认证的非本机监听 = 开放代理。"
            warn "同网络任何设备 (含访客 / IoT) 都能用你的隧道, 出口 IP 可能被滥用拉黑"
            if ask_yn "我明白风险, 确认不设认证?" n; then
                ok "已按你的选择: 非回环开放代理 (无认证)"
            else
                local ib_user ib_pass
                ib_user=$(ask "代理用户名" "mirage")
                ib_pass=$(ask "代理密码 (留空=自动生成)" "")
                [[ -z "$ib_pass" ]] && { ib_pass=$(generate_password); info "已自动生成代理密码: $ib_pass"; }
                inbound_auth_json=',
            "auth": { "username": "'"$(json_escape "$ib_user")"'", "password": "'"$(json_escape "$ib_pass")"'" }'
                ib_auth_pair="${ib_user}:${ib_pass}"
                ok "入站认证已启用"
            fi
        fi
    fi

    # ── 部署模式: 本地代理 vs 透明网关 ──
    # 本地代理 = 只 mixed 入站, 应用手动指向本机:1080。
    # 透明网关 = 加 transparent(sk_lookup 拦截) + dns(fake-IP) 入站, LAN 设备无感,
    #            需内核≥5.9 + eBPF 二进制 (64 位 release)。见 README 透明网关章节。
    CLIENT_IS_GATEWAY=false
    local inbounds_json advanced_dns_line=""
    local deploy_mode
    deploy_mode=$(ask_choice "部署模式" \
        $"本地代理\tSOCKS5/HTTP (${inbound_listen}:${inbound_port})" \
        $'透明网关\tfake-IP + sk_lookup 拦截 LAN (需内核 ≥5.9 + eBPF)')

    if [[ "$deploy_mode" == "2" ]]; then
        CLIENT_IS_GATEWAY=true
        local transparent_port lan_iface dns_listen dns_port fakeip_range direct_dns remote_dns proxy_local dns_hijack
        transparent_port=$(ask_port "透明代理监听端口 (sk_lookup 内部用, 随意)" "12345" tcp)
        lan_iface=$(ask "LAN 网卡名 (面向内网设备的那张)" "$(detect_wan_iface)")
        # 本机出向: 让网关这台机器自己的流量也走代理 (cgroup/connect4)。开启则需把
        # 本机 DNS 指向 mirage 才能拿到 fake-IP —— 下面会自动改 /etc/resolv.conf 并备份。
        if ask_yn "网关本机的流量也走代理? (否则只代理 LAN 设备)" n; then
            proxy_local=true
        else
            proxy_local=false
        fi
        CLIENT_PROXY_LOCAL=$proxy_local
        # DNS 劫持 (默认关): tc_divert 已抓 LAN 转发流量, 顺带把流经的 53/UDP+TCP 查询
        # 交本机 DNS 服务应答 —— LAN 设备无需把 DNS 指向网关也能拿 fake-IP。纯用户态
        # (sk_assign + 透明回包), 不改包无 conntrack。不劫持本机自身 DNS, 不碰 DoT/DoH。
        if ask_yn "接管 LAN 的 DNS 请求? (设备无需改 DNS)" n; then
            dns_hijack=true
        else
            dns_hijack=false
        fi
        dns_listen=$(ask "DNS 服务监听地址" "0.0.0.0")
        dns_port=$(ask_port "DNS 监听端口 (LAN 设备 DNS 指这里; 标准 53)" "53" udp)
        fakeip_range=$(ask "Fake-IP 网段 (RFC2544 基准段, 一般不改)" "198.18.0.0/15")
        # 审计 P1: 网关本机流量走代理且服务端地址是**域名**时, 把该域名加入
        # fakeip.exclude —— 否则域名被分配 fake-IP 后, 连 fake-IP 又需要解析服务端
        # 域名 → DNS 自环死锁。IP 字面量服务端无此问题 (不排)。
        local fakeip_exclude_line=""
        if [[ "$proxy_local" == true ]] && ! is_ip_literal "$srv_host"; then
            fakeip_exclude_line=', "exclude": { "domain_suffix": ["'"$(json_escape "$srv_host")"'"] }'
            info "proxy_local=true: 服务端域名 $srv_host 已加入 fakeip.exclude (防 DNS 自环)"
        fi
        # v0.4.5: 国内域名走真实上游解析, 支持多上游并行 + 重传。配两个上游 (主+备)
        # 后, DNS 服务会向两者并行发查询、取最快回的, 且丢包自动重传 —— 单上游偶发
        # 丢一个 UDP 包不再放大成客户端 ~11s 卡顿。备用留空则只用主用 (仍有重传)。
        # 地址不带端口默认 53 (无需写 :53); 要走 TCP 解析在生成后手动给该 resolver 加 "protocol": "tcp"。
        direct_dns=$(ask "直连(国内)DNS 主用 (不带端口默认 53)" "223.5.5.5")
        direct_dns2=$(ask "国内 DNS 备用 (留空 = 只用主用)" "114.114.114.114")
        remote_dns=$(ask "代理(境外)DNS, 经隧道查" "8.8.8.8")
        inbounds_json='{
            "type": "mixed",
            "tag": "mixed-in",
            "listen": "'"$inbound_listen"'",
            "port": '"$inbound_port"''"$inbound_auth_json"'
        },
        {
            "type": "transparent",
            "tag": "transparent-in",
            "listen": "0.0.0.0",
            "port": '"$transparent_port"',
            "interface": "'"$lan_iface"'",
            "proxy_local": '"$proxy_local"',
            "dns_hijack": '"$dns_hijack"'
        },
        {
            "type": "dns",
            "tag": "dns-in",
            "listen": "'"$dns_listen"'",
            "port": '"$dns_port"'
        }'
        # 组装 direct 上游 (主用 + 可选备用), 收集全部 tag=direct 供多上游并行解析
        local direct_resolvers='            { "tag": "direct", "address": "'"$direct_dns"'" }'
        if [[ -n "$direct_dns2" ]]; then
            direct_resolvers="$direct_resolvers,"$'\n'"            { \"tag\": \"direct\", \"address\": \"$direct_dns2\" }"
        fi
        advanced_dns_line='"advanced_dns": {
        "resolvers": [
'"$direct_resolvers"',
            { "tag": "remote", "address": "'"$remote_dns"'", "via": "proxy" }
        ],
        "fakeip": { "enabled": true, "inet4_range": "'"$fakeip_range"'", "persist_path": "/var/lib/mirage-rs/fakeip.cache"'$fakeip_exclude_line' },
        "auto_classify": { "enabled": true },
        "cache": { "enabled": true, "max_entries": 10000 }
    },'
        local dns_upstreams="$direct_dns"; [[ -n "$direct_dns2" ]] && dns_upstreams="$direct_dns + $direct_dns2"
        info "透明网关模式: transparent(:$transparent_port, tc_divert@$lan_iface) + dns(:$dns_port, 国内上游=$dns_upstreams 并行+重传) 入站 + fake-IP($fakeip_range)"
        [[ "$dns_hijack" == true ]] && info "DNS 接管已开启: LAN 的 53 端口查询由本机应答"
    else
        inbounds_json='{
            "type": "mixed",
            "tag": "mixed-in",
            "listen": "'"$inbound_listen"'",
            "port": '"$inbound_port"''"$inbound_auth_json"'
        }'
    fi

    local pool_size
    pool_size=$(ask "并发连接池大小 (越大速度越快, 推荐 50)" "50")

    # UDP 多路复用: 多条透明 UDP 流复用少量共享隧道, 拿掉"并发 UDP 流 ≤ pool_size"的带机量硬伤
    # (真机实测并发天花板 20→450+)。默认开 —— 需服务端同版本 (老服务端不认 mux, 那些 UDP 流回落 TCP)。
    local udp_mux_bool=false
    if ask_yn "启用 UDP 多路复用? (提升 UDP 带机量, 需服务端同版本)" y; then
        udp_mux_bool=true
    fi

    local routing_preset
    routing_preset=$(ask_choice "客户端路由 (分流) 策略" \
        $'国内直连\t国内与局域网直连，其余走代理 (推荐)' \
        $'全局代理\t仅局域网直连，其余走代理' \
        $'自定义分流\t逐项选配常用 Geo Tag 去向' \
        $'无规则\t全部走代理 (含局域网)')
        
    local routing_json=""
    case $routing_preset in
        1)
            routing_json='"routing": {
        "default_outbound": "proxy",
        "rules": [
            {
                "outbound": "direct",
                "ip_cidr": ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16"]
            },
            {
                "outbound": "direct",
                "geosite": ["cn", "apple-cn", "google-cn", "microsoft-cn"]
            },
            {
                "outbound": "direct",
                "geoip": ["cn"]
            }
        ]
    }'
            ;;
        2)
            routing_json='"routing": {
        "default_outbound": "proxy",
        "rules": [
            {
                "outbound": "direct",
                "ip_cidr": ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16"]
            }
        ]
    }'
            ;;
        3)
            ask_route_advanced
            # 将 ROUTE_ADV_RULES 数组按逗号拼接
            local rules_inner=""
            for r in "${ROUTE_ADV_RULES[@]}"; do
                rules_inner+="${r},
"
            done
            rules_inner="${rules_inner%,
}"
            routing_json='"routing": {
        "default_outbound": "'"${ROUTE_ADV_DEFAULT}"'",
        "rules": [
'"${rules_inner}"'
        ]
    }'
            ;;
        4)
            routing_json='"routing": {
        "default_outbound": "proxy",
        "rules": []
    }'
            ;;
    esac
    
    local log_level
    log_level=$(ask_choice "日志等级" "info" "warn" "debug" "error")
    local log_str="info"
    case $log_level in 1) log_str="info";; 2) log_str="warn";; 3) log_str="debug";; 4) log_str="error";; esac

    # 前向保密 (PFS): opt-in, 必须与服务端一致 (服务端开了这里也得开, 否则连不上)。
    local pfs_line=""
    if ask_yn "开启前向保密 PFS? (须与服务端一致)" "$pfs_default"; then
        pfs_line=",
            \"pfs\": true"
        info "已开启 PFS —— 服务端配置也必须设 \"pfs\": true, 否则连不上。"
    fi

    # 自定义 fake-TLS 指纹: 可选, 指向 `mirage tls-capture` 抓的真浏览器 ClientHello 模板。
    # 留空 = 内置 Chrome/FF/OkHttp 加权轮换 (绝大多数场景够用)。
    local cht_line=""
    local cht_path
    cht_path=$(ask "自定义 TLS 指纹模板 (mirage tls-capture 抓的 .bin, 留空 = 内置)" "")
    if [[ -n "$cht_path" ]]; then
        if [[ -f "$cht_path" ]] && [[ "$(head -c1 "$cht_path" | od -An -tx1 | tr -d ' ')" == "16" ]]; then
            cht_line='
    "client_hello_template": "'"$(json_escape "$cht_path")"'",'
            ok "出站握手将复刻该模板指纹 JA3/JA4 (仅替换 SNI/session_id/random)"
        else
            warn "模板 $cht_path 无效, 改用内置指纹"
        fi
    fi

    # 日志滚动: 默认按 10MB 滚动 + gzip 保留 10 份 (磁盘约 10MB 封顶), 已足够绝大多数场景。
    # 只在用户想调时才问, 不加噪。
    local log_rotate_line=""
    if ask_yn "自定义日志滚动设置? (默认 10MB/份, 保留 10 份 gzip)" n; then
        local rmb rkeep
        rmb=$(ask_uint "单文件滚动阈值 (MB)" "10")
        rkeep=$(ask_uint "保留 gzip 归档份数 (0=滚动即删旧)" "10")
        log_rotate_line='
    "log_rotate_mb": '"${rmb}"',
    "log_keep_archives": '"${rkeep}"','
    fi

    # mode 3 同机部署时, 服务端可能已占 9090, ask_gui 内的 ask_port 会自动
    # 检测占用并提示改成 9091 等. 单独 client (mode 2) 直接 9090 即可.
    local client_gui_enabled client_gui_listen client_gui_token client_gui_token_line=""
    local client_gui_out
    client_gui_out=$(ask_gui 9090) || exit 1  # ask_gui 在子 shell 里, 其中 err 的 exit 只退出子 shell
    read client_gui_enabled client_gui_listen client_gui_token <<< "$client_gui_out"
    [[ "$client_gui_token" != "-" && -n "$client_gui_token" ]] && client_gui_token_line=",
        \"token\": \"$(json_escape "$client_gui_token")\""

    # 审计 P1: 先以 600 建空文件再写内容 (内含密码/认证), 消除写后 chmod 的竞态窗口。
    write_client_config "${ETC_DIR}/config_client.json"

    ok "客户端配置文件已保存至: ${ETC_DIR}/config_client.json"
    verify_config_file "${ETC_DIR}/config_client.json"

    # 多节点导入与出站组 (由 mirage-rs import 交互建组)
    client_import_additional_nodes "${ETC_DIR}/config_client.json"

    setup_service "client"

    # ── 部署汇总 ── 一屏看清关键信息, 免得用户回翻日志找端口/地址
    local gui_url="(未启用)"
    if [[ "$client_gui_enabled" == "true" ]]; then
        local gui_host="${client_gui_listen%%:*}"
        local gui_port="${client_gui_listen##*:}"
        [[ "$gui_host" == "0.0.0.0" || "$gui_host" == "::" ]] && gui_host="<本机IP>"
        gui_url="http://${gui_host}:${gui_port}"
        [[ -n "$client_gui_token" && "$client_gui_token" != "-" ]] && gui_url="${gui_url}/?token=${client_gui_token}"
    fi
    summary_box "客户端信息" \
        "远端节点" "${srv_host}:${srv_port} (SNI ${sni})" \
        "部署模式" "$( [[ "$CLIENT_IS_GATEWAY" == true ]] && echo "透明网关" || echo "本地代理" )" \
        "代理入站" "${inbound_listen}:${inbound_port} (SOCKS5/HTTP)" \
        "Web 看板" "${gui_url}" \
        "配置文件" "${ETC_DIR}/config_client.json"
    if [[ "$client_gui_enabled" == "true" ]]; then
        echo "  $(_c 2 "按设备限速 / 用户策略可在 Web 看板 Admin 区管理, 无需改配置文件。")" >&2
    fi
    [[ -z "$cht_line" ]] && echo "  $(_c 2 "可用 mirage tls-capture 抓本机浏览器指纹, 填入 client_hello_template。")" >&2
}

# ──────────────────────────────────────────────────────────────────────────────
# 主入口
# ──────────────────────────────────────────────────────────────────────────────
optimize_sysctl() {
    info "正在优化系统网络参数 (BBR, wmem_max)..."
    cat > /etc/sysctl.d/99-mirage.conf <<EOF
net.core.default_qdisc=fq
net.ipv4.tcp_congestion_control=bbr
net.core.wmem_max=8388608
net.core.rmem_max=8388608
net.ipv4.tcp_fastopen=3
EOF
    sysctl --system >/dev/null 2>&1 || true
    ok "系统网络参数优化完毕 (BBR/缓冲放大已开启)。"
}

# ──────────────────────────────────────────────────────────────────────────────
# 透明网关系统配置 (IP 转发 + WAN NAT) —— 可选, 询问开关
# ──────────────────────────────────────────────────────────────────────────────
# mirage-rs 进程自身只做 fake-IP 本地路由 + sk_lookup 拦截 (代理流量走本地投递,
# 免 iptables)。但**直连流量(真实IP)走内核转发**, 需要 ip_forward + WAN NAT,
# 这两个是系统层的事, mirage-rs 不管。
GW_NAT_SCRIPT="/usr/local/sbin/mirage-gw-nat"
GW_NFT_TABLE="mirage_gw"
GW_IPT_CHAIN="MIRAGE_POSTROUTING"  # iptables 自定义链, 卸载可精准清除不误伤

detect_wan_iface() {
    ip route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}'
}

# 生成幂等的 NAT 应用脚本 (当下 + 开机都跑它)。nft 优先, iptables 兜底。
write_gw_nat_script() {
    local wan=$1
    # 审计 P0-13: 网卡名直接拼进 nft/iptables 规则与生成脚本 —— 严格白名单, 非法即拒。
    valid_iface_name "$wan" || err "非法 WAN 网卡名: '$wan' (仅允许字母数字与 _ . : @ -, 最长 15 字符)"
    {
        echo '#!/usr/bin/env bash'
        echo '# Mirage-rs 透明网关 NAT (install.sh 自动生成, 幂等)。卸载用 install.sh。'
        echo 'sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1'
        # tc_divert 用 bpf_sk_assign 把裸-IP 转发流量偷进本地透明 socket, 并打 fwmark 1。
        # 这条策略路由把 fwmark 1 的包引到 local 路由表 → 走本地投递 (标准 TPROXY 配方,
        # 属 iproute2 策略路由, 非 iptables/nftables)。
        echo 'ip rule add fwmark 1 lookup 100 2>/dev/null || true'
        echo 'ip route add local default dev lo table 100 2>/dev/null || true'
        if command -v nft >/dev/null 2>&1; then
            echo "nft add table inet ${GW_NFT_TABLE} 2>/dev/null || true"
            echo "nft flush table inet ${GW_NFT_TABLE} 2>/dev/null || true"
            echo "nft add chain inet ${GW_NFT_TABLE} postrouting '{ type nat hook postrouting priority 100 ; }'"
            echo "nft add rule inet ${GW_NFT_TABLE} postrouting oifname \"${wan}\" masquerade"
        else
            # 规则收进自定义链 MIRAGE_POSTROUTING, 卸载时精准清除, 不碰用户原有规则
            echo "iptables -t nat -N ${GW_IPT_CHAIN} 2>/dev/null || true"
            echo "iptables -t nat -C POSTROUTING -j ${GW_IPT_CHAIN} 2>/dev/null || iptables -t nat -A POSTROUTING -j ${GW_IPT_CHAIN}"
            echo "iptables -t nat -F ${GW_IPT_CHAIN}"
            echo "iptables -t nat -A ${GW_IPT_CHAIN} -o \"${wan}\" -j MASQUERADE"
        fi
    } > "$GW_NAT_SCRIPT"
    chmod 755 "$GW_NAT_SCRIPT"
}

setup_transparent_gateway() {
    title "透明网关系统配置 (可选)"
    info "透明代理需系统层配合 (进程拦 fake-IP + tc_divert 抓裸-IP 转发流量):"
    info "  ① net.ipv4.ip_forward=1   ② WAN 口 NAT MASQUERADE"
    info "  ③ fwmark 1 → local 路由表 (tc_divert sk_assign 的包走本地投递, TPROXY 配方)"
    info "  (fake-IP 本地路由 + sk_lookup/tc_divert 拦截由 mirage-rs 自动做, 无需 iptables 分流)"
    if ! ask_yn "本机作为透明网关, 现在配置 IP 转发 + NAT 吗?" y; then
        warn "跳过。代理流量(fake-IP)仍可用; 直连流量转发需你自行开 ip_forward + NAT。"
        return
    fi
    if ! command -v nft >/dev/null 2>&1 && ! command -v iptables >/dev/null 2>&1; then
        warn "既无 nft 也无 iptables, 无法自动配 NAT。请手动配置后再用透明模式。"
        return
    fi

    # ① IP 转发持久化 (追加到已有的 99-mirage.conf)
    if [[ -f /etc/sysctl.d/99-mirage.conf ]] && ! grep -q 'net.ipv4.ip_forward' /etc/sysctl.d/99-mirage.conf; then
        echo 'net.ipv4.ip_forward=1' >> /etc/sysctl.d/99-mirage.conf
        sysctl --system >/dev/null 2>&1 || true
    fi

    # ② WAN 出口探测
    local wan; wan=$(detect_wan_iface)
    [[ -z "$wan" ]] && wan=$(ask "未探测到默认路由出口, 手动输入 WAN 网卡名" "eth0")
    info "WAN 出口: $wan"

    # ③ 生成脚本并立即应用
    write_gw_nat_script "$wan"
    if "$GW_NAT_SCRIPT"; then
        local backend; command -v nft >/dev/null 2>&1 && backend=nftables || backend=iptables
        ok "已应用: IP 转发 + NAT ($backend, oif $wan)"
    else
        warn "NAT 应用失败, 请检查 $GW_NAT_SCRIPT 与网卡名 $wan。"
    fi

    # ④ 开机持久化 (nft/iptables 规则默认不跨重启)
    case "$INIT_SYS" in
        systemd)
            cat > /etc/systemd/system/mirage-gw-nat.service <<EOF
[Unit]
Description=Mirage-rs transparent gateway NAT
After=network-online.target
Wants=network-online.target
[Service]
Type=oneshot
ExecStart=${GW_NAT_SCRIPT}
RemainAfterExit=yes
[Install]
WantedBy=multi-user.target
EOF
            systemctl daemon-reload 2>/dev/null || true
            systemctl enable mirage-gw-nat.service >/dev/null 2>&1 || true
            ok "开机持久化: systemd mirage-gw-nat.service"
            ;;
        *)
            warn "非 systemd: NAT 已应用但重启后失效。请把 ${GW_NAT_SCRIPT} 加进开机启动。"
            ;;
    esac

    # ④.5 本机出向走代理: 把网关自身 DNS 指向 mirage (127.0.0.1), 本机应用才能拿到
    # fake-IP、被 cgroup/connect4 重定向进代理。备份原 resolv.conf, 卸载时还原。
    if [[ "$CLIENT_PROXY_LOCAL" == true ]]; then
        # 逻辑集中在守卫脚本里 (service 的 ExecStartPost/ExecStopPost 用的是同一份)。
        [[ -x "$RESOLV_GUARD" ]] || write_resolv_guard
        "$RESOLV_GUARD" apply
        ok "本机 DNS 已指向 mirage (127.0.0.1); 原 resolv.conf 备份于 $RESOLV_BAK"
        ok "  已绑定到服务生命周期: 服务停止/崩溃/被杀 → ExecStopPost 自动还原, 机器不会没 DNS"
        warn "若本机跑 NetworkManager/dhclient/systemd-resolved, 可能覆盖 /etc/resolv.conf;"
        warn "  被覆盖会导致本机拿不到 fake-IP。必要时 chattr +i /etc/resolv.conf 锁定。"
    fi

    # ⑤ LAN 侧指引 (这步在你的路由器/设备上做)
    local lan_ip; lan_ip=$(ip -4 addr show 2>/dev/null | awk '/inet /{print $2}' | grep -v '^127' | head -1 | cut -d/ -f1)
    section "还需在 LAN 侧配置 (路由器 / 设备上)"
    echo "  把 LAN 设备的【默认网关】和【DNS】都指向本机: ${lan_ip:-<本机_LAN_IP>}" >&2
    warn "DNS 必须指向本机才能拿到 fake-IP, 否则所有流量都当直连、不走代理"
    echo >&2
}

teardown_transparent_gateway() {
    if command -v systemctl >/dev/null 2>&1; then
        systemctl disable --now mirage-gw-nat.service 2>/dev/null || true
        rm -f /etc/systemd/system/mirage-gw-nat.service
        systemctl daemon-reload 2>/dev/null || true
    fi
    # tc_divert 策略路由 (fwmark→local 路由表) 清理
    ip rule del fwmark 1 lookup 100 2>/dev/null || true
    ip route del local default dev lo table 100 2>/dev/null || true
    # 还原本机 resolv.conf (proxy_local 开启时改过)。优先用守卫脚本还原 (与 service 的
    # ExecStopPost 同一份逻辑); 老版本装的没这脚本 → 内联兜底。卸载才删备份 + 守卫脚本。
    if [[ -e "$RESOLV_BAK" ]]; then
        if [[ -x "$RESOLV_GUARD" ]]; then
            "$RESOLV_GUARD" restore
        else
            chattr -i /etc/resolv.conf 2>/dev/null || true
            rm -f /etc/resolv.conf
            if [[ -e "${RESOLV_BAK}.symlink" ]]; then
                ln -sf "$(cat "${RESOLV_BAK}.symlink")" /etc/resolv.conf 2>/dev/null || cp -a "$RESOLV_BAK" /etc/resolv.conf
            else
                cp -a "$RESOLV_BAK" /etc/resolv.conf
            fi
        fi
        rm -f "$RESOLV_BAK" "${RESOLV_BAK}.symlink"
        info "已还原本机 resolv.conf。"
    fi
    rm -f "$RESOLV_GUARD"
    command -v nft >/dev/null 2>&1 && nft delete table inet "$GW_NFT_TABLE" 2>/dev/null || true
    # iptables: 从 POSTROUTING 摘掉跳转, flush + 删自定义链 (与 nft delete table 对齐, 100% 干净)
    if command -v iptables >/dev/null 2>&1; then
        iptables -t nat -D POSTROUTING -j "$GW_IPT_CHAIN" 2>/dev/null || true
        iptables -t nat -F "$GW_IPT_CHAIN" 2>/dev/null || true
        iptables -t nat -X "$GW_IPT_CHAIN" 2>/dev/null || true
    fi
    if [[ -f "$GW_NAT_SCRIPT" ]]; then
        rm -f "$GW_NAT_SCRIPT"
        info "已移除透明网关 NAT (脚本/服务/nft 表/iptables 自定义链)。"
    fi
}

uninstall() {
    title "Mirage-rs 卸载"
    note <<'EOM'
  将停止并删除所有 Mirage-rs 服务与二进制; 配置 / 日志目录稍后逐项询问是否保留。
EOM
    ask_yn "确认卸载?" n || { info "已取消。"; return 0; }

    # 兼容两种命名: 新 (mirage-rs-*) + 旧 (mirage-*, alpha.8 之前的旧机器)
    # 必须涵盖**所有历史与当前**的服务名: 完整版 / 轻量版 / 并行迁移 v15 / 更早的 mirage-* 旧名。
    # 漏掉任何一个都会留下开机自启的残留服务。
    local services=(
        mirage-rs-server      mirage-rs-client
        mirage-rs-lite-server mirage-rs-lite-client
        mirage-rs-server-v15
        mirage-server         mirage-client
    )

    # systemd 清理 (有 systemctl 才做)
    if command -v systemctl >/dev/null 2>&1; then
        info "停止并禁用所有 mirage 相关 systemd 服务..."
        for svc in "${services[@]}"; do
            if systemctl is-active --quiet "${svc}.service" 2>/dev/null; then
                systemctl stop "${svc}.service" 2>/dev/null || true
            fi
            if systemctl is-enabled --quiet "${svc}.service" 2>/dev/null; then
                systemctl disable "${svc}.service" 2>/dev/null || true
            fi
            local unit_path="/etc/systemd/system/${svc}.service"
            if [[ -f "$unit_path" ]]; then
                rm -f "$unit_path"
                info "已删除 ${unit_path}"
            fi
        done
        systemctl daemon-reload 2>/dev/null || true
        ok "Systemd 服务清理完毕"
    fi

    # OpenRC 清理 (有 rc-service 才做)
    if command -v rc-service >/dev/null 2>&1; then
        info "停止并禁用所有 mirage 相关 OpenRC 服务..."
        for svc in "${services[@]}"; do
            rc-service "$svc" stop 2>/dev/null || true
            rc-update del "$svc" default 2>/dev/null || true
            if [[ -f "/etc/init.d/${svc}" ]]; then
                rm -f "/etc/init.d/${svc}"
                info "已删除 /etc/init.d/${svc}"
            fi
        done
        ok "OpenRC 服务清理完毕"
    fi

    # SysV init 清理 (仅当不是 OpenRC —— 两者都用 /etc/init.d, OpenRC 分支已处理过).
    # 用 update-rc.d/chkconfig 反注册, 停掉并删脚本.
    if ! command -v rc-service >/dev/null 2>&1 \
        && { command -v update-rc.d >/dev/null 2>&1 || command -v chkconfig >/dev/null 2>&1 || command -v service >/dev/null 2>&1; }; then
        info "停止并禁用所有 mirage 相关 SysV init 服务..."
        for svc in "${services[@]}"; do
            local sysv_path="/etc/init.d/${svc}"
            [[ -f "$sysv_path" ]] || continue
            "$sysv_path" stop 2>/dev/null || true
            if command -v update-rc.d >/dev/null 2>&1; then
                update-rc.d -f "$svc" remove 2>/dev/null || true
            elif command -v chkconfig >/dev/null 2>&1; then
                chkconfig --del "$svc" 2>/dev/null || true
            fi
            rm -f "$sysv_path"
            info "已删除 ${sysv_path}"
        done
        ok "SysV init 服务清理完毕"
    fi

    # 二进制
    if [[ -f "$BIN_PATH" ]]; then
        rm -f "$BIN_PATH"
        ok "已删除二进制 $BIN_PATH"
    fi

    # 日志目录 (默认 y, 卸载场景下日志通常不需要保留)
    if [[ -d "$LOG_DIR" ]]; then
        if ask_yn "是否删除日志目录 $LOG_DIR ?" y; then
            rm -rf "$LOG_DIR"
            ok "已删除 $LOG_DIR"
        fi
    fi

    # 配置目录 (默认 n, 包含 config_*.json / geo 数据 / node-export.txt,
    # 用户重装可复用, 谨慎默认不删)
    if [[ -d "$ETC_DIR" ]]; then
        if ask_yn "是否删除配置目录 $ETC_DIR ? (含 config / geo / node-export)" n; then
            rm -rf "$ETC_DIR"
            ok "已删除 $ETC_DIR"
        fi
    fi

    # 状态目录 (默认 y, 一般是 systemd WorkingDirectory 残留)
    if [[ -d "$STATE_DIR" ]]; then
        if ask_yn "是否删除状态目录 $STATE_DIR ?" y; then
            rm -rf "$STATE_DIR"
            ok "已删除 $STATE_DIR"
        fi
    fi

    # 透明网关 NAT (若配过): 移除脚本/systemd 服务/nft 表
    teardown_transparent_gateway

    # 系统级 sysctl (默认 n, 移除会影响系统其他服务的 BBR/wmem 配置)
    if [[ -f /etc/sysctl.d/99-mirage.conf ]]; then
        if ask_yn "是否删除 sysctl 优化 /etc/sysctl.d/99-mirage.conf ? (会影响系统 BBR/wmem 设置)" n; then
            rm -f /etc/sysctl.d/99-mirage.conf
            sysctl --system >/dev/null 2>&1 || true
            ok "已删除 sysctl 优化, 系统参数已重载"
        fi
    fi

    title "卸载完成"
    echo -e "  Mirage-rs 已从本机移除. 感谢使用." >&2
}

# ── 家庭 WireGuard 服务端 (干净设备接入) ──────────────────────────────────────
#
# 用法: 移动设备用**系统原生 WireGuard** 接入家中网关 (设备↔家域内 WG, 不跨 GFW 不被封),
# 经网关的 Mirage 抗审查出海。设备上零翻墙痕迹 (只是通用 VPN)。
#
# 机制 (无需改 mirage 代码): 透明拦截按 fake-IP 目标 (非 SO_MARK) —— fake-IP 段是本机地址,
# wg0 收到 peer 发来的、目的是 fake-IP 的包会本地投递并命中 sk_lookup (挂 netns 不绑网卡),
# 与 LAN 流量一样自动走透明代理→Mirage。命门: peer 的 DNS 必须指向网关 wg0 IP, 海外域名才
# 解成 fake-IP。直连腿 (国内/未命中) 走标准 ip_forward + NAT。真机已端到端验证。
# 入口包一层子 shell: umask 077 只在该子 shell 内生效 (WG 私钥/peer 配置全部 600),
# 不会泄漏到主流程后续步骤 (审计 P1)。
config_wg_server() {
    (
        umask 077
        _config_wg_server_impl
    )
}

_config_wg_server_impl() {
    title "家庭 WireGuard 服务端 (干净设备接入)"

    # 前置: 透明网关. 没有透明入站 + fakeip, WG 进来的流量无处可代理.
    local cfg="${ETC_DIR}/config_client.json"
    if [[ ! -f "$cfg" ]] || ! grep -q '"transparent"' "$cfg" 2>/dev/null || ! grep -q '"fakeip"' "$cfg" 2>/dev/null; then
        warn "未检测到已配置 fake-IP 的透明网关客户端 (${cfg})。"
        warn "干净设备接入依赖透明网关 + fake-IP DNS —— 请先用本脚本装完整版客户端并开启透明网关。"
        ask_yn "仍要继续配置 WG 服务端? (没有透明网关时 WG 只能直连出网, 不走代理)" n || return
    fi

    # 依赖: wireguard-tools + iptables (+ 可选 qrencode)
    info "安装 WireGuard 工具..."
    local pkg=""
    for m in apt-get dnf yum apk pacman; do command -v "$m" >/dev/null 2>&1 && { pkg="$m"; break; }; done
    case "$pkg" in
        apt-get) apt-get install -y wireguard-tools iptables qrencode >/dev/null 2>&1 ;;
        dnf|yum) "$pkg" install -y wireguard-tools iptables qrencode >/dev/null 2>&1 ;;
        apk)     apk add wireguard-tools iptables libqrencode-tools >/dev/null 2>&1 ;;
        pacman)  pacman -S --noconfirm wireguard-tools iptables qrencode >/dev/null 2>&1 ;;
        *)       warn "未识别包管理器, 请手动确保 wg / wg-quick / iptables 可用" ;;
    esac
    command -v wg >/dev/null 2>&1 || { err "wireguard-tools 安装失败, 请手动安装 (wg / wg-quick)"; return; }
    modprobe wireguard 2>/dev/null || warn "加载 wireguard 内核模块失败 (旧内核?), 若 wg-quick up 报错请检查内核 ≥ 5.6 或装 wireguard-dkms"

    mkdir -p /etc/wireguard
    local wg_port wg_subnet wg_srv_ip endpoint egress
    # 审计 P0-13: 端口直接拼进 wg0.conf 的 ListenPort —— 严格校验 1..=65535, 非法重问。
    wg_port=$(ask_numeric_port "WireGuard 监听端口 (UDP)" "51820")
    wg_subnet="10.7.0"
    wg_srv_ip="${wg_subnet}.1"
    egress=$(ip route show default 2>/dev/null | awk '/default/{print $5; exit}')
    [[ -z "$egress" ]] && egress=$(ask "出网网卡名 (NAT 用)" "eth0")
    # 审计 P0-13: egress 拼进 PostUp/PostDown 的 iptables 规则 —— 严格白名单, 非法即拒。
    valid_iface_name "$egress" || err "非法出网网卡名: '$egress' (仅允许字母数字与 _ . : @ -, 最长 15 字符)"
    info "正在探测本机公网 IP (作为设备连接的 Endpoint)..."
    local pub; pub=$(detect_public_ip || true)
    endpoint=$(ask "设备连接用的网关地址 (公网 IP 或 DDNS 域名)" "${pub:-你的公网IP}")

    # 服务端私钥 (幂等: 已存在则复用)
    [[ -f /etc/wireguard/server_priv ]] || wg genkey > /etc/wireguard/server_priv
    wg pubkey < /etc/wireguard/server_priv > /etc/wireguard/server_pub
    local srv_pub; srv_pub=$(cat /etc/wireguard/server_pub)

    # 生成一台设备的 peer 密钥
    local dev_name; dev_name=$(ask "设备名 (仅备注用, 如 phone)" "device1")
    # 审计 P0-13: dev_name 会拼进配置文件名 (peer-<dev_name>.conf) 与 wg0.conf 注释 ——
    # 严格白名单, 非法即拒 (防路径注入/配置污染)。
    valid_dev_name "$dev_name" || err "非法设备名: '$dev_name' (仅允许字母数字与 _ -, 最长 32 字符)"
    local peer_priv peer_pub peer_ip
    peer_priv=$(wg genkey); peer_pub=$(echo "$peer_priv" | wg pubkey)
    # 分配 peer IP (审计 P2): 扫描 wg0.conf 现有 AllowedIPs, 取 2..=254 中第一个未占用
    # 八位组 —— 旧的 grep -c +2 在手工增删过 peer 后会撞号 (wg-quick 拒起/设备黑洞)。
    local used_octets=" " wg_sub_esc="${wg_subnet//./\\.}" line oct
    if [[ -f /etc/wireguard/wg0.conf ]]; then
        while IFS= read -r line; do
            if [[ "$line" =~ AllowedIPs.*=[[:space:]]*${wg_sub_esc}\.([0-9]+) ]]; then
                used_octets+="${BASH_REMATCH[1]} "
            fi
        done < /etc/wireguard/wg0.conf
    fi
    peer_ip=""
    for (( oct=2; oct<=254; oct++ )); do
        if [[ "$used_octets" != *" ${oct} "* ]]; then
            peer_ip="${wg_subnet}.${oct}"
            break
        fi
    done
    [[ -n "$peer_ip" ]] || err "${wg_subnet}.0/24 内已无空闲 peer IP (2..=254 全被占用), 请先清理旧 peer 再重试"

    # 服务端 config: 首次建头, 之后追加 [Peer]
    if [[ ! -f /etc/wireguard/wg0.conf ]]; then
        cat > /etc/wireguard/wg0.conf <<CONF
[Interface]
Address = ${wg_srv_ip}/24
ListenPort = ${wg_port}
PrivateKey = $(cat /etc/wireguard/server_priv)
# 直连腿 NAT 出 ${egress}; 被代理腿 (fake-IP) 走本地透明不经此
PostUp = sysctl -w net.ipv4.ip_forward=1; iptables -t nat -A POSTROUTING -s ${wg_subnet}.0/24 -o ${egress} -j MASQUERADE; iptables -A FORWARD -i %i -j ACCEPT; iptables -A FORWARD -o %i -j ACCEPT
PostDown = iptables -t nat -D POSTROUTING -s ${wg_subnet}.0/24 -o ${egress} -j MASQUERADE; iptables -D FORWARD -i %i -j ACCEPT; iptables -D FORWARD -o %i -j ACCEPT
CONF
    fi
    cat >> /etc/wireguard/wg0.conf <<CONF

# ${dev_name}
[Peer]
PublicKey = ${peer_pub}
AllowedIPs = ${peer_ip}/32
CONF
    chmod 600 /etc/wireguard/wg0.conf

    # 起 / 重载 wg0 + 持久. 已在跑则热加载新 peer (不断现有连接); 否则拉起.
    if ip link show wg0 >/dev/null 2>&1; then
        wg addconf wg0 <(wg-quick strip wg0) 2>/dev/null || warn "热加载 wg0 失败, 请手动 wg-quick down wg0 && wg-quick up wg0"
        ok "已热加载新 peer 到运行中的 wg0"
    elif [ "$INIT_SYS" = systemd ]; then
        systemctl enable --now wg-quick@wg0 >/dev/null 2>&1 \
            && ok "wg0 已启动并设开机自启 (wg-quick@wg0)" \
            || { wg-quick up wg0 && warn "wg0 已起, 但 systemd unit 注册失败 (重启不自起)"; }
    else
        wg-quick up wg0 && warn "非 systemd, wg0 已起但重启不自起 (需自行加开机脚本)"
    fi

    # 设备配置 (AllowedIPs=0.0.0.0/0 全量走隧道; DNS=网关 wg0 IP —— 命门, 海外域名才解 fake-IP)
    local peer_conf
    peer_conf=$(cat <<CONF
[Interface]
PrivateKey = ${peer_priv}
Address = ${peer_ip}/24
DNS = ${wg_srv_ip}

[Peer]
PublicKey = ${srv_pub}
Endpoint = ${endpoint}:${wg_port}
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
CONF
)
    local out="/etc/wireguard/peer-${dev_name}.conf"
    echo "$peer_conf" > "$out"; chmod 600 "$out"

    title "设备 [${dev_name}] 的 WireGuard 配置"
    echo "$peer_conf" >&2
    echo >&2
    if command -v qrencode >/dev/null 2>&1; then
        info "扫码导入 (WireGuard App → 扫描二维码):"
        qrencode -t ANSIUTF8 <<< "$peer_conf" >&2
    else
        warn "未装 qrencode, 只能手动导入上面的文本配置。"
    fi
    ok "配置已存至 ${out} —— 导入设备的 WireGuard 客户端即可。"
    cat >&2 <<EOM

  使用:
    · 设备装官方 WireGuard App, 扫码或粘贴上面的配置后连接
    · 设备 DNS 保持 ${wg_srv_ip} (网关), 改成公共 DNS 会导致海外域名不走代理
    · 防火墙放行 UDP ${wg_port} 到本机
    · 再加设备: 重跑菜单 7, 追加新 peer, 不覆盖旧的
EOM
}

# ── 修改现有配置 (交互式) ──
# 仅支持完整版配置 (config_server.json / config_client.json); 轻量版是平铺极简格式, 直接编辑文件即可。
edit_config_interactive() {
    title "交互式修改配置"
    if [[ ! -x "$BIN_PATH" ]]; then
        warn "未找到 ${BIN_PATH}。请先部署, 或手动运行: mirage-rs config -c <配置文件路径>"
        return
    fi

    local cfgs=()
    [[ -f "${ETC_DIR}/config_server.json" ]] && cfgs+=("${ETC_DIR}/config_server.json")
    [[ -f "${ETC_DIR}/config_client.json" ]] && cfgs+=("${ETC_DIR}/config_client.json")

    local target_cfg=""
    if [[ ${#cfgs[@]} -eq 0 ]]; then
        if [[ -f "${ETC_DIR}/lite_server.json" || -f "${ETC_DIR}/lite_client.json" ]]; then
            warn "检测到轻量版配置: 轻量版为平铺极简格式, 不支持交互式编辑, 请直接编辑 ${ETC_DIR}/lite_*.json 后重启服务。"
            return
        fi
        warn "在 ${ETC_DIR} 下未找到完整版配置文件。"
        target_cfg=$(ask "请输入配置文件路径 (留空取消)" "")
        [[ -z "$target_cfg" ]] && return
    elif [[ ${#cfgs[@]} -eq 1 ]]; then
        target_cfg="${cfgs[0]}"
    else
        local choice
        choice=$(ask_choice "检测到多个配置文件, 请选择要修改的配置" "${cfgs[@]}")
        target_cfg="${cfgs[$((choice - 1))]}"
    fi

    if [[ ! -f "$target_cfg" ]]; then
        warn "指定的配置文件不存在: $target_cfg"
        return
    fi

    "$BIN_PATH" config -c "$target_cfg"
}

# ── 启动预检面板 (环境一眼看清) ──
preflight_panel() {
    local arch kern mem_kib=0 mem_mib=0 mem_str ver_str
    arch=$(uname -m 2>/dev/null || echo unknown)
    kern=$(uname -r 2>/dev/null | cut -d- -f1 || echo unknown)
    mem_kib=$(awk '/^MemTotal:/{print $2; exit}' /proc/meminfo 2>/dev/null || echo 0)
    mem_mib=$(( ${mem_kib:-0} / 1024 ))
    if (( mem_mib > 0 && mem_mib <= 256 )); then
        mem_str="${mem_mib} MiB (小内存, 自动启用 low_memory + low_end)"
    elif (( mem_mib > 0 )); then
        mem_str="${mem_mib} MiB"
    else
        mem_str="未知"
    fi
    if ver_str=$(local_version 2>/dev/null); then
        ver_str="v${ver_str} (${BIN_PATH})"
    else
        ver_str="未安装"
    fi

    printf "\n  %s\n  %s\n\n" \
        "$(_c '1;35' "$(_glyph mark) Mirage-rs 安装向导")" \
        "$(_c 2 "抗识别代理 · 零依赖配置构建与跨 init 服务管理")" >&2
    kv info "系统" "${arch} · Linux ${kern}"
    kv "$( (( mem_mib > 0 && mem_mib <= 256 )) && echo warn || echo info )" "内存" "$mem_str"
    kv "$( [[ "$INIT_SYS" == none ]] && echo warn || echo ok )" "Init" "$INIT_SYS"
    kv "$( [[ "$ver_str" == "未安装" ]] && echo info || echo ok )" "本机" "$ver_str"
    echo >&2
}

main() {
    trap _ui_cleanup EXIT
    if [[ $EUID -ne 0 ]]; then
        err "需要 Root 权限。请使用 sudo bash install.sh 运行。"
    fi

    # 探测 init 系统 (systemd / openrc / sysvinit / none), 供预检面板 + 服务注册分派.
    INIT_SYS=$(detect_init)
    preflight_panel
    if [ "$INIT_SYS" = none ]; then
        warn "未检测到 systemd / OpenRC / SysV init, 服务将不会自动注册 (可手动前台运行)。"
    fi

    local mode
    mode=$(ask_choice "请选择操作" \
        $'部署服务端\t配置并启动 Mirage 服务端' \
        $'部署客户端\t本地代理或透明网关' \
        $'部署服务端 + 客户端\t同机同时部署双端' \
        $'更新二进制\t升级到最新或指定版本' \
        $'查看服务端节点信息\t导入串与二维码' \
        $'卸载\t停止服务并清理安装文件' \
        $'家庭 WireGuard 服务端\t干净设备接入透明网关' \
        $'修改现有配置\t交互编辑完整版配置' \
        $'管理服务端出口与路由\t出站、默认出口与分流规则')

    case "$mode" in
        4) update_binary; return ;;
        5) show_server_node; return ;;
        6) uninstall; return ;;
        7) config_wg_server; return ;;
        8) edit_config_interactive; return ;;
        9) edit_server_upstream; return ;;
    esac

    # 部署路径 (1/2/3): 先选形态 —— 完整版还是轻量版
    local form
    form=$(ask_choice "选择部署形态" \
        $'完整版\t分流 · fake-IP DNS · 透明网关 · Web 看板 · UDP' \
        $'轻量版\t纯 SOCKS5 全部转发 · 仅 TCP · 填几项即用')
    [[ "$form" == "2" ]] && LITE_MODE=true

    PHASE_N=0
    PHASE_TOTAL=$( [[ "$mode" == "3" ]] && echo 4 || echo 3 )
    phase "准备环境与二进制"

    # 选择安装版本 (留空 = latest)
    select_version

    setup_fhs
    optimize_sysctl

    case $mode in
        1)
            if [[ "$LITE_MODE" == true ]]; then config_lite_server; else config_server; fi
            ;;
        2)
            if [[ "$LITE_MODE" == true ]]; then
                config_lite_client   # 轻量版无透明网关, 不走 setup_transparent_gateway
            else
                config_client
                [[ "$CLIENT_IS_GATEWAY" == true ]] && setup_transparent_gateway
            fi
            ;;
        3)
            if [[ "$LITE_MODE" == true ]]; then
                config_lite_server
                config_lite_client
            else
                config_server
                config_client
                [[ "$CLIENT_IS_GATEWAY" == true ]] && setup_transparent_gateway
            fi
            ;;
    esac

    phase "安装完成"
    local roles=() rows=("配置目录" "${ETC_DIR}" "数据目录" "${STATE_DIR}")
    case $mode in
        1) roles=(server) ;;
        2) roles=(client) ;;
        3) roles=(server client) ;;
    esac
    local r label
    for r in "${roles[@]}"; do
        label="服务端"; [[ "$r" == client ]] && label="客户端"
        rows+=("${label}启动" "$(svc_start_hint "$r")" "${label}日志" "$(svc_log_hint "$r")")
    done
    rows+=("服务管理" "${BIN_PATH} service status / errors / logs")
    summary_box "部署摘要" "${rows[@]}"
    echo >&2
    echo "  $(_c 2 "感谢使用 Mirage-rs。")" >&2
}

# source-guard: 直接执行 (`bash install.sh`) 时跑 main; 被 `source` 时不自动跑,
# 供测试脚本 source 后单独调 UI helper 函数 (见 tests/install_ui_test.sh)。
if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    main "$@"
fi
