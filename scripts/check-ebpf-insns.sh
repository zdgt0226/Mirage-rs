#!/usr/bin/env bash
# eBPF BPF 字节码指令数回归门禁 (相对基线)。
#
# 为什么要有它: ebpf-src/*.c 的指令数直接受源码写法影响 —— 尤其循环/宏展开
# (历史事故: dns_xdp 一个 #pragma unroll 把指令数从 ~1.4k 炸到 26,819 条, 逼近
# verifier 上限, 程序直接加载失败)。netns verifier (ebpf-verify job) 验的是内核行为,
# 需要 root 且跑不了 BTF 的环境就跳过 —— 指令数回归与"能不能加载"是两回事, 这里用
# 纯静态编译 + 反汇编计数, **无需 root**, 任何开发机/CI 都能跑。
#
# 判定规则 (scripts/ebpf-insns-baseline.txt 为基线):
#   · 相对增长: baseline * (100 + EBPF_INSN_MAX_GROWTH_PCT) / 100, 默认 +25%;
#   · 极小程序给最低绝对缓冲 +20 条指令 (防小基数下百分比噪声误报);
#   · 硬上限 16384 条指令 (防循环展开爆炸, 超过即 verifier 大概率拒载)。
#   任一程序超上限或基线缺失 → 非零退出。
#
# 用法:
#   scripts/check-ebpf-insns.sh              # 检查 (CI 门禁)
#   scripts/check-ebpf-insns.sh --update     # 按当前实测值重写基线 (改完确认 diff 再提交)
#   EBPF_INSN_MAX_GROWTH_PCT=40 scripts/check-ebpf-insns.sh   # 放宽增长阈值 (一次性排查用)

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

BASELINE="$SCRIPT_DIR/ebpf-insns-baseline.txt"
MAX_GROWTH_PCT="${EBPF_INSN_MAX_GROWTH_PCT:-25}"
HARD_LIMIT=16384

UPDATE=0
[ "${1:-}" = "--update" ] && UPDATE=1

for tool in clang llvm-objdump; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "❌ 缺少 $tool —— 请先安装 (如: apt install clang llvm)" >&2
        exit 1
    fi
done

SRC_DIR="$REPO_ROOT/ebpf-src"
PROGS=(cgroup_connect dns_xdp sockmap tc_divert transparent)
ARCH_INC="-I/usr/include/$(uname -m)-linux-gnu"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

# ── 编译 + 反汇编计数 ──
# 编译参数与 build.rs 完全一致: clang -O2 -g -target bpf -I... -c src -o out
declare -A INSNS
for prog in "${PROGS[@]}"; do
    src="$SRC_DIR/$prog.c"
    if [ ! -f "$src" ]; then
        echo "❌ 找不到 $src" >&2
        exit 1
    fi
    out_elf="$TMP_DIR/$prog.elf"
    if ! clang -O2 -g -target bpf $ARCH_INC -c "$src" -o "$out_elf" 2>"$TMP_DIR/$prog.clang.log"; then
        echo "❌ 编译 $prog.c 失败:" >&2
        cat "$TMP_DIR/$prog.clang.log" >&2
        exit 1
    fi
    # objdump 每条 BPF 指令一行, 形如 "  1a: ..."; 计数即指令数
    n="$(llvm-objdump -d "$out_elf" | grep -cE '^\s+[0-9]+:' || true)"
    INSNS[$prog]="$n"
done

# ── 读基线 (name=insns, 支持 # 注释与空行) ──
declare -A BASE
if [ -f "$BASELINE" ]; then
    while IFS='= ' read -r name value; do
        [ -n "$name" ] && [ -n "$value" ] || continue
        BASE[$name]="$value"
    done < <(grep -vE '^\s*(#|$)' "$BASELINE")
fi

# ── 汇总输出 ──
echo "eBPF 指令数回归检查 (基线: scripts/ebpf-insns-baseline.txt, 增长上限 ${MAX_GROWTH_PCT}%, 硬上限 ${HARD_LIMIT} 条)"
printf '%-18s %10s %10s %10s  %s\n' "program" "baseline" "actual" "max" "status"

fail=0
for prog in "${PROGS[@]}"; do
    actual="${INSNS[$prog]}"
    baseline="${BASE[$prog]:-}"
    if [ -z "$baseline" ]; then
        printf '%-18s %10s %10s %10s  %s\n' "$prog" "-" "$actual" "-" "❌ 基线缺失"
        fail=1
        continue
    fi
    rel=$(( baseline * (100 + MAX_GROWTH_PCT) / 100 ))
    abs=$(( baseline + 20 ))
    max=$(( rel > abs ? rel : abs ))
    [ "$max" -gt "$HARD_LIMIT" ] && max="$HARD_LIMIT"
    if [ "$actual" -le "$max" ]; then
        printf '%-18s %10s %10s %10s  %s\n' "$prog" "$baseline" "$actual" "$max" "✅"
    else
        printf '%-18s %10s %10s %10s  %s\n' "$prog" "$baseline" "$actual" "$max" "❌ 超限"
        fail=1
    fi
done

if [ "$fail" != "0" ] && [ "$UPDATE" != "1" ]; then
    echo
    echo "❌ eBPF 指令数超出基线容差 —— 确认是预期增长后, 运行:" >&2
    echo "     scripts/check-ebpf-insns.sh --update" >&2
    echo "   并 review 基线 diff 后一并提交。" >&2
    exit 1
fi

if [ "$UPDATE" = "1" ]; then
    {
        echo "# eBPF BPF 字节码指令数基线 (name=insns)"
        echo "# 生成/更新: scripts/check-ebpf-insns.sh --update"
        echo "# 更新流程: 确认指令数变化为预期 (审查 ebpf-src/ 改动) 后重写本文件并提交。"
        for prog in "${PROGS[@]}"; do
            echo "$prog=${INSNS[$prog]}"
        done
    } > "$BASELINE"
    echo
    echo "✅ 基线已更新: $BASELINE"
fi

echo "✅ eBPF 指令数回归检查通过"
