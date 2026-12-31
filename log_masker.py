#!/usr/bin/env python3
"""日志脱敏工具：扫描并掩码日志中的敏感信息。

零依赖，仅用 Python 标准库。
用法：
    python3 log_masker.py app.log              # 脱敏后输出到 stdout
    python3 log_masker.py app.log -o clean.log # 写文件
    cat app.log | python3 log_masker.py --stats
    python3 log_masker.py app.log --check      # 巡检：发现敏感信息退出码=1（可挂 CI）
"""
import argparse
import re
import sys

# 顺序重要：先处理结构化密钥，再处理数字类，避免互相干扰
PATTERNS = [
    # JWT：eyJ 开头的三段式
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\b"),
     lambda m: "[JWT已脱敏]"),
    # Bearer Token
    ("bearer", re.compile(r"(?i)\b(Bearer)\s+[A-Za-z0-9._~+/=-]{8,}"),
     lambda m: f"{m.group(1)} [已脱敏]"),
    # 键值对密钥：password=xxx / "token": "xxx" / api_key: xxx
    ("secret_kv", re.compile(
        r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|authorization)"
        r"(\"?)(\s*[=:]\s*\"?)([^\s\"',}]{3,})"),
     lambda m: f"{m.group(1)}{m.group(2)}{m.group(3)}[已脱敏]"),
    # 身份证 18 位（末位可为 X）
    ("id_card", re.compile(r"(?<![0-9A-Za-z])[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?![0-9A-Za-z])"),
     lambda m: m.group(0)[:6] + "*" * 8 + m.group(0)[-4:]),
    # 银行卡 16-19 位（以 3-6 开头，避免误伤普通长数字订单号的概率）
    ("bank_card", re.compile(r"(?<![0-9A-Za-z])[3-6]\d{15,18}(?![0-9A-Za-z])"),
     lambda m: m.group(0)[:4] + "*" * (len(m.group(0)) - 8) + m.group(0)[-4:]),
    # 手机号
    ("phone", re.compile(r"(?<![0-9A-Za-z])1[3-9]\d{9}(?![0-9A-Za-z])"),
     lambda m: m.group(0)[:3] + "****" + m.group(0)[-4:]),
    # 邮箱
    ("email", re.compile(r"(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]{2})[A-Za-z0-9._%+-]*(@[A-Za-z0-9.-]+\.[A-Za-z]{2,})(?![A-Za-z0-9])"),
     lambda m: f"{m.group(1)}***{m.group(2)}"),
]


def mask(text: str) -> tuple[str, dict]:
    stats = {}
    for name, pattern, repl in PATTERNS:
        text, n = pattern.subn(repl, text)
        if n:
            stats[name] = n
    return text, stats


def main() -> int:
    ap = argparse.ArgumentParser(description="扫描并掩码日志中的敏感信息")
    ap.add_argument("input", nargs="?", help="输入文件，省略则读 stdin")
    ap.add_argument("-o", "--output", help="输出文件，省略则写 stdout")
    ap.add_argument("--stats", action="store_true", help="把脱敏统计打到 stderr")
    ap.add_argument("--check", action="store_true",
                    help="巡检模式：只报告不输出，发现敏感信息退出码为 1")
    args = ap.parse_args()

    raw = open(args.input, encoding="utf-8", errors="replace").read() if args.input else sys.stdin.read()
    cleaned, stats = mask(raw)
    total = sum(stats.values())

    if args.check:
        print(f"[check] 发现敏感信息 {total} 处: {stats}" if total else "[check] 未发现敏感信息")
        return 1 if total else 0
    if args.output:
        open(args.output, "w", encoding="utf-8").write(cleaned)
    else:
        sys.stdout.write(cleaned)
    if args.stats:
        print(f"[stats] 共脱敏 {total} 处: {stats}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
