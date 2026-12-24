"""交替运行两个分析器。解压和输出校验在计时区间之外。"""

import argparse
import gzip
import shutil
import statistics
import subprocess
import tempfile
import time
from collections import Counter
from pathlib import Path


def parse_report(data):
    header, *groups = data.split(b"\n\x1b[1;34m")
    for group in groups:
        title, body = group.split(b"\x1b[00m\n", 1)
        table, footer = body.split("前100项占比\n".encode(), 1)
        # 流量表最后三列为数值、单位和百分比，其他表只有次数和百分比。
        columns = 3 if title == "HTTP流量占比统计".encode() else 2
        rows = table.rstrip(b"\n").split(b"\n")
        values = [row.split()[-columns:] for row in rows]
        # 保留完整行进行比较，只有第 100 名同分的键允许不同。
        cutoff = values[-1] if len(rows) == 100 else None
        ranked = Counter(row for row, value in zip(rows, values) if value != cutoff)
        yield title, values, ranked, footer
    yield header


def run(exe, log, redirect, verify=False):
    output = subprocess.PIPE if verify else subprocess.DEVNULL
    with log.open("rb") as source:
        args = [exe] if redirect else [exe, log]
        start = time.perf_counter()
        proc = subprocess.run(
            args, stdin=source if redirect else subprocess.DEVNULL,
            stdout=output, stderr=output, check=True,
        )
        elapsed = time.perf_counter() - start
    if verify:
        return list(parse_report(proc.stdout)), Counter(proc.stderr.splitlines())
    return elapsed


def benchmark(args, log):
    programs = [args.before.resolve(), args.after.resolve()]
    old, new = [run(p, log, args.stdin, verify=True) for p in programs]
    if old != new:
        raise SystemExit("统计结果或错误行不一致，停止计时")
    print(f"已核对 {len(old[0]) - 1} 组统计和错误行，输入 {log.stat().st_size:,} 字节")
    samples = [[], []]
    for i in range(args.rounds):
        for index in ((0, 1) if i % 2 == 0 else (1, 0)):
            samples[index].append(run(programs[index], log, args.stdin) * 1000)
    before, after = map(statistics.median, samples)
    print(f"{args.rounds} 轮中位数 {before:.2f} ms → {after:.2f} ms，提速 {before / after:.2f} 倍")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before", type=Path)
    parser.add_argument("after", type=Path)
    parser.add_argument("log", type=Path)
    parser.add_argument("--rounds", type=int, default=15)
    parser.add_argument("--stdin", action="store_true", help="用文件重定向测试标准输入")
    args = parser.parse_args()
    if args.rounds < 1:
        parser.error("--rounds 至少为 1")
    if args.log.suffix == ".gz":
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "access.log"
            with gzip.open(args.log, "rb") as src, log.open("wb") as dst:
                shutil.copyfileobj(src, dst, 1 << 20)
            benchmark(args, log)
    else:
        benchmark(args, args.log)


if __name__ == "__main__":
    main()
