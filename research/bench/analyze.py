"""Produce paper tables and a small SVG figure from a raw benchmark JSON file."""

from __future__ import annotations

import argparse
import html
import json
from pathlib import Path
from typing import Any


def _records(data: dict[str, Any], *, operation: str, size: int) -> list[dict[str, Any]]:
    return [
        item
        for item in data["benchmarks"]
        if item.get("benchmark") == "crypto"
        and item.get("operation") == operation
        and item.get("payload_size_bytes") == size
    ]


def markdown_table(data: dict[str, Any]) -> str:
    sizes = data["config"]["sizes_bytes"]
    lines = [
        "# Cyphra benchmark analysis",
        "",
        f"Source commit: `{data['manifest'].get('git_commit_hash')}`",
        "",
        "All values are generated from the raw JSON; latency is microseconds.",
        "",
        "| Operation | Payload | Mode | p50 | p95 | p99 | Wire bytes | Expansion | "
        "Bootstrap 95% CI for p50 |",
        "| --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | --- |",
    ]
    for operation in ("encrypt", "decrypt"):
        for size in sizes:
            for record in _records(data, operation=operation, size=size):
                latency = record["latency"]
                ci = latency["bootstrap_95ci_us"]["p50"]
                lines.append(
                    f"| {operation} | {size} | {record['mode']} | {latency['p50_us']:.3f} | "
                    f"{latency['p95_us']:.3f} | {latency['p99_us']:.3f} | "
                    f"{record.get('output_bytes', '—')} | "
                    f"{record.get('expansion_factor', '—')} | "
                    f"[{ci[0]:.3f}, {ci[1]:.3f}] |"
                )
    lines.extend(
        [
            "",
            "## Non-cryptographic measurements",
            "",
            "| Benchmark | Mode | Operation | p50 | p95 | p99 | Operations | "
            "Throughput messages/s |",
            "| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |",
        ]
    )
    for record in data["benchmarks"]:
        if record.get("benchmark") in {"transport", "sqlcipher", "argon2", "primitive"}:
            latency = record["latency"]
            lines.append(
                f"| {record['benchmark']} | {record['mode']} | {record['operation']} | "
                f"{latency['p50_us']:.3f} | {latency['p95_us']:.3f} | "
                f"{latency['p99_us']:.3f} | {record['operations']} | "
                f"{record.get('throughput_messages_per_second', '—')} |"
            )
    lines.extend(
        [
            "",
            "## Memory",
            "",
            "| Mode | Payload | Operations | Peak RSS bytes (sampled) | "
            "Current traced bytes | Peak traced bytes |",
            "| --- | ---: | ---: | ---: | ---: | ---: |",
        ]
    )
    for record in data["benchmarks"]:
        if record.get("benchmark") == "memory":
            lines.append(
                f"| {record['mode']} | {record['payload_size_bytes']} | {record['operations']} | "
                f"{record.get('peak_rss_bytes_sampled', '—')} | "
                f"{record['current_traced_bytes']} | {record['peak_traced_bytes']} |"
            )
    lines.extend(
        [
            "",
            "RSS is sampled in one shared process, so values include prior imports and runs. "
            "They are descriptive process observations, not isolated per-mode comparisons.",
        ]
    )
    return "\n".join(lines) + "\n"


def svg_figure(data: dict[str, Any]) -> str:
    """Render p50 encryption latency by payload size without plotting dependencies."""

    sizes = data["config"]["sizes_bytes"]
    modes = sorted(
        {
            record["mode"]
            for record in data["benchmarks"]
            if record.get("benchmark") == "crypto" and record.get("operation") == "encrypt"
        }
    )
    values = {
        mode: [
            next(
                record["latency"]["p50_us"]
                for record in _records(data, operation="encrypt", size=size)
                if record["mode"] == mode
            )
            for size in sizes
        ]
        for mode in modes
    }
    width, height = 900, 500
    margin_left = 90
    plot_width, plot_height = width - margin_left - 30, height - 100
    maximum = max(max(series) for series in values.values())
    colors = ["#2563eb", "#dc2626", "#059669", "#7c3aed"]
    pieces = [
        (
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" '
            f'height="{height}" viewBox="0 0 {width} {height}">'
        ),
        '<rect width="100%" height="100%" fill="white"/>',
        (
            '<text x="90" y="28" font-family="sans-serif" font-size="18" '
            'fill="#111827">Encryption p50 latency</text>'
        ),
        (
            '<text x="450" y="492" text-anchor="middle" font-family="sans-serif" '
            'font-size="12">Payload bytes (log2 scale)</text>'
        ),
        (
            '<text x="18" y="260" transform="rotate(-90 18 260)" text-anchor="middle" '
            'font-family="sans-serif" font-size="12">microseconds</text>'
        ),
    ]
    for index in range(5):
        y = 50 + plot_height - (index / 4) * plot_height
        value = maximum * index / 4
        pieces.append(
            f'<line x1="{margin_left}" y1="{y:.2f}" x2="{width - 30}" '
            f'y2="{y:.2f}" stroke="#e5e7eb"/>'
        )
        pieces.append(
            f'<text x="{margin_left - 8}" y="{y + 4:.2f}" text-anchor="end" '
            f'font-family="sans-serif" font-size="10">{value:.0f}</text>'
        )
    min_log = min(size.bit_length() - 1 for size in sizes)
    max_log = max(size.bit_length() - 1 for size in sizes)
    for size in sizes:
        x = (
            margin_left
            + ((size.bit_length() - 1 - min_log) / max(1, max_log - min_log)) * plot_width
        )
        pieces.append(
            f'<text x="{x:.2f}" y="{height - 45}" text-anchor="middle" '
            f'font-family="sans-serif" font-size="10">{size}</text>'
        )
    for mode_index, mode in enumerate(modes):
        points = []
        for size, value in zip(sizes, values[mode], strict=True):
            x = (
                margin_left
                + ((size.bit_length() - 1 - min_log) / max(1, max_log - min_log)) * plot_width
            )
            y = 50 + plot_height - (value / maximum) * plot_height
            points.append(f"{x:.2f},{y:.2f}")
        color = colors[mode_index % len(colors)]
        pieces.append(
            f'<polyline points="{" ".join(points)}" fill="none" stroke="{color}" stroke-width="2"/>'
        )
        pieces.append(
            f'<text x="{margin_left + mode_index * 190}" y="470" '
            f'font-family="sans-serif" font-size="11" fill="{color}">'
            f"{html.escape(mode)}</text>"
        )
    pieces.append("</svg>")
    return "\n".join(pieces) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("input", type=Path)
    parser.add_argument("--markdown", type=Path)
    parser.add_argument("--svg", type=Path)
    args = parser.parse_args()
    data = json.loads(args.input.read_text())
    markdown_path = args.markdown or args.input.with_suffix(".md")
    svg_path = args.svg or args.input.with_suffix(".svg")
    markdown_path.write_text(markdown_table(data))
    svg_path.write_text(svg_figure(data))
    print(f"wrote {markdown_path}")
    print(f"wrote {svg_path}")


if __name__ == "__main__":
    main()
