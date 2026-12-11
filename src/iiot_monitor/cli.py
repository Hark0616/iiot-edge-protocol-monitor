"""Command-line interface for IIoT Modbus TCP PCAP generation and diagnostics."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from .packet_analyzer import analyze_pcap, render_json, render_markdown
from .sample_pcap import generate_sample_pcap


def build_parser() -> argparse.ArgumentParser:
    """Create the top-level CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="iiot-monitor",
        description="IIoT Edge Protocol Monitor: Modbus TCP PCAP generator & diagnostic analyzer.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    gen_parser = subparsers.add_parser(
        "generate-sample",
        help="Generate a deterministic Modbus TCP sample PCAP file for diagnostics.",
    )
    gen_parser.add_argument(
        "--out",
        required=True,
        help="Destination file path for the generated .pcap capture.",
    )

    analyze_parser = subparsers.add_parser(
        "analyze",
        help="Analyze a Modbus TCP PCAP file and render a diagnostic report.",
    )
    analyze_parser.add_argument(
        "--pcap",
        required=True,
        help="Path to the input .pcap file.",
    )
    analyze_parser.add_argument(
        "--format",
        choices=("markdown", "json"),
        default="markdown",
        help="Output report format (default: markdown).",
    )
    analyze_parser.add_argument(
        "--slow-ms",
        type=float,
        default=100.0,
        help="Threshold in milliseconds to flag slow transactions (default: 100.0).",
    )
    analyze_parser.add_argument(
        "--out",
        default=None,
        help="Optional output file path; writes to stdout when omitted.",
    )

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint returning process exit status."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "generate-sample":
        out_path = generate_sample_pcap(args.out)
        print(f"Generated sample Modbus TCP PCAP: {out_path}")
        return 0

    if args.command == "analyze":
        pcap_file = Path(args.pcap)
        if not pcap_file.is_file():
            print(f"Error: PCAP file not found: {pcap_file}", file=sys.stderr)
            return 2

        report = analyze_pcap(pcap_file, slow_threshold_ms=args.slow_ms)
        rendered = (
            render_json(report)
            if args.format == "json"
            else render_markdown(report)
        )

        if args.out:
            out_path = Path(args.out)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(rendered, encoding="utf-8")
            print(f"Wrote {args.format} diagnostic report to: {out_path}")
        else:
            sys.stdout.write(rendered)
        return 0

    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
