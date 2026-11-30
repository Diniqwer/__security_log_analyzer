"""Command-line interface for the Security Log Analyzer."""
import argparse
from pathlib import Path
from .analyzer import analyze_file
from .reports import export_reports


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Analyze local JSONL authentication logs for repeated failed logins."
    )
    commands = parser.add_subparsers(dest="command", required=True)
    analyze = commands.add_parser("analyze", help="Analyze a JSONL log file.")
    analyze.add_argument("--input", required=True, type=Path)
    analyze.add_argument("--output", type=Path, default=Path("reports"))
    analyze.add_argument("--threshold", type=int, default=5)
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    try:
        result = analyze_file(args.input, args.threshold)
        json_path, csv_path = export_reports(result, args.output)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))

    print("\nSECURITY LOG ANALYSIS")
    print(f"Lines analyzed:          {result.total_lines}")
    print(f"Valid events:            {result.valid_events}")
    print(f"Malformed lines:         {result.malformed_lines}")
    print(f"Failed login attempts:   {result.failed_logins}")
    print(f"Successful logins:       {result.successful_logins}")
    print(f"Invalid IP events:       {result.invalid_ip_events}")
    print(f"Suspicious IP addresses: {len(result.suspicious_ips)}")
    for item in result.suspicious_ips:
        print(f"  {item['source_ip']:<18} {item['failed_attempts']} failed attempts")
    print(f"\nJSON report: {json_path}")
    print(f"CSV report:  {csv_path}")
    print("Note: findings are indicators for review, not proof of malicious activity.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
