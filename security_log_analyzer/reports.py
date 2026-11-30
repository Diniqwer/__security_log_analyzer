"""Export analysis results to JSON and CSV."""
import csv
import json
from pathlib import Path
from .analyzer import AnalysisResult


def export_reports(result: AnalysisResult, output_dir: Path) -> tuple[Path, Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    json_file = output_dir / "analysis_summary.json"
    csv_file = output_dir / "suspicious_ips.csv"

    json_file.write_text(
        json.dumps(result.to_dict(), indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    with csv_file.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=["source_ip", "failed_attempts"])
        writer.writeheader()
        writer.writerows(result.suspicious_ips)
    return json_file, csv_file
