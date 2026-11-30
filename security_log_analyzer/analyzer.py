"""Analyze local JSONL authentication logs."""
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any
import ipaddress
import json


@dataclass
class AnalysisResult:
    total_lines: int
    valid_events: int
    malformed_lines: int
    invalid_ip_events: int
    failed_logins: int
    successful_logins: int
    failed_by_ip: dict[str, int]
    suspicious_ips: list[dict[str, Any]]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def is_valid_ip(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def analyze_file(input_path: Path, threshold: int = 5) -> AnalysisResult:
    if threshold < 1:
        raise ValueError("threshold must be greater than zero")
    if not input_path.is_file():
        raise FileNotFoundError(f"Input file not found: {input_path}")

    total = valid = malformed = invalid_ip = failed = successful = 0
    failed_by_ip: Counter[str] = Counter()

    with input_path.open("r", encoding="utf-8") as stream:
        for line in stream:
            if not line.strip():
                continue
            total += 1
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                malformed += 1
                continue
            if not isinstance(event, dict):
                malformed += 1
                continue

            valid += 1
            if str(event.get("event_type", "")).lower() != "login":
                continue

            status = str(event.get("status", "")).lower()
            if status == "failed":
                failed += 1
                source_ip = event.get("source_ip")
                if is_valid_ip(source_ip):
                    failed_by_ip[source_ip] += 1
                else:
                    invalid_ip += 1
            elif status == "success":
                successful += 1

    suspicious = [
        {"source_ip": ip, "failed_attempts": count}
        for ip, count in sorted(failed_by_ip.items(), key=lambda item: (-item[1], item[0]))
        if count >= threshold
    ]
    return AnalysisResult(
        total, valid, malformed, invalid_ip, failed, successful,
        dict(failed_by_ip), suspicious
    )
