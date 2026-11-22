import argparse
import json
import random
import sys
from collections import defaultdict
from pathlib import Path

SEVERITY_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")
PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


def get_severity(record: dict[str, object]) -> str:
    """Return a normalized severity label from a normalized CVE record."""

    cvss = record.get("cvss")
    if isinstance(cvss, dict):
        severity = cvss.get("severity")
        if isinstance(severity, str):
            normalized = severity.upper()
            if normalized in SEVERITY_ORDER:
                return normalized
    return "UNKNOWN"


def allocate_counts(
    capacities: dict[str, int],
    count: int,
) -> dict[str, int]:
    """Allocate a balanced count across severity buckets, redistributing shortages."""

    allocation = {severity: 0 for severity in capacities}
    remaining = count
    active = [severity for severity in capacities if capacities[severity] > 0]

    while remaining and active:
        share, extra = divmod(remaining, len(active))
        allocated = 0

        for index, severity in enumerate(active):
            desired = share + (index < extra)
            available = capacities[severity] - allocation[severity]
            take = min(desired, available)
            allocation[severity] += take
            allocated += take

        remaining -= allocated
        active = [
            severity
            for severity in active
            if allocation[severity] < capacities[severity]
        ]

    return allocation


def select_cves(
    input_file: Path,
    output_file: Path,
    count: int = 1000,
    seed: int = 42,
) -> int:
    """Write a reproducible random sample of CVE JSONL records."""

    if count <= 0:
        raise ValueError("The number of CVEs to select must be positive.")

    if input_file.resolve() == output_file.resolve():
        raise ValueError("Input and output files must be different.")

    records: list[dict[str, object]] = []

    with input_file.open("r", encoding="utf-8") as source:
        for line_number, line in enumerate(source, start=1):
            if not line.strip():
                continue

            record = json.loads(line)
            if not isinstance(record, dict):
                raise ValueError(
                    f"Expected a JSON object on line {line_number} of {input_file}."
                )
            records.append(record)

    if len(records) < count:
        raise ValueError(
            f"Cannot select {count} CVEs: only {len(records)} records are available."
        )

    records_by_severity: dict[str, list[dict[str, object]]] = defaultdict(list)
    for record in records:
        records_by_severity[get_severity(record)].append(record)

    severity_groups = {
        severity: records_by_severity[severity]
        for severity in SEVERITY_ORDER
        if records_by_severity[severity]
    }
    allocation = allocate_counts(
        {severity: len(group) for severity, group in severity_groups.items()},
        count,
    )

    rng = random.Random(seed)
    selected = [
        record
        for severity, group in severity_groups.items()
        for record in rng.sample(group, allocation[severity])
    ]
    rng.shuffle(selected)
    output_file.parent.mkdir(parents=True, exist_ok=True)

    with output_file.open("w", encoding="utf-8") as output:
        for record in selected:
            output.write(json.dumps(record) + "\n")

    print(f"Selected {count} CVEs from {input_file}")
    print(
        "Severity counts: "
        + ", ".join(
            f"{severity}={allocation[severity]}" for severity in severity_groups
        )
    )
    print(f"Output: {output_file}")
    print(f"Random seed: {seed}")
    return count


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Select a reproducible random sample from filtered CVEs."
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=Path("Data/processed/nvd_filtered.jsonl"),
        help="Path to the filtered CVE JSONL file.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("Data/processed/nvd_selected.jsonl"),
        help="Path to write the selected CVE JSONL records.",
    )
    parser.add_argument(
        "--count",
        type=int,
        default=1000,
        help="Number of CVEs to select (default: 1000).",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=42,
        help="Random seed for reproducible selection (default: 42).",
    )
    args = parser.parse_args()

    select_cves(args.input, args.output, args.count, args.seed)


if __name__ == "__main__":
    main()
