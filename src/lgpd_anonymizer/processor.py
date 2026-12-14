"""CSV processing pipeline and audit summary generation."""

from __future__ import annotations

import csv
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict

from .masking import (
    mask_cpf,
    mask_email,
    mask_name,
    mask_phone,
    pseudonymize_value,
    redact_free_text,
)

# Maps sensitive column names to their masking function.
MASKING_HANDLERS: Dict[str, Callable[[str], str]] = {
    "nome": mask_name,
    "paciente": mask_name,
    "cpf": mask_cpf,
    "email": mask_email,
    "telefone": mask_phone,
}

# Columns replaced with deterministic pseudonyms so longitudinal analysis remains possible.
PSEUDONYM_COLUMNS = frozenset({"cpf", "id_paciente"})

# Free-text columns scanned for accidentally embedded PII.
FREE_TEXT_COLUMNS = frozenset({"observacoes_clinicas", "observacoes", "notas"})


@dataclass
class AuditSummary:
    """Stores non-sensitive metrics about the anonymization run."""

    total_rows: int = 0
    fields_protected: Dict[str, int] = field(default_factory=dict)
    output_file: str = ""

    def record(self, category: str, amount: int = 1) -> None:
        """Increment counter for a given PII category."""
        if amount > 0:
            self.fields_protected[category] = (
                self.fields_protected.get(category, 0) + amount
            )

    def to_dict(self) -> Dict[str, object]:
        """Convert summary to a JSON-serializable dictionary."""
        return {
            "total_rows": self.total_rows,
            "total_protections": sum(self.fields_protected.values()),
            "fields_protected": dict(sorted(self.fields_protected.items())),
            "output_file": self.output_file,
        }

    def write_json(self, report_path: Path) -> None:
        """Save the audit summary to a JSON file."""
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(
            json.dumps(self.to_dict(), indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )


def _anonymize_row(
    row: Dict[str, str],
    salt: str,
    summary: AuditSummary,
) -> Dict[str, str]:
    """Return an anonymized copy of a single CSV row."""
    result = dict(row)

    # Create a stable pseudonym column before masking the source identifier.
    lowered = {col.lower(): (val or "").strip() for col, val in row.items()}
    for id_col in ("cpf", "id_paciente"):
        raw_id = lowered.get(id_col, "")
        if raw_id:
            result["paciente_pseudonimo"] = pseudonymize_value(raw_id, salt)
            summary.record("pseudonimo_gerado")
            break

    for column, value in row.items():
        cleaned = (value or "").strip()
        if not cleaned:
            continue

        key = column.lower()
        if key in MASKING_HANDLERS:
            result[column] = MASKING_HANDLERS[key](cleaned)
            summary.record(key)
        elif key in FREE_TEXT_COLUMNS:
            redacted, text_counts = redact_free_text(value)
            result[column] = redacted
            for category, count in text_counts.items():
                summary.record(category, count)

    return result


def anonymize_csv(
    input_path: Path,
    output_path: Path,
    salt: str,
    report_path: Path | None = None,
) -> AuditSummary:
    """Read a CSV file, anonymize sensitive fields, and write the sanitized output."""
    if not input_path.exists():
        raise FileNotFoundError(f"Arquivo de entrada não encontrado: {input_path}")
    if not salt:
        raise ValueError("O parâmetro 'salt' não pode ser vazio.")

    output_path.parent.mkdir(parents=True, exist_ok=True)
    summary = AuditSummary(output_file=str(output_path))

    with input_path.open("r", encoding="utf-8", newline="") as infile:
        reader = csv.DictReader(infile)
        if not reader.fieldnames:
            raise ValueError("O arquivo CSV está vazio ou sem cabeçalho.")

        fieldnames = list(reader.fieldnames)
        if (
            any(col.lower() in PSEUDONYM_COLUMNS for col in fieldnames)
            and "paciente_pseudonimo" not in fieldnames
        ):
            fieldnames.insert(0, "paciente_pseudonimo")

        with output_path.open("w", encoding="utf-8", newline="") as outfile:
            writer = csv.DictWriter(outfile, fieldnames=fieldnames)
            writer.writeheader()
            for row in reader:
                summary.total_rows += 1
                writer.writerow(_anonymize_row(row, salt, summary))

    if report_path is not None:
        summary.write_json(report_path)

    return summary
