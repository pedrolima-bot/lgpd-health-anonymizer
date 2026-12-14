"""Unit tests for the LGPD Health Data Anonymizer."""

import csv
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from lgpd_anonymizer.masking import (  # noqa: E402
    mask_cpf,
    mask_email,
    mask_name,
    mask_phone,
    pseudonymize_value,
    redact_free_text,
)
from lgpd_anonymizer.processor import anonymize_csv  # noqa: E402


class MaskingTests(unittest.TestCase):
    def test_mask_cpf(self) -> None:
        self.assertEqual(mask_cpf("123.456.789-00"), "***.456.789-**")
        self.assertEqual(mask_cpf("12345678900"), "***.456.789-**")

    def test_mask_email(self) -> None:
        self.assertEqual(mask_email("pedro.lima@exemplo.com"), "pe***@exemplo.com")

    def test_mask_phone(self) -> None:
        self.assertEqual(mask_phone("(31) 99876-5432"), "(31) *****-5432")
        self.assertEqual(mask_phone("+55 31 99123-4567"), "(31) *****-4567")

    def test_mask_name(self) -> None:
        self.assertEqual(mask_name("Ana Clara Souza"), "A** C**** S****")

    def test_pseudonymize_is_deterministic_per_salt(self) -> None:
        token_a1 = pseudonymize_value("123.456.789-00", "salt-1")
        token_a2 = pseudonymize_value("123.456.789-00", "salt-1")
        token_b = pseudonymize_value("123.456.789-00", "salt-2")

        self.assertEqual(token_a1, token_a2)
        self.assertNotEqual(token_a1, token_b)
        self.assertTrue(token_a1.startswith("PID-"))

    def test_redact_free_text(self) -> None:
        text = "Contato: ana@exemplo.com | CPF 123.456.789-00 | Tel (31) 99876-5432"
        cleaned, counts = redact_free_text(text)

        self.assertNotIn("ana@exemplo.com", cleaned)
        self.assertNotIn("123.456.789-00", cleaned)
        self.assertNotIn("99876-5432", cleaned)
        self.assertIn("***.456.789-**", cleaned)
        self.assertEqual(
            counts,
            {"cpf_em_texto": 1, "email_em_texto": 1, "telefone_em_texto": 1},
        )


class ProcessorTests(unittest.TestCase):
    def test_anonymize_csv_protects_pii_and_writes_clean_audit(self) -> None:
        sample_csv = ROOT / "samples" / "pacientes_ficticios.csv"

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            out_csv = tmp_path / "anon.csv"
            report_json = tmp_path / "audit.json"

            summary = anonymize_csv(
                input_path=sample_csv,
                output_path=out_csv,
                salt="test-salt-123",
                report_path=report_json,
            )

            self.assertEqual(summary.total_rows, 4)

            with out_csv.open("r", encoding="utf-8", newline="") as handle:
                rows = list(csv.DictReader(handle))

            self.assertEqual(len(rows), 4)
            # Same patient CPF in rows 0 and 3 must yield identical pseudonym.
            self.assertEqual(
                rows[0]["paciente_pseudonimo"],
                rows[3]["paciente_pseudonimo"],
            )
            self.assertNotEqual(
                rows[0]["paciente_pseudonimo"],
                rows[1]["paciente_pseudonimo"],
            )

            full_output_text = out_csv.read_text(encoding="utf-8")
            for leaked_value in (
                "Ana Clara Souza",
                "123.456.789-00",
                "ana.souza@exemplo.com",
                "ana.alt@exemplo.com",
                "99876-5432",
                "987.654.321-11",
            ):
                self.assertNotIn(leaked_value, full_output_text)

            report_data = json.loads(report_json.read_text(encoding="utf-8"))
            self.assertEqual(report_data["total_rows"], 4)
            self.assertEqual(report_data["fields_protected"]["cpf"], 4)
            self.assertEqual(report_data["fields_protected"]["cpf_em_texto"], 1)


if __name__ == "__main__":
    unittest.main()
