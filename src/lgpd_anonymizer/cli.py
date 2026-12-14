"""Command-line interface for the LGPD Health Data Anonymizer."""

from __future__ import annotations

import argparse
import os
import secrets
from pathlib import Path
from typing import Sequence

from .processor import anonymize_csv


def build_parser() -> argparse.ArgumentParser:
    """Create and configure the CLI argument parser."""
    parser = argparse.ArgumentParser(
        description=(
            "Anonimiza dados pessoais e sensíveis (PII) em planilhas CSV "
            "para apoiar conformidade com a LGPD."
        )
    )
    parser.add_argument(
        "-i",
        "--input",
        required=True,
        type=Path,
        help="Caminho do arquivo CSV de entrada.",
    )
    parser.add_argument(
        "-o",
        "--output",
        required=True,
        type=Path,
        help="Caminho do arquivo CSV anonimizado de saída.",
    )
    parser.add_argument(
        "-r",
        "--report",
        type=Path,
        default=None,
        help="Caminho opcional para salvar o relatório de auditoria em JSON.",
    )
    parser.add_argument(
        "-s",
        "--salt",
        default=None,
        help=(
            "Chave/salt para pseudonimização determinística via HMAC-SHA256. "
            "Se omitido, usa a variável de ambiente LGPD_PSEUDONYM_SALT ou gera "
            "uma chave aleatória para esta execução."
        ),
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI entrypoint and print a non-sensitive execution summary."""
    parser = build_parser()
    args = parser.parse_args(argv)

    salt = args.salt or os.environ.get("LGPD_PSEUDONYM_SALT")
    ephemeral_salt = False
    if not salt:
        salt = secrets.token_hex(16)
        ephemeral_salt = True

    summary = anonymize_csv(
        input_path=args.input,
        output_path=args.output,
        salt=salt,
        report_path=args.report,
    )

    print("Anonimização concluída com sucesso!")
    print(f"Linhas processadas: {summary.total_rows}")
    print(f"Arquivo gerado: {summary.output_file}")
    print("Proteções aplicadas:")
    for category, count in sorted(summary.fields_protected.items()):
        print(f"  - {category}: {count}")
    if args.report:
        print(f"Relatório de auditoria salvo em: {args.report}")
    if ephemeral_salt:
        print(
            "Aviso: foi usado um salt aleatório efêmero (defina LGPD_PSEUDONYM_SALT "
            "ou --salt caso precise manter os mesmos pseudônimos entre execuções)."
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
