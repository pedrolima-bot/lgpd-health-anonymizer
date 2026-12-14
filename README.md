# LGPD Health Data Anonymizer

Ferramenta em linha de comando (CLI) escrita em **Python** (sem dependências externas) para detectar, mascarar e pseudonimizar dados pessoais e sensíveis (PII) em planilhas CSV da área da saúde, apoiando boas práticas de privacidade e conformidade com a **LGPD (Lei Geral de Proteção de Dados)**.

> **Aviso:** Todos os dados em `samples/pacientes_ficticios.csv` são 100% fictícios e criados apenas para demonstração e testes.

---

## Por que este projeto existe?

Na rotina de clínicas e serviços de saúde, planilhas com indicadores de atendimento e evolução clínica frequentemente misturam métricas úteis para análise (ex.: especialidade, taxa de adesão) com identificadores diretos (nome, CPF, telefone, e-mail) — inclusive em campos de **observações em texto livre**.

Este projeto aplica conceitos essenciais de **Segurança da Informação e Privacidade**:
- **Mascaramento de dados (Data Masking):** oculta parcialmente `nome`, `cpf`, `email` e `telefone`.
- **Pseudonimização determinística (`HMAC-SHA256` + `salt`):** gera um identificador estável (`PID-...`) por paciente, permitindo acompanhar múltiplas sessões do mesmo paciente em análises sem expor o CPF original.
- **Sanitização de texto livre (Regex):** localiza e mascara CPFs, e-mails e telefones que tenham vazado acidentalmente dentro de colunas de anotações clínicas (`observacoes_clinicas`).
- **Relatório de auditoria não sensível:** contabiliza quantos campos foram protegidos em JSON, sem gravar nenhum dado original no log.

---

## Estrutura do projeto

```text
lgpd-health-anonymizer/
├── anonymize.py                  # Ponto de entrada para execução direta
├── samples/
│   └── pacientes_ficticios.csv   # Base fictícia para testes
├── src/
│   └── lgpd_anonymizer/
│       ├── __init__.py
│       ├── cli.py                # Interface CLI (argparse)
│       ├── masking.py            # Funções de mascaramento, HMAC e redação em texto
│       ├── patterns.py           # Expressões regulares para PII
│       └── processor.py          # Pipeline de leitura/escrita CSV e auditoria
└── tests/
    └── test_anonymizer.py        # Testes unitários (unittest)
```

---

## Como executar

Requer **Python 3.10+**.

### 1. Rodar com os dados fictícios de exemplo

```bash
python anonymize.py --input samples/pacientes_ficticios.csv --output output/pacientes_anonimizados.csv --report output/auditoria.json
```

### 2. Manter os mesmos pseudônimos entre execuções (opcional)

Por segurança, se nenhum `--salt` for informado, a ferramenta gera um salt aleatório efêmero por execução. Para correlacionar registros entre arquivos diferentes mantendo o segredo fora do código:

```bash
python anonymize.py -i samples/pacientes_ficticios.csv -o output/anon.csv -s "sua-chave-secreta"
```

Ou defina a variável de ambiente `LGPD_PSEUDONYM_SALT`.

### 3. Executar os testes automatizados

```bash
python -m unittest discover -s tests -v
```

---

## Próximas evoluções planejadas

- Suporte a arquivos JSON e Parquet além de CSV.
- Verificação matemática de dígitos verificadores de CPF para reduzir falsos positivos em texto livre.
- Configuração de colunas sensíveis via arquivo externo (YAML/JSON).
