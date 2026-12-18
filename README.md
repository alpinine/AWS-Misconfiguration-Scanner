# AWS Misconfiguration Detector

## Setup

Requires Git and Python 3.10+ on macOS or Linux.

```bash
git clone https://github.com/alpinine/AWS-Misconfiguration-Scanner.git
cd AWS-Misconfiguration-Scanner
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install python-hcl2==8.2.0
```

## Scan one Terraform file

```bash
python3 scanner.py tests/RDS/R009.tf
```

Replace `tests/RDS/R009.tf` with the path to your own `.tf` file (if different).

## Run all 60 tests

```bash
for file in tests/*/*.tf; do
    echo "$file"
    python3 scanner.py "$file"
    echo
done
```

`R012.tf` intentionally triggers a parsing error.
