# Contributing to Security Playbooks

Thank you for your interest in contributing to this project!

We welcome improvements to:

- Security playbooks
- Detection rules
- Documentation
- Lab scenarios and datasets
- Integrations and automation scripts
- Tests and validation reports

## Before You Start

For planned features and project direction, see [ROADMAP](ROADMAP.md).

Before starting a substantial change, please open an issue describing:

- The proposed change
- The problem or use case
- Your implementation approach

This helps prevent duplicate work and keeps changes focused.

## Getting Started

### 1. Clone the Repository

Clone the repository and move into the project directory:

```bash
git clone https://github.com/secwexen/security-playbooks.git
cd security-playbooks
```

### 2. Create a branch

```bash
git checkout -b feature/feature-name
```

### 3. Review the Repository Structure

```text
playbooks/            # Security investigation and response playbooks
detection-rules/      # Sigma, YARA, and Suricata detection rules
docs/                 # Project documentation
labs/                 # Training datasets, logs, PCAPs, and scenarios
integrations/         # SIEM and security-tool integrations
scripts/              # Automation and utility scripts
reports/              # Validation and test reports
tests/                # Automated tests
```

Review the relevant documentation before using playbooks, detection rules, or lab materials.

### 4. Set Up Python

Use a supported Python version.

Check the installed version:

```python
python --version
python -m venv .venv
```

Activate it on Linux or macOS:

```bash
source .venv/bin/activate
```

Activate it on Windows:

```powershell
.\.venv\Scripts\Activate.ps1
```

Install dependencies:

```bash
pip install -r requirements.txt
pip install -r requirements-dev.txt
```

### 5. Run the Test

```python
pytest -m pytest -v
```

Alternatively, use the Makefile target:

```bash
make test
```

Review test output for metadata, schema, detection-rule, or playbook failures before contributing changes.

## Guidelines

### General

- Keep code clean, readable, and well‑commented
- Follow Python best practices (PEP8 recommended)
- Use meaningful filenames and commit messages
- Avoid breaking existing functionality
- Do not break existing functionality.

### Detection Rules

Detection rules should:

- Use valid Sigma, YARA, or Suricata syntax.
- Include a clear description.
- Include relevant MITRE ATT&CK technique IDs.
- Include references where applicable.
- Be tested against representative sample data when possible.

### Documentation

- Keep formatting consistent
- Use examples and sample output where helpful.
- Avoid claims that are not supported by tests or references.

## Pull Request Process

1. Update your branch with the latest `main` branch.
2. Run the relevant tests and quality checks.
3. Open a pull request with a clear title and description.
4. Link related issues or discussions.
5. Respond to review feedback and re-request review when changes are complete.

All automated checks must pass before merging.

## Quality Checks

Run the checks that apply to your changes:

```bash
python -m pytest -v
black --check .
flake8 .
isort --check-only .
```

## Code of Conduct

By contributing, you agree to follow the project’s [Code of Conduct](CODE_OF_CONDUCT.md).    
Respectful and professional communication is expected at all times.

## License

By submitting a contribution, you agree that your work will be licensed under the project’s license.

Copyright © 2026 secwexen.

For full license details, see [LICENSE](LICENSE).

## Thank You

Thank you for helping improve this project.
