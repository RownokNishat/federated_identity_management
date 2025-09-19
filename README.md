
# CSE722 Project 2 — SAML Federation (Python/Flask)
Implements 1 IdP (`idp`) and 2 SPs (`sp1`, `sp2`) with the flows required.

> Educational build: assertions are **unsigned** and minimal to avoid system-level xmlsec setup.
> The goal is to demonstrate federation & SSO flow for the project and viva.

## Prerequisites
- Python 3.10+

## Install
```bash
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

## Run
Open three terminals.

### 1) IdP (port 8000)
```bash
cd idp
python app.py
```

### 2) SP1 (port 8101)
```bash
cd sp1
python app.py
# open http://localhost:8101
```

### 3) SP2 (port 8102)
```bash
cd sp2
python app.py
```

## Demo
1. SP1 → Service 1 → Choose IdP → IdP login → back to SP1.
2. SP2 → Service 2 → Choose IdP → SSO (reuses IdP session).

## Upgrading (optional)
To use real, signed SAML:
- Switch IdP and SPs to a library like `pysaml2` or OneLogin's toolkits and configure X.509 keys.
- Provide IdP metadata to SPs and vice versa.



A8:3A:91:79:A9:5B:83:A0:FC:C3:D8:E7:86:A7:C4:D9:15:03:30:4D:A8:C5:09:F2:87:12:05:FB:29:41:CA:36