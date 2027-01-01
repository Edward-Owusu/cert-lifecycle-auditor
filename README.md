# Certificate Lifecycle Readiness Auditor

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25866718.svg)](https://doi.org/10.5281/zenodo.25866718)
[![Live app](https://img.shields.io/badge/app-cert--lifecycle--auditor.streamlit.app-0F766E)](https://cert-lifecycle-auditor.streamlit.app)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**A free tool that audits an organization's TLS certificate inventory and shows how ready it is for shrinking certificate lifetimes.** It finds expired and expiring certificates, weak keys and signatures, certificates with no owner, and public certificates still renewed by hand.

**Live app:** https://cert-lifecycle-auditor.streamlit.app

## Why this exists

In April 2025 the CA/Browser Forum approved **Ballot SC-081v3**, which reduces the maximum validity of publicly trusted TLS certificates in stages:

| From | Maximum validity | Renewals per certificate per year |
|---|---|---|
| Before 15 March 2026 | 398 days | about 1 |
| 15 March 2026 | 200 days | about 2 |
| 15 March 2027 | 100 days | about 4 |
| 15 March 2029 | 47 days | about 8 |

Renewals that once happened yearly will happen every few weeks. Organizations that track certificates in spreadsheets, renew them by hand or do not know who owns them will see more **expired-certificate outages** that take down websites, VPNs, email and APIs. Commercial certificate lifecycle platforms are priced for large enterprises. This tool gives small and mid-sized organizations, and the auditors who review them, a free way to measure the problem and fix it before the next deadline.

## What it does

- **Audits each certificate** against clear rules:
  - expired, or expiring within 7, 30 or 60 days
  - weak keys (RSA below 2048-bit, EC below 256-bit) and weak signatures (SHA-1, MD5)
  - no owner recorded
  - public certificate renewed manually, or renewal method unknown
  - validity longer than the CA/B maximum for its issue date (a data or trust problem)
  - wildcard certificates and long-lived internal certificates
- **Dashboard**: key figures, healthy-certificate score, lifetime-readiness score (public certificates that are automated *and* owned), expiries over the next 12 months, and a countdown to the next CA/B limit
- **Workload estimate**: yearly hours of manual renewal at 398, 200, 100 and 47 days, based on your own minutes per renewal
- **Three ways to load data**: upload a CSV or Excel inventory (a template is provided, and common column names are recognized), edit the inventory in the browser, or paste a certificate in PEM format to read its details automatically
- **Exports**: a PDF audit report and the findings as CSV
- A fictional **example inventory** loads on first visit so you can see the results immediately

## Privacy and safety

Data is processed in memory for the session only and is never stored. Only certificate details are needed. **Never upload or paste private keys**: the tool refuses any text that contains a private key.

## Run it yourself

```bash
pip install -r requirements.txt
streamlit run app.py
```

Run the tests with `python tests/test_app.py`.

## CSV columns

`name, common_name, environment (Public/Internal), owner, issuer, not_before, not_after, key_type, key_size, signature_algorithm, renewal (Automated/Manual/Unknown), systems`

## References

- CA/Browser Forum Ballot SC-081v3 - https://cabforum.org/2025/04/11/ballot-sc081v3-introduce-schedule-of-reducing-validity-and-data-reuse-periods/
- NIST SP 1800-16, *Securing Web Transactions: TLS Server Certificate Management* - https://doi.org/10.6028/NIST.SP.1800-16

## How to cite

Owusu, E. (2027). *Certificate Lifecycle Readiness Auditor: auditing TLS certificate inventories for shrinking certificate lifetimes* (Version 0.1.0) [Computer software]. Zenodo. https://doi.org/10.5281/zenodo.25866718

## Author

Edward Owusu, CISA - GRC Analyst / IT Auditor · ORCID [0009-0002-8422-912X](https://orcid.org/0009-0002-8422-912X)

Licensed under the MIT License.
