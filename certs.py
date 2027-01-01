"""Certificate inventory analysis for the Certificate Lifecycle Readiness Auditor.

Checks each certificate for expiry, weak cryptography, missing ownership and manual renewal,
and estimates the renewal workload under the CA/Browser Forum schedule (Ballot SC-081v3)
that shortens the maximum validity of publicly trusted TLS certificates:
398 days -> 200 days (15 March 2026) -> 100 days (15 March 2027) -> 47 days (15 March 2029).
"""

import io
import math
from datetime import date, datetime, timedelta

import pandas as pd

PHASES = [  # (effective from, maximum validity in days, label)
    (date(1900, 1, 1), 398, "398 days (before 15 Mar 2026)"),
    (date(2026, 3, 15), 200, "200 days (from 15 Mar 2026)"),
    (date(2027, 3, 15), 100, "100 days (from 15 Mar 2027)"),
    (date(2029, 3, 15), 47, "47 days (from 15 Mar 2029)"),
]

COLUMNS = ["name", "common_name", "environment", "owner", "issuer", "not_before", "not_after",
           "key_type", "key_size", "signature_algorithm", "renewal", "systems"]
ENVIRONMENTS = ["Public", "Internal"]
RENEWAL = ["Automated", "Manual", "Unknown"]
SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}


def cab_max_days(issued):
    """Maximum validity allowed by the CA/B Forum for a public certificate issued on this date."""
    limit = PHASES[0][1]
    for start, days, _ in PHASES:
        if issued >= start:
            limit = days
    return limit


def current_phase(today):
    phase = PHASES[0]
    for p in PHASES:
        if today >= p[0]:
            phase = p
    return phase


def next_phase(today):
    for p in PHASES:
        if p[0] > today:
            return p
    return None


def _date(v):
    if v is None or (isinstance(v, float) and math.isnan(v)) or (isinstance(v, str) and not v.strip()):
        return None
    if isinstance(v, datetime):
        return v.date()
    if isinstance(v, date):
        return v
    try:
        ts = pd.to_datetime(v, errors="coerce")
        return None if pd.isna(ts) else ts.date()
    except (ValueError, TypeError):
        return None


def _text(v):
    if v is None or (isinstance(v, float) and math.isnan(v)):
        return ""
    return str(v).strip()


def _int(v):
    try:
        return int(float(v))
    except (TypeError, ValueError):
        return None


def normalize(df):
    """Return a clean inventory DataFrame with the expected columns, whatever was uploaded."""
    df = df.copy()
    df.columns = [str(c).strip().lower().replace(" ", "_") for c in df.columns]
    aliases = {"expires": "not_after", "expiry": "not_after", "valid_to": "not_after", "issued": "not_before",
               "valid_from": "not_before", "cn": "common_name", "domain": "common_name", "key_algorithm": "key_type",
               "signature": "signature_algorithm", "renewal_method": "renewal", "type": "environment"}
    df = df.rename(columns={k: v for k, v in aliases.items() if k in df.columns and v not in df.columns})
    for c in COLUMNS:
        if c not in df.columns:
            df[c] = None
    df = df[COLUMNS]
    df["not_before"] = df["not_before"].map(_date)
    df["not_after"] = df["not_after"].map(_date)
    df["key_size"] = df["key_size"].map(_int)
    for c in ["name", "common_name", "owner", "issuer", "key_type", "signature_algorithm", "systems"]:
        df[c] = df[c].map(_text)
    df["environment"] = df["environment"].map(lambda v: _text(v).title() if _text(v).title() in ENVIRONMENTS else "Public")
    df["renewal"] = df["renewal"].map(lambda v: _text(v).title() if _text(v).title() in RENEWAL else "Unknown")
    df["name"] = [n or cn or f"Certificate {i + 1}" for i, (n, cn) in enumerate(zip(df["name"], df["common_name"]))]
    df = df.reset_index(drop=True)
    # stable column types, so empty inventories and editor round-trips behave the same
    for c in COLUMNS:
        if c == "key_size":
            df[c] = df[c].astype("Int64")
        elif c in ("not_before", "not_after"):
            df[c] = pd.Series([None if pd.isna(x) else x for x in pd.to_datetime(df[c], errors="coerce").dt.date],
                              index=df.index, dtype=object)
        else:
            df[c] = df[c].astype(str) if len(df) else pd.Series(dtype="str")
    return df


def findings_for(row, today):
    """List of findings for one certificate: dicts with severity, issue and fix."""
    out = []
    nb, na = row["not_before"], row["not_after"]
    nb = None if nb is None or pd.isna(nb) else nb
    na = None if na is None or pd.isna(na) else na
    public = row["environment"] == "Public"

    def add(sev, issue, fix):
        out.append({"severity": sev, "issue": issue, "fix": fix})

    if na is None:
        add("Medium", "Expiry date is missing.", "Record the expiry date (not_after) so the certificate can be monitored.")
    else:
        left = (na - today).days
        if left < 0:
            add("Critical", f"Expired {-left} day{'s' if left != -1 else ''} ago.",
                "Renew it now, deploy the new certificate everywhere it is used, and find out why monitoring did not catch it.")
        elif left <= 7:
            add("Critical", f"Expires in {left} day{'s' if left != 1 else ''}.", "Renew and deploy it this week.")
        elif left <= 30:
            add("High", f"Expires in {left} days.", "Schedule the renewal now and confirm who will deploy it.")
        elif left <= 60:
            add("Medium", f"Expires in {left} days.", "Plan the renewal within the next month.")

    kt, ks = row["key_type"].upper(), (None if pd.isna(row["key_size"]) else int(row["key_size"]))
    if kt.startswith("RSA") and ks is not None and ks < 2048:
        add("Critical", f"Weak key: RSA {ks}-bit.", "Replace it with a new key of at least RSA 2048-bit or ECDSA P-256.")
    if kt.startswith(("EC", "ECDSA")) and ks is not None and ks < 256:
        add("High", f"Weak key: EC {ks}-bit.", "Replace it with a new ECDSA P-256 or stronger key.")
    sig = row["signature_algorithm"].lower()
    if "sha1" in sig.replace("-", "") or "md5" in sig:
        add("Critical", f"Weak signature algorithm ({row['signature_algorithm']}).",
            "Reissue the certificate with a SHA-256 or stronger signature.")

    if not row["owner"]:
        add("High", "No owner recorded.",
            "Assign a named owner (a person or team) who is responsible for renewing it and fixing outages.")

    if public:
        if row["renewal"] == "Manual":
            add("High", "Public certificate renewed by hand.",
                "Automate issuance and deployment (for example with the ACME protocol or your CA's or cloud provider's "
                "automation). Manual renewal will not keep pace with 100-day and 47-day certificates.")
        elif row["renewal"] == "Unknown":
            add("Medium", "Renewal method unknown.", "Find out how this certificate is renewed and record it; then automate it.")
        if nb is not None and na is not None:
            valid = (na - nb).days
            limit = cab_max_days(nb)
            if valid > limit:
                add("Low", f"Validity of {valid} days is longer than the {limit}-day public maximum for its issue date.",
                    "Check the recorded dates. Publicly trusted CAs cannot issue this, so the data may be wrong or the "
                    "certificate may not be publicly trusted.")
    else:
        if nb is not None and na is not None and (na - nb).days > 825:
            add("Low", f"Long-lived internal certificate ({(na - nb).days} days).",
                "Shorten internal certificate lifetimes and automate renewal through your internal CA.")

    if row["common_name"].startswith("*."):
        add("Low", "Wildcard certificate.",
            "List every system that uses this key. If one is compromised, all are; prefer separate certificates for critical systems.")
    return out


def analyze(df, today=None):
    """Return (inventory with status columns, findings DataFrame)."""
    today = today or date.today()
    inv = normalize(df)
    rows, flat = [], []
    for _, r in inv.iterrows():
        f = findings_for(r, today)
        worst = min((SEVERITY_ORDER[x["severity"]] for x in f), default=4)
        status = ["Critical", "High", "Medium", "Low", "OK"][worst]
        days_left = (r["not_after"] - today).days if r["not_after"] is not None and not pd.isna(r["not_after"]) else None
        rows.append({**r.to_dict(), "days_left": days_left, "status": status, "findings": len(f)})
        for x in f:
            flat.append({"certificate": r["name"], "common_name": r["common_name"], "environment": r["environment"],
                         "owner": r["owner"] or "(none)", **x})
    inventory = pd.DataFrame(rows, columns=COLUMNS + ["days_left", "status", "findings"])
    inventory["days_left"] = pd.to_numeric(inventory["days_left"], errors="coerce")
    findings = pd.DataFrame(flat, columns=["certificate", "common_name", "environment", "owner", "severity", "issue", "fix"])
    if not findings.empty:
        findings = findings.sort_values("severity", key=lambda s: s.map(SEVERITY_ORDER), kind="stable").reset_index(drop=True)
    return inventory, findings


def summary(inventory, findings, today=None, minutes_per_manual=45):
    today = today or date.today()
    n = len(inventory)
    public = inventory[inventory["environment"] == "Public"] if n else inventory
    manual_public = int((public["renewal"] != "Automated").sum()) if n else 0
    sev = findings["severity"].value_counts().to_dict() if not findings.empty else {}
    # health: share of certificates with no Critical or High finding
    healthy = int(inventory["status"].isin(["OK", "Low", "Medium"]).sum()) if n else 0
    health = round(100 * healthy / n) if n else 0
    ready = int(((public["renewal"] == "Automated") & (public["owner"] != "")).sum()) if n else 0
    readiness = round(100 * ready / len(public)) if n and len(public) else 100
    workload = []
    for _, days, label in PHASES:
        per_year = 365 / days
        workload.append({"phase": label, "max_days": days, "renewals_per_cert": round(per_year, 1),
                         "manual_renewals": round(manual_public * per_year),
                         "hours": round(manual_public * per_year * minutes_per_manual / 60, 1)})
    nxt = next_phase(today)
    return {
        "total": n, "public": int(len(public)), "internal": n - int(len(public)),
        "expired": int((inventory["days_left"] < 0).sum()) if n else 0,
        "exp30": int(((inventory["days_left"] >= 0) & (inventory["days_left"] <= 30)).sum()) if n else 0,
        "no_owner": int((inventory["owner"] == "").sum()) if n else 0,
        "manual_public": manual_public,
        "weak_crypto": int(findings["issue"].str.startswith("Weak").sum()) if not findings.empty else 0,
        "severity": {s: int(sev.get(s, 0)) for s in SEVERITY_ORDER},
        "health": health, "readiness": readiness, "workload": workload,
        "phase": current_phase(today), "next_phase": nxt,
        "days_to_next": (nxt[0] - today).days if nxt else None,
    }


def template_csv():
    sample = pd.DataFrame([{
        "name": "Customer portal", "common_name": "portal.example.com", "environment": "Public", "owner": "Web team",
        "issuer": "Let's Encrypt", "not_before": "2026-10-01", "not_after": "2027-04-18", "key_type": "ECDSA",
        "key_size": 256, "signature_algorithm": "sha256WithRSAEncryption", "renewal": "Automated", "systems": "Load balancer",
    }])
    buf = io.StringIO()
    sample.to_csv(buf, index=False)
    return buf.getvalue()


def example_inventory(today=None):
    """A fictional company's certificates, with dates relative to today so the demo always shows live issues."""
    t = today or date.today()
    d = lambda n: t + timedelta(days=n)  # noqa: E731
    rows = [
        ("Main website", "www.northwind-demo.com", "Public", "Web team", "DigiCert", d(-120), d(79), "RSA", 2048, "sha256WithRSAEncryption", "Manual", "CDN, web servers"),
        ("Customer portal", "portal.northwind-demo.com", "Public", "Web team", "Let's Encrypt", d(-40), d(50), "ECDSA", 256, "ecdsa-with-SHA256", "Automated", "Load balancer"),
        ("Webmail", "mail.northwind-demo.com", "Public", "", "Sectigo", d(-180), d(18), "RSA", 2048, "sha256WithRSAEncryption", "Manual", "Mail gateway"),
        ("VPN gateway", "vpn.northwind-demo.com", "Public", "Network team", "GoDaddy", d(-190), d(6), "RSA", 2048, "sha256WithRSAEncryption", "Unknown", "Firewall"),
        ("Wildcard", "*.northwind-demo.com", "Public", "IT operations", "DigiCert", d(-90), d(105), "RSA", 2048, "sha256WithRSAEncryption", "Manual", "12 servers"),
        ("Supplier API", "api.northwind-demo.com", "Public", "Integration team", "Let's Encrypt", d(-30), d(60), "ECDSA", 256, "ecdsa-with-SHA256", "Automated", "API gateway"),
        ("Old intranet", "intranet.northwind.local", "Internal", "", "Northwind Internal CA", d(-1500), d(-12), "RSA", 1024, "sha1WithRSAEncryption", "Manual", "Legacy web server"),
        ("ERP server", "erp.northwind.local", "Internal", "ERP team", "Northwind Internal CA", d(-700), d(1100), "RSA", 2048, "sha256WithRSAEncryption", "Manual", "ERP"),
        ("Plant historian", "historian.northwind.local", "Internal", "Plant engineering", "Northwind Internal CA", d(-200), d(165), "RSA", 2048, "sha256WithRSAEncryption", "Automated", "OT DMZ"),
        ("Payroll SaaS SSO", "sso.northwind-demo.com", "Public", "Identity team", "DigiCert", d(-60), d(139), "RSA", 3072, "sha256WithRSAEncryption", "Automated", "Identity provider"),
    ]
    return pd.DataFrame(rows, columns=COLUMNS)


def parse_pem(text):
    """Read certificate details from a pasted PEM block. Refuses anything containing a private key."""
    if "PRIVATE KEY" in text.upper():
        raise ValueError("This contains a private key. Never paste private keys anywhere. Paste only the certificate.")
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    from cryptography.x509.oid import NameOID

    try:
        cert = x509.load_pem_x509_certificate(text.strip().encode())
    except ValueError as exc:
        raise ValueError("That does not look like a PEM certificate. It should start with -----BEGIN CERTIFICATE-----.") from exc

    def name_of(n):
        attrs = n.get_attributes_for_oid(NameOID.COMMON_NAME) or n.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
        return attrs[0].value if attrs else n.rfc4514_string()

    key = cert.public_key()
    if isinstance(key, rsa.RSAPublicKey):
        kt, ks = "RSA", key.key_size
    elif isinstance(key, ec.EllipticCurvePublicKey):
        kt, ks = "ECDSA", key.curve.key_size
    else:
        kt, ks = type(key).__name__.replace("PublicKey", ""), None
    try:
        sig = cert.signature_algorithm_oid._name
    except AttributeError:
        sig = cert.signature_algorithm_oid.dotted_string
    nb = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before
    na = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after
    cn = name_of(cert.subject)
    return {"name": cn, "common_name": cn, "issuer": name_of(cert.issuer), "not_before": nb.date(), "not_after": na.date(),
            "key_type": kt, "key_size": ks, "signature_algorithm": sig}
