import os, sys
from datetime import date, timedelta
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT); os.chdir(ROOT)
import pandas as pd
from streamlit.testing.v1 import AppTest
from certs import analyze, cab_max_days, example_inventory, normalize, parse_pem, summary, template_csv
from report import build_pdf

T = date(2026, 12, 27)
# --- CA/B schedule
assert [cab_max_days(d) for d in (date(2026, 3, 14), date(2026, 3, 15), date(2027, 3, 15), date(2029, 3, 15))] == [398, 200, 100, 47]
# --- rules on single certificates
def one(**kw):
    base = dict(name="x", common_name="x.com", environment="Public", owner="Team", issuer="CA", not_before=T - timedelta(days=10),
                not_after=T + timedelta(days=150), key_type="ECDSA", key_size=256, signature_algorithm="ecdsa-with-SHA256",
                renewal="Automated", systems="")
    base.update(kw)
    inv, f = analyze(pd.DataFrame([base]), T)
    return inv.iloc[0]["status"], list(f["issue"])
assert one() == ("OK", [])
assert one(not_after=T - timedelta(days=3))[0] == "Critical"
assert one(not_after=T + timedelta(days=20))[0] == "High"
assert one(not_after=T + timedelta(days=45))[0] == "Medium"
assert one(key_type="RSA", key_size=1024)[0] == "Critical"
assert one(signature_algorithm="sha1WithRSAEncryption")[0] == "Critical"
assert one(owner="")[0] == "High"
assert one(renewal="Manual")[0] == "High" and one(renewal="Unknown")[0] == "Medium"
assert one(environment="Internal", renewal="Manual")[0] == "OK"        # manual internal is not flagged
assert one(not_before=T - timedelta(days=10), not_after=T + timedelta(days=300))[1][-1].startswith("Validity of 310")
assert one(common_name="*.x.com")[1] == ["Wildcard certificate."]
# --- uploads with other column names are normalized
up = pd.DataFrame([{"Name": "a", "CN": "a.com", "Expires": "2027-01-05", "Issued": "2026-10-01", "Renewal Method": "manual", "Type": "public"}])
n = normalize(up)
assert n.loc[0, "not_after"] == date(2027, 1, 5) and n.loc[0, "renewal"] == "Manual" and n.loc[0, "environment"] == "Public"
assert normalize(pd.read_csv(__import__("io").StringIO(template_csv()))).loc[0, "common_name"] == "portal.example.com"
# --- example summary
inv, f = analyze(example_inventory(T), T)
s = summary(inv, f, T, 60)
assert s["total"] == 10 and s["expired"] == 1 and s["exp30"] == 2 and s["no_owner"] == 2 and s["manual_public"] == 4
assert s["next_phase"][1] == 100 and s["days_to_next"] == 78
assert s["workload"][-1]["manual_renewals"] == round(4 * 365 / 47)
assert build_pdf("Test", s, f, inv, "0.1.0", "repo", T)[:4] == b"%PDF"
# --- PEM parsing, and private keys refused
info = parse_pem(open("tests/sample.pem").read())
assert info["common_name"] == "test.example.com" and info["key_type"] == "ECDSA" and info["key_size"] == 256
try:
    parse_pem("-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----"); raise SystemExit("private key accepted")
except ValueError as e:
    assert "private key" in str(e)
# rows with missing data do not crash
inv2, f2 = analyze(pd.DataFrame([{"name": "bare"}]), T)
assert "Expiry date is missing." in list(f2["issue"]) and summary(inv2, f2, T)["expired"] == 0
print("logic ok")

# --- app
at = AppTest.from_file(os.path.join(ROOT, "app.py"), default_timeout=60).run()
assert not at.exception, at.exception
assert "fictional example" in at.info[0].value
[b for b in at.button if b.label == "Start empty"][0].click().run()
assert not at.exception and "No certificates yet" in "".join(m.value for m in at.markdown)
at.text_area[0].set_value(open("tests/sample.pem").read()).run()
[b for b in at.button if b.label == "Read and add certificate"][0].click().run()
assert not at.exception, at.exception
assert len(at.session_state.inv) == 1 and at.session_state.inv.loc[0, "common_name"] == "test.example.com"
at.text_area[0].set_value("-----BEGIN RSA PRIVATE KEY-----").run()
[b for b in at.button if b.label == "Read and add certificate"][0].click().run()
assert "private key" in at.error[0].value and len(at.session_state.inv) == 1
[b for b in at.button if b.label == "Load the example data"][0].click().run()
assert not at.exception and len(at.session_state.inv) == 10
print("ALL TESTS PASSED")
