"""Certificate Lifecycle Readiness Auditor.

A free tool that audits an organization's TLS certificate inventory for expiry, weak cryptography,
missing ownership and manual renewal, and shows how ready it is for the CA/Browser Forum schedule
that shortens public certificate lifetimes to 200, 100 and finally 47 days.
Author: Edward Owusu, CISA. License: MIT.
"""

import io
from datetime import date
from html import escape

import altair as alt
import pandas as pd
import streamlit as st

from certs import (COLUMNS, ENVIRONMENTS, PHASES, RENEWAL, analyze, example_inventory, normalize, parse_pem,
                   summary, template_csv)
from report import build_pdf

VERSION = "0.1.0"
REPO = "https://github.com/Edward-Owusu/cert-lifecycle-auditor"
TODAY = date.today()

st.set_page_config(page_title="Certificate Lifecycle Readiness Auditor", page_icon="🔏", layout="wide")

st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Manrope:wght@400;600;700;800&family=JetBrains+Mono:wght@500;700&display=swap');
:root { --ink:#102A33; --teal:#0F766E; --mint:#ECF7F4; --line:#D6E4E0; --muted:#5F6E73; --card:#FFFFFF;
        --crit:#BE1E2D; --high:#D66414; --med:#B08C00; --low:#5A6E78; --ok:#1F8A5B; }
[data-testid="stAppViewContainer"] { background:
  radial-gradient(50rem 26rem at 100% -10%, rgba(15,118,110,.14), transparent 60%),
  radial-gradient(40rem 24rem at -10% 110%, rgba(15,118,110,.10), transparent 60%), #F5FAF8; }
header[data-testid="stHeader"] { background: transparent; }
#MainMenu, footer { display:none; }
.block-container { max-width: 1240px; padding-top: 2rem !important; }
html, body, p, li, label, button, .stMarkdown { font-family: 'Manrope', system-ui, sans-serif; color: var(--ink); }
h1, h2, h3 { font-family: 'Manrope', system-ui, sans-serif !important; color: var(--ink) !important; font-weight: 800 !important; }
[data-testid="stSidebar"] { background: #0F2B33; }
[data-testid="stSidebar"] * { color: #E6F2EF !important; }
[data-testid="stSidebar"] [data-testid="stFileUploaderDropzone"] { background: rgba(255,255,255,.06); border-color: rgba(255,255,255,.25); }
[data-testid="stSidebar"] .stButton > button, [data-testid="stSidebar"] .stDownloadButton > button {
  background: rgba(255,255,255,.08); border: 1px solid rgba(255,255,255,.25); }
[data-testid="stSidebar"] input { color: #102A33 !important; }
.cl-hero { background: var(--ink); color:#fff; border-radius: 18px; padding: 1.4rem 1.6rem; display:flex; gap: 1.5rem;
  align-items:center; justify-content:space-between; flex-wrap:wrap; margin-bottom: 1rem; position:relative; overflow:hidden; }
.cl-hero:after { content:""; position:absolute; right:-60px; top:-60px; width:240px; height:240px; border-radius:50%;
  border: 28px solid rgba(94,234,212,.12); }
.cl-hero h1 { color:#fff !important; font-size: 2rem; margin: 0 0 .3rem; line-height:1.15; }
.cl-hero p { color:#B9D6D1; margin:0; max-width: 46rem; line-height:1.5; }
.cl-kicker { font-family:'JetBrains Mono', monospace; color:#5EEAD4; font-size:.78rem; letter-spacing:.12em; text-transform:uppercase; }
.cl-count { text-align:center; background: rgba(255,255,255,.07); border:1px solid rgba(255,255,255,.15); border-radius: 14px; padding: .8rem 1.2rem; z-index:1; }
.cl-count b { font-family:'JetBrains Mono', monospace; font-size: 2.4rem; color:#5EEAD4; display:block; line-height:1.1; }
.cl-count span { font-size:.8rem; color:#B9D6D1; }
.cl-tiles { display:grid; grid-template-columns: repeat(6, 1fr); gap:.6rem; margin-bottom: 1rem; }
@media (max-width: 900px) { .cl-tiles { grid-template-columns: repeat(3, 1fr); } }
.cl-tile { background: var(--card); border:1px solid var(--line); border-radius: 14px; padding: .75rem .9rem; }
.cl-tile b { font-family:'JetBrains Mono', monospace; font-size: 1.8rem; display:block; line-height:1.1; }
.cl-tile span { color: var(--muted); font-size:.82rem; }
.cl-card { background: var(--card); border:1px solid var(--line); border-radius: 16px; padding: 1rem 1.2rem; margin-bottom: .9rem; }
.cl-ring { width:130px; height:130px; border-radius:50%; display:grid; place-items:center; margin:.2rem auto .4rem; }
.cl-ring > div { width:98px; height:98px; border-radius:50%; background:#fff; display:grid; place-items:center; }
.cl-ring b { font-family:'JetBrains Mono', monospace; font-size: 1.7rem; }
.cl-sev { display:inline-block; font-family:'JetBrains Mono', monospace; font-size:.7rem; font-weight:700; color:#fff; border-radius: 5px; padding:.1rem .45rem; }
.cl-f { display:flex; gap:.8rem; padding:.65rem 0; border-top: 1px solid var(--line); }
.cl-f:first-of-type { border-top:none; }
.cl-f .who { font-weight: 700; }
.cl-f .fix { color: var(--muted); font-size:.92rem; }
.cl-tl { display:flex; gap:0; margin: .4rem 0 .2rem; }
.cl-tl div { flex:1; padding:.55rem .6rem; border-top: 5px solid var(--line); font-size:.84rem; }
.cl-tl div.now { border-top-color: var(--teal); background: var(--mint); }
.cl-tl div b { font-family:'JetBrains Mono', monospace; font-size:1.05rem; display:block; }
.cl-foot { color: var(--muted); font-size:.8rem; text-align:center; margin-top: 2.2rem; line-height:1.6; }
.cl-foot a { color: var(--teal); }
.stTabs [data-baseweb="tab-list"] { gap:.3rem; }
.stTabs [data-baseweb="tab"] { font-weight:700; }
.stButton > button, .stDownloadButton > button { border-radius: 10px; font-weight: 700; }
button[kind="primary"], button[kind="primary"] p { color: #fff !important; }
[data-testid="stSidebar"] [data-testid="stFileUploaderDropzone"] button { background: rgba(255,255,255,.12) !important; border: 1px solid rgba(255,255,255,.3) !important; }
</style>
""", unsafe_allow_html=True)

SEV_COLORS = {"Critical": "#BE1E2D", "High": "#D66414", "Medium": "#B08C00", "Low": "#5A6E78", "OK": "#1F8A5B"}
ss = st.session_state
if "inv" not in ss:
    ss.inv = normalize(example_inventory(TODAY))
    ss.source = "example"


def set_inventory(df, source):
    ss.inv = normalize(df)
    ss.source = source
    ss.editor_version = ss.get("editor_version", 0) + 1


def ring(value, label, sub):
    c = "#1F8A5B" if value >= 80 else ("#B08C00" if value >= 50 else "#BE1E2D")
    return (f'<div class="cl-card" style="text-align:center"><div class="cl-ring" style="background:conic-gradient({c} '
            f'{value * 3.6}deg, #E3EEEB 0)"><div><b style="color:{c}">{value}%</b></div></div>'
            f'<div style="font-weight:800">{label}</div><div style="color:#5F6E73;font-size:.85rem">{sub}</div></div>')


# ---------- sidebar: data source ----------
with st.sidebar:
    st.markdown("## 🔏 Your inventory")
    st.text_input("Organization name (optional, for the report)", key="org")
    up = st.file_uploader("Upload a certificate inventory (CSV or Excel)", type=["csv", "xlsx"])
    if up is not None and ss.get("last_upload") != (up.name, up.size):
        try:
            df = pd.read_csv(up) if up.name.lower().endswith(".csv") else pd.read_excel(up)
            set_inventory(df, f"upload: {up.name}")
            ss.last_upload = (up.name, up.size)
        except Exception as exc:  # noqa: BLE001 - show any parsing problem to the user
            st.error(f"Could not read that file: {exc}")
    st.download_button("Download the CSV template", template_csv(), file_name="certificate-inventory-template.csv",
                       mime="text/csv", width="stretch")
    if st.button("Load the example data", width="stretch"):
        set_inventory(example_inventory(TODAY), "example")
        st.rerun()
    if st.button("Start empty", width="stretch"):
        set_inventory(pd.DataFrame(columns=COLUMNS), "empty")
        st.rerun()
    st.slider("Minutes to renew and deploy one certificate by hand", 10, 240, 45, 5, key="minutes",
              help="Used to estimate the yearly workload of manual renewals.")
    st.caption("Your data is processed in memory for this session only. It is never stored or sent anywhere. "
               "Only certificate details are needed: never upload or paste private keys.")

inventory, findings = analyze(ss.inv, TODAY)
s = summary(inventory, findings, TODAY, ss.get("minutes", 45))

# ---------- hero ----------
nxt = s["next_phase"]
count = (f'<div class="cl-count"><b>{s["days_to_next"]}</b><span>days until public certificates<br>are limited to '
         f'{nxt[1]} days ({nxt[0]:%d %b %Y})</span></div>') if nxt else ""
st.markdown(f'<div class="cl-hero"><div style="z-index:1"><div class="cl-kicker">Free · Private · CA/B Forum SC-081v3</div>'
            f'<h1>Certificate Lifecycle Readiness Auditor</h1>'
            f'<p>Find expired and expiring certificates, weak keys, missing owners and manual renewals, and see how ready '
            f'you are as public TLS certificate lifetimes shrink from 398 to 200, 100 and 47 days.</p></div>{count}</div>',
            unsafe_allow_html=True)
if ss.source == "example":
    st.info("You are looking at a fictional example company. Upload your own inventory in the sidebar, "
            "edit the Inventory tab, or add certificates one by one.")

tab_dash, tab_find, tab_inv, tab_add, tab_about = st.tabs(
    ["Dashboard", f"Findings ({len(findings)})", f"Inventory ({len(inventory)})", "Add a certificate", "About the 47-day change"])

# ---------- dashboard ----------
with tab_dash:
    if inventory.empty:
        st.markdown('<div class="cl-card">No certificates yet. Upload an inventory, add rows in the Inventory tab, '
                    'or paste a certificate in "Add a certificate".</div>', unsafe_allow_html=True)
    else:
        tiles = [("Certificates", s["total"], False), ("Expired", s["expired"], True), ("Expire within 30 days", s["exp30"], True),
                 ("No owner", s["no_owner"], True), ("Public, not automated", s["manual_public"], True),
                 ("Weak cryptography", s["weak_crypto"], True)]
        st.markdown('<div class="cl-tiles">' + "".join(
            f'<div class="cl-tile"><b style="color:{"#BE1E2D" if bad and v else "#102A33"}">{v}</b><span>{t}</span></div>'
            for t, v, bad in tiles) + "</div>", unsafe_allow_html=True)

        left, mid, right = st.columns([1, 1, 2.2])
        left.markdown(ring(s["health"], "Healthy certificates", "No critical or high findings"), unsafe_allow_html=True)
        mid.markdown(ring(s["readiness"], "Lifetime readiness", "Public certificates that are automated and owned"),
                     unsafe_allow_html=True)
        with right:
            st.markdown("**Expiries over the next 12 months**")
            exp = inventory[(inventory["days_left"].notna()) & (inventory["days_left"] <= 365)].copy()
            if exp.empty:
                st.caption("No certificates expire in the next 12 months.")
            else:
                exp["month"] = pd.to_datetime(exp["not_after"]).dt.to_period("M").dt.to_timestamp()
                exp.loc[exp["days_left"] < 0, "month"] = pd.Timestamp(TODAY.replace(day=1))
                chart = alt.Chart(exp).mark_bar(cornerRadiusTopLeft=4, cornerRadiusTopRight=4).encode(
                    x=alt.X("yearmonth(month):T", title=None, axis=alt.Axis(format="%b %Y", labelAngle=0)),
                    y=alt.Y("count():Q", title="Certificates", axis=alt.Axis(tickMinStep=1)),
                    color=alt.Color("environment:N", scale=alt.Scale(domain=ENVIRONMENTS, range=["#0F766E", "#9BC9C1"]),
                                    legend=alt.Legend(orient="top", title=None)),
                    tooltip=["name", "common_name", "not_after", "days_left", "owner"],
                ).properties(height=230)
                st.altair_chart(chart, width="stretch")

        st.markdown("#### The shrinking lifetime timeline")
        cur = s["phase"][1]
        st.markdown('<div class="cl-tl">' + "".join(
            f'<div class="{"now" if d == cur else ""}"><b>{d} days</b>{"Before 15 Mar 2026" if i == 0 else "From " + f"{start:%d %b %Y}"}'
            f'{"<br><span style=color:#0F766E>In force now</span>" if d == cur else ""}</div>'
            for i, (start, d, _) in enumerate(PHASES)) + "</div>", unsafe_allow_html=True)

        wl = pd.DataFrame(s["workload"])
        c1, c2 = st.columns([1.2, 1])
        with c1:
            st.markdown(f"**Yearly manual renewal workload** for {s['manual_public']} public certificate"
                        f"{'s' if s['manual_public'] != 1 else ''} not renewed automatically")
            wchart = alt.Chart(wl).mark_bar(color="#0F766E", cornerRadiusTopLeft=4, cornerRadiusTopRight=4).encode(
                x=alt.X("max_days:O", title="Maximum public certificate validity (days)", sort="descending",
                        axis=alt.Axis(labelAngle=0)),
                y=alt.Y("hours:Q", title="Hours per year"),
                tooltip=["phase", "manual_renewals", "hours"]).properties(height=220)
            st.altair_chart(wchart, width="stretch")
        with c2:
            st.markdown("**Most urgent findings**")
            top = findings.head(5)
            if top.empty:
                st.caption("No findings.")
            else:
                st.markdown('<div class="cl-card">' + "".join(
                    f'<div class="cl-f"><div><span class="cl-sev" style="background:{SEV_COLORS[f.severity]}">{f.severity.upper()}</span></div>'
                    f'<div><div class="who">{escape(f.certificate)}</div>{escape(f.issue)}</div></div>'
                    for f in top.itertuples()) + "</div>", unsafe_allow_html=True)

        rep = build_pdf(ss.get("org", ""), s, findings, inventory, VERSION, REPO, TODAY)
        d1, d2 = st.columns(2)
        d1.download_button("Download the audit report (PDF)", rep, file_name="certificate-readiness-report.pdf",
                           mime="application/pdf", type="primary", width="stretch")
        buf = io.StringIO()
        findings.to_csv(buf, index=False)
        d2.download_button("Download findings (CSV)", buf.getvalue(), file_name="certificate-findings.csv",
                           mime="text/csv", width="stretch")

# ---------- findings ----------
with tab_find:
    if findings.empty:
        st.success("No findings. Keep the inventory current and review it monthly.")
    else:
        f1, f2 = st.columns([2, 1])
        sev = f1.multiselect("Severity", ["Critical", "High", "Medium", "Low"], default=["Critical", "High", "Medium", "Low"])
        env = f2.multiselect("Environment", ENVIRONMENTS, default=ENVIRONMENTS)
        view = findings[findings["severity"].isin(sev) & findings["environment"].isin(env)]
        st.markdown('<div class="cl-card">' + "".join(
            f'<div class="cl-f"><div style="min-width:78px"><span class="cl-sev" style="background:{SEV_COLORS[f.severity]}">'
            f'{f.severity.upper()}</span></div><div><div class="who">{escape(f.certificate)} '
            f'<span style="color:#5F6E73;font-weight:400">· {escape(f.common_name)} · {f.environment} · owner: {escape(f.owner)}</span></div>'
            f'{escape(f.issue)}<div class="fix">Fix: {escape(f.fix)}</div></div></div>'
            for f in view.itertuples()) + "</div>", unsafe_allow_html=True)

# ---------- inventory editor ----------
with tab_inv:
    st.markdown("Edit cells directly, add rows at the bottom, or delete rows. Changes update the dashboard immediately.")
    edited = st.data_editor(
        ss.inv, num_rows="dynamic", width="stretch", hide_index=True, key=f"editor_{ss.get('editor_version', 0)}",
        column_config={
            "name": st.column_config.TextColumn("Name", required=True),
            "common_name": st.column_config.TextColumn("Common name / domain"),
            "environment": st.column_config.SelectboxColumn("Environment", options=ENVIRONMENTS, required=True),
            "owner": st.column_config.TextColumn("Owner"),
            "issuer": st.column_config.TextColumn("Issuer"),
            "not_before": st.column_config.DateColumn("Issued"),
            "not_after": st.column_config.DateColumn("Expires"),
            "key_type": st.column_config.SelectboxColumn("Key type", options=["RSA", "ECDSA", "Ed25519"]),
            "key_size": st.column_config.NumberColumn("Key size", step=1),
            "signature_algorithm": st.column_config.TextColumn("Signature"),
            "renewal": st.column_config.SelectboxColumn("Renewal", options=RENEWAL, required=True),
            "systems": st.column_config.TextColumn("Used on"),
        })
    if not normalize(edited).equals(ss.inv):
        ss.inv = normalize(edited)
        ss.source = "edited" if ss.source != "example" else "example (edited)"
        st.rerun()

# ---------- add from PEM ----------
with tab_add:
    st.markdown("Paste a certificate (the public part only, starting with `-----BEGIN CERTIFICATE-----`). Its details are "
                "read in memory and added to the inventory. **Never paste a private key.**")
    pem = st.text_area("Certificate (PEM)", height=180, placeholder="-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----")
    a1, a2, a3 = st.columns(3)
    env_new = a1.selectbox("Environment", ENVIRONMENTS)
    owner_new = a2.text_input("Owner")
    renew_new = a3.selectbox("Renewal", RENEWAL, index=2)
    if st.button("Read and add certificate", type="primary"):
        try:
            info = parse_pem(pem)
            row = {**{c: None for c in COLUMNS}, **info, "environment": env_new, "owner": owner_new, "renewal": renew_new}
            base = ss.inv if ss.source not in ("example",) else ss.inv
            set_inventory(pd.concat([base, pd.DataFrame([row])], ignore_index=True), "edited")
            st.success(f"Added {info['common_name']} (expires {info['not_after']:%d %b %Y}).")
            st.rerun()
        except ValueError as exc:
            st.error(str(exc))
    st.caption("Tip: in most browsers you can export a website's certificate by clicking the padlock in the address bar, "
               "then viewing and exporting the certificate as PEM (Base64).")

# ---------- about ----------
with tab_about:
    st.markdown("""
### Why certificate lifetimes are shrinking

In April 2025 the CA/Browser Forum, the body of certificate authorities and browser makers that sets the rules for publicly
trusted TLS certificates, approved **Ballot SC-081v3**. It reduces the maximum validity of public TLS certificates in stages:

| From | Maximum validity | Renewals per certificate per year |
|---|---|---|
| Before 15 March 2026 | 398 days | about 1 |
| 15 March 2026 | 200 days | about 2 |
| 15 March 2027 | 100 days | about 4 |
| 15 March 2029 | 47 days | about 8 |

Shorter lifetimes limit how long a stolen or wrongly issued certificate can be misused. The cost is operational: renewals that
used to happen once a year will happen every few weeks. Organizations that renew by hand, or do not know who owns each
certificate, will see more **expired-certificate outages**, which take down websites, VPNs, email and APIs.

### What auditors should look for

1. **A complete inventory** of certificates, including ones on load balancers, appliances and cloud services.
2. **A named owner** for every certificate.
3. **Automated renewal and deployment** for public certificates (for example with the ACME protocol).
4. **Expiry monitoring** with alerts that reach the owner well before expiry.
5. **Strong cryptography**: at least RSA 2048-bit or ECDSA P-256 keys, and SHA-256 or stronger signatures.

Internal certificates issued by a private CA are not bound by these limits, but the same ownership and monitoring controls apply.

**Further reading:** [CA/Browser Forum Ballot SC-081v3](https://cabforum.org/2025/04/11/ballot-sc081v3-introduce-schedule-of-reducing-validity-and-data-reuse-periods/) ·
[NIST SP 1800-16, Securing Web Transactions: TLS Server Certificate Management](https://doi.org/10.6028/NIST.SP.1800-16)
""")

st.markdown(f'<div class="cl-foot">Certificate Lifecycle Readiness Auditor v{VERSION} · Built by Edward Owusu, CISA · '
            f'<a href="{REPO}" target="_blank">Open source (MIT)</a><br>Data is processed in memory for this session only and is '
            'never stored. This tool reviews the inventory you provide; it is not a full audit.</div>', unsafe_allow_html=True)
