"""Builds the downloadable PDF audit report for the Certificate Lifecycle Readiness Auditor."""

from datetime import date

from fpdf import FPDF

INK = (16, 42, 51)
TEAL = (15, 118, 110)
MINT = (236, 247, 244)
MUTED = (95, 110, 115)
LINE = (214, 228, 224)
SEV = {"Critical": (190, 30, 45), "High": (214, 100, 20), "Medium": (176, 140, 0), "Low": (90, 110, 120)}


def _safe(text):
    """Core PDF fonts support Latin-1 only."""
    return (str(text).replace("\u2013", "-").replace("\u2014", "-").replace("\u2019", "'").replace("\u2018", "'")
            .replace("\u201c", '"').replace("\u201d", '"').replace("\u2192", "->").replace("\u00a0", " ")
            .encode("latin-1", "replace").decode("latin-1"))


class _PDF(FPDF):
    def __init__(self, version, repo):
        super().__init__(format="Letter")
        self.version, self.repo = version, repo
        self.set_margins(16, 16, 16)
        self.set_auto_page_break(True, 18)

    def footer(self):
        self.set_y(-13)
        self.set_font("Helvetica", "", 7.5)
        self.set_text_color(*MUTED)
        self.cell(0, 4, _safe(f"Certificate Lifecycle Readiness Auditor v{self.version} - Edward Owusu, CISA - {self.repo}"))
        self.cell(0, 4, f"Page {self.page_no()}", align="R")

    def h2(self, text):
        if self.get_y() > self.h - 45:
            self.add_page()
        self.ln(3)
        self.set_font("Helvetica", "B", 13)
        self.set_text_color(*TEAL)
        self.cell(0, 8, _safe(text), new_x="LMARGIN", new_y="NEXT")
        self.set_draw_color(*LINE)
        self.line(16, self.get_y(), 16 + self.epw, self.get_y())
        self.ln(2)


def build_pdf(org, s, findings, inventory, version, repo, today=None):
    today = today or date.today()
    pdf = _PDF(version, repo)
    pdf.add_page()
    w = pdf.epw

    pdf.set_fill_color(*INK)
    pdf.rect(0, 0, pdf.w, 32, "F")
    pdf.set_fill_color(*TEAL)
    pdf.rect(0, 32, pdf.w, 2, "F")
    pdf.set_xy(16, 8)
    pdf.set_text_color(255, 255, 255)
    pdf.set_font("Helvetica", "B", 18)
    pdf.cell(0, 9, "Certificate Lifecycle Readiness Report")
    pdf.set_xy(16, 19)
    pdf.set_font("Helvetica", "", 10)
    pdf.cell(0, 6, _safe(f"{org or 'Certificate inventory'}  |  {today:%B %d, %Y}"))

    # KPI tiles
    pdf.set_y(42)
    tiles = [("Certificates", s["total"]), ("Expired", s["expired"]), ("Expire in 30 days", s["exp30"]),
             ("No owner", s["no_owner"]), ("Public, not automated", s["manual_public"]), ("Weak crypto", s["weak_crypto"])]
    tw = (w - 5 * 3) / 6
    for i, (label, val) in enumerate(tiles):
        x = 16 + i * (tw + 3)
        pdf.set_fill_color(*MINT)
        pdf.set_draw_color(*LINE)
        pdf.rect(x, 42, tw, 20, "DF")
        pdf.set_xy(x, 44)
        pdf.set_font("Helvetica", "B", 16)
        bad = val > 0 and label != "Certificates"
        pdf.set_text_color(*(SEV["Critical"] if bad else INK))
        pdf.cell(tw, 8, str(val), align="C")
        pdf.set_xy(x, 53)
        pdf.set_font("Helvetica", "", 7.5)
        pdf.set_text_color(*MUTED)
        pdf.cell(tw, 5, _safe(label), align="C")
    pdf.set_y(67)

    pdf.set_font("Helvetica", "", 10)
    pdf.set_text_color(*INK)
    nxt = s["next_phase"]
    lines = [
        f"Healthy certificates (no critical or high findings): {s['health']}%.",
        f"Readiness for shorter public certificate lifetimes (public certificates that are both automated and owned): {s['readiness']}%.",
        f"Current CA/Browser Forum maximum for new public certificates: {s['phase'][1]} days."
        + (f" It drops to {nxt[1]} days on {nxt[0]:%d %B %Y}, in {s['days_to_next']} days." if nxt else ""),
    ]
    for ln in lines:
        pdf.multi_cell(w, 5.4, _safe(ln), align="L", new_x="LMARGIN", new_y="NEXT")

    # workload
    pdf.h2("Manual renewal workload as public lifetimes shrink")
    pdf.set_font("Helvetica", "", 9.5)
    pdf.set_text_color(*MUTED)
    pdf.multi_cell(w, 5, _safe(f"Based on {s['manual_public']} public certificate(s) that are not renewed automatically."),
                   new_x="LMARGIN", new_y="NEXT")
    pdf.ln(1)
    cols = [("Maximum validity", w - 128), ("Renewals per cert / year", 44), ("Manual renewals / year", 44), ("Hours / year", 40)]
    pdf.set_font("Helvetica", "B", 9)
    pdf.set_fill_color(*INK)
    pdf.set_text_color(255, 255, 255)
    for name, cw in cols:
        pdf.cell(cw, 7, name, border=0, fill=True)
    pdf.ln()
    pdf.set_font("Helvetica", "", 9.5)
    pdf.set_text_color(*INK)
    for i, r in enumerate(s["workload"]):
        pdf.set_fill_color(*(MINT if i % 2 else (255, 255, 255)))
        for (name, cw), v in zip(cols, [r["phase"], r["renewals_per_cert"], r["manual_renewals"], r["hours"]]):
            pdf.cell(cw, 6.5, _safe(v), fill=True)
        pdf.ln()

    # findings
    pdf.h2(f"Findings ({len(findings)})")
    if findings.empty:
        pdf.set_font("Helvetica", "", 10)
        pdf.cell(0, 6, "No findings. Keep the inventory current and review it monthly.", new_x="LMARGIN", new_y="NEXT")
    for _, f in findings.iterrows():
        if pdf.get_y() > pdf.h - 34:
            pdf.add_page()
        y = pdf.get_y()
        col = SEV[f["severity"]]
        pdf.set_fill_color(*col)
        pdf.rect(16, y + 0.5, 1.6, 12, "F")
        pdf.set_xy(20, y)
        pdf.set_font("Helvetica", "B", 8)
        pdf.set_text_color(*col)
        pdf.cell(18, 5, f["severity"].upper())
        pdf.set_text_color(*INK)
        pdf.set_font("Helvetica", "B", 9.5)
        pdf.cell(0, 5, _safe(f"{f['certificate']}  ({f['common_name']}, {f['environment']}, owner: {f['owner']})"),
                 new_x="LMARGIN", new_y="NEXT")
        pdf.set_x(20)
        pdf.set_font("Helvetica", "", 9.5)
        pdf.multi_cell(w - 4, 4.8, _safe(f["issue"]), align="L", new_x="LMARGIN", new_y="NEXT")
        pdf.set_x(20)
        pdf.set_text_color(*MUTED)
        pdf.multi_cell(w - 4, 4.8, _safe("Fix: " + f["fix"]), align="L", new_x="LMARGIN", new_y="NEXT")
        pdf.ln(2.5)

    # inventory
    pdf.add_page()
    pdf.h2("Certificate inventory")
    hdr = [("Certificate", 44), ("Env.", 16), ("Owner", 30), ("Expires", 22), ("Days", 13), ("Renewal", 20), ("Status", w - 145)]
    pdf.set_font("Helvetica", "B", 8.5)
    pdf.set_fill_color(*INK)
    pdf.set_text_color(255, 255, 255)
    for name, cw in hdr:
        pdf.cell(cw, 6.5, name, fill=True)
    pdf.ln()
    pdf.set_font("Helvetica", "", 8.5)
    for i, (_, r) in enumerate(inventory.iterrows()):
        if pdf.get_y() > pdf.h - 24:
            pdf.add_page()
        pdf.set_fill_color(*(MINT if i % 2 else (255, 255, 255)))
        vals = [r["name"][:28], r["environment"], (r["owner"] or "(none)")[:20],
                r["not_after"].isoformat() if r["not_after"] else "-",
                "-" if r["days_left"] is None or r["days_left"] != r["days_left"] else int(r["days_left"]),
                r["renewal"], r["status"]]
        for (name, cw), v in zip(hdr, vals):
            pdf.set_text_color(*(SEV.get(v, INK) if name == "Status" else INK))
            pdf.cell(cw, 6, _safe(v), fill=True)
        pdf.ln()

    pdf.ln(5)
    pdf.set_font("Helvetica", "I", 8.3)
    pdf.set_text_color(*MUTED)
    pdf.multi_cell(w, 4.4, _safe(
        "Validity limits follow CA/Browser Forum Ballot SC-081v3 (April 2025) for publicly trusted TLS certificates: 200 days "
        "from 15 March 2026, 100 days from 15 March 2027 and 47 days from 15 March 2029. Internal (private CA) certificates "
        "are not bound by these limits. Workload figures are estimates. This report is based only on the inventory provided "
        "and is not a substitute for a full audit; certificate data was processed in memory and not stored."))
    return bytes(pdf.output())
