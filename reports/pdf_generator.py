
"""Professional PDF investigation report for ThreatLens AI."""

from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle, KeepTogether
)


DISCLAIMER = (
    "ThreatLens AI is an educational URL-analysis tool. Predictions can be "
    "wrong. A legitimate prediction or low risk score does not guarantee safety. "
    "The tool analyses URL text and does not inspect webpage content, certificates "
    "or reputation unless an external provider result is available. "
    "The model can miss phishing and can flag real pages, especially login and "
    "bank pages, so compare it with the listed indicators. "
    "Verify important decisions through official channels."
)

NAVY = colors.HexColor("#0B1B3A")
BLUE = colors.HexColor("#1D4ED8")
LIGHT_BLUE = colors.HexColor("#E8EEFC")
DARK_GREY = colors.HexColor("#334155")


def from_earlier_model(inv, model_info):
    """The explanation saved with each result names the model that produced it."""
    return bool(inv.ml_label in ("phishing", "legitimate") and model_info
                and f"({model_info.get('selected_model')})" not in (inv.explanation or ""))


def build_pdf(inv, model_info=None):
    buf = BytesIO()

    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        leftMargin=15 * mm,
        rightMargin=15 * mm,
        topMargin=7 * mm,
        bottomMargin=15 * mm,
        title=f"ThreatLens AI Report #{inv.id}"
    )

    ss = getSampleStyleSheet()

    title_style = ParagraphStyle(
        "ReportTitle",
        parent=ss["Title"],
        textColor=NAVY,
        fontSize=17,
        leading=19,
        alignment=1,
        spaceAfter=2
    )

    subtitle_style = ParagraphStyle(
        "ReportSubtitle",
        parent=ss["Heading3"],
        textColor=DARK_GREY,
        fontSize=9,
        leading=10,
        spaceAfter=3
    )

    heading_style = ParagraphStyle(
        "SectionHeading",
        parent=ss["Heading2"],
        textColor=BLUE,
        fontSize=9.5,
        leading=10.5,
        spaceBefore=3,
        spaceAfter=1.5,
        keepWithNext=True
    )

    body_style = ParagraphStyle(
        "ReportBody",
        parent=ss["BodyText"],
        fontSize=7.7,
        leading=8.8,
        textColor=colors.HexColor("#202938"),
        spaceAfter=1
    )

    small_style = ParagraphStyle(
        "SmallText",
        parent=body_style,
        fontSize=7.2,
        leading=8,
        spaceAfter=1
    )

    label_style = ParagraphStyle(
        "TableLabel",
        parent=body_style,
        fontName="Helvetica-Bold"
    )

    def P(value, style=body_style):
        return Paragraph(escape(str(value)), style)

    prob = (
        f"{inv.ml_probability * 100:.1f}% phishing probability"
        if inv.ml_probability is not None else "n/a"
    )

    rows = [
        [P("Investigation ID", label_style), P(f"#{inv.id}")],
        [P("Investigated URL", label_style), P(inv.normalized_url)],
        [
            P("Date/time (UTC)", label_style),
            P(inv.created_at.strftime("%Y-%m-%d %H:%M:%S"))
        ],
        [
            P("ML prediction", label_style),
            P(f"Not counted: official website (model alone: {prob})" if inv.ml_label == "official"
              else f"{inv.ml_label.capitalize()} ({prob})")
        ],
        [P("Heuristic score", label_style), P(f"{inv.heuristic_score}/100")],
        [P("Overall risk score", label_style), P(f"{inv.risk_score}/100")],
        [P("Risk level", label_style), P(inv.risk_level)]
    ]

    table = Table(
        rows,
        colWidths=[42 * mm, 138 * mm]
    )

    table.setStyle(TableStyle([
        ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#B8C5D6")),
        ("BACKGROUND", (0, 0), (0, -1), LIGHT_BLUE),
        ("BACKGROUND", (1, 0), (1, -1), colors.white),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 2),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 2)
    ]))

    story = [
        Paragraph("ThreatLens AI", title_style),
        Paragraph("Phishing Investigation Report", subtitle_style),
        table,
        Spacer(1, 2),
        Paragraph("Suspicious indicators", heading_style)
    ]

    if inv.suspicious:
        for indicator in inv.suspicious:
            story.append(P(
                f"- {indicator.name} (+{indicator.severity}): "
                f"{indicator.description}"
            ))
    else:
        story.append(P("None triggered."))

    story.append(
        Paragraph("Safe-looking indicators", heading_style)
    )

    if inv.safe:
        for indicator in inv.safe:
            story.append(P(
                f"- {indicator.name}: {indicator.description}"
            ))
    else:
        story.append(P("None."))

    story.extend([
        Paragraph("Explanation", heading_style),
        P(inv.explanation),
        Paragraph("Recommended actions", heading_style)
    ])

    for recommendation in inv.recommendations:
        story.append(P(f"- {recommendation}"))

    story.append(
        Paragraph("Model limitations and disclaimer", heading_style)
    )

    disclaimer_content = []

    if model_info and from_earlier_model(inv, model_info):
        disclaimer_content.append(P(
            "This result came from an earlier model. Check the link again for an updated result.", small_style))
    elif model_info:
        model_text = f"Model: {model_info.get('selected_model', 'n/a')}."
        test = model_info.get("test")
        if test:
            model_text += (
                f" Independent test: {test['accuracy']:.1%} accuracy, {test['false_alarm_rate']:.1%} of safe links "
                f"wrongly flagged, {test['recall']:.1%} of phishing links caught."
            )

        if model_info.get("dataset_is_synthetic_demo"):
            model_text += (
                " Synthetic demo data: metrics do not represent "
                "real-world performance."
            )

        disclaimer_content.append(P(model_text, small_style))

    disclaimer_content.append(P(DISCLAIMER, small_style))

    # Keep the model information and disclaimer together.
    story.append(KeepTogether(disclaimer_content))

    def add_footer(canvas, document):
        canvas.saveState()

        page_width, _ = A4

        canvas.setStrokeColor(NAVY)
        canvas.setLineWidth(0.6)
        canvas.line(
            15 * mm,
            10 * mm,
            page_width - 15 * mm,
            10 * mm
        )

        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(DARK_GREY)

        canvas.drawString(
            15 * mm,
            6 * mm,
            "ThreatLens AI | Phishing Investigation Report"
        )

        canvas.drawRightString(
            page_width - 15 * mm,
            6 * mm,
            f"Page {document.page}"
        )

        canvas.restoreState()

    doc.build(
        story,
        onFirstPage=add_footer,
        onLaterPages=add_footer
    )

    buf.seek(0)
    return buf
