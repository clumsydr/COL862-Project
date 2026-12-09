#!/usr/bin/env python3
"""
Generate a clean, uncluttered, Keynote-grade PowerPoint presentation (.pptx)
synchronized with the final IEEE project report (PrivilegeRWA_Report.pdf) and
all real off-the-shelf & live-LLM benchmark results:
  - Stock Slither CLI (v0.11.6)
  - Semgrep CLI (v1.187.0 --config p/smart-contracts)
  - Syntactic Slither-Modifier Baseline
  - Live Zero-Shot Google Gemini (gemini-3.5-flash-lite) & Live Gemini PrivilegeRWA
  - Real Foundry (forge 1.10.1) + Real Halmos (0.3.3 --solver z3) + Live PyEVM
  - Z3 Theory-of-Arrays BMC (k <= 3, 19-guard Unsat Cores) + 4-Gate CEGIS Patching
  - Unmodified Official ERC-3643 v4.1.3 Production Suite (Part B, 9 contracts, 45 GT, O01-O05)

All detailed speaker scripts and tables are maintained in PrivilegeRWA_Presentation_Notes.md.
"""

import io
from pathlib import Path
import matplotlib.pyplot as plt
import numpy as np

from pptx import Presentation
from pptx.util import Inches, Pt
from pptx.dml.color import RGBColor
from pptx.enum.text import PP_ALIGN
from pptx.enum.shapes import MSO_SHAPE

# Modern Keynote Light High-Contrast Palette (Projector & Print Safe)
BG_DARK = RGBColor(248, 250, 252)       # Crisp Alabaster Canvas #F8FAFC
BG_CARD = RGBColor(255, 255, 255)       # Pure White Card #FFFFFF
BG_CARD_LIGHT = RGBColor(241, 245, 249) # Soft Slate Tint #F1F5F9
BORDER_SUBTLE = RGBColor(203, 213, 225) # Clean Hairline #CBD5E1

TEXT_WHITE = RGBColor(15, 23, 42)       # Deep Oxford Navy Ink #0F172A (Titles)
TEXT_LIGHT = RGBColor(30, 41, 59)       # Rich Charcoal Slate #1E293B (Body)
TEXT_MUTED = RGBColor(71, 85, 105)      # High-Contrast Secondary Slate #475569

ACCENT_CYAN = RGBColor(3, 105, 161)     # Deep Cobalt Blue #0369A1
ACCENT_INDIGO = RGBColor(67, 56, 202)   # Deep Royal Indigo #4338CA
ACCENT_GREEN = RGBColor(21, 128, 61)    # Deep Emerald Green #15803D
ACCENT_RED = RGBColor(185, 28, 28)      # Deep Crimson Red #B91C1C
ACCENT_AMBER = RGBColor(180, 83, 9)     # Rich Burnt Amber #B45309
ACCENT_PURPLE = RGBColor(109, 40, 217)  # Deep Royal Violet #6D28D9

# Matching Soft Pastel Tints for Badges & Highlight Pills
TINT_CYAN = RGBColor(224, 242, 254)     # #E0F2FE
TINT_INDIGO = RGBColor(224, 231, 255)   # #E0E7FF
TINT_GREEN = RGBColor(220, 252, 231)    # #DCFCE7
TINT_RED = RGBColor(254, 226, 226)      # #FEE2E2
TINT_AMBER = RGBColor(254, 243, 199)    # #FEF3C7
TINT_PURPLE = RGBColor(237, 233, 254)   # #EDE9FE

TABLE_HEADER_BG = RGBColor(15, 23, 42)  # Deep Navy Header #0F172A
TABLE_HEADER_FG = RGBColor(255, 255, 255)
STATUS_BADGE_BG = RGBColor(220, 252, 231)  # Soft Mint #DCFCE7
STATUS_BADGE_FG = RGBColor(22, 101, 52)    # Forest Green #166534

ACCENT_TINTS = {
    ACCENT_CYAN: TINT_CYAN,
    ACCENT_INDIGO: TINT_INDIGO,
    ACCENT_GREEN: TINT_GREEN,
    ACCENT_RED: TINT_RED,
    ACCENT_AMBER: TINT_AMBER,
    ACCENT_PURPLE: TINT_PURPLE,
}

TOTAL_SLIDES = 17


def set_bg(slide, color=BG_DARK):
    fill = slide.background.fill
    fill.solid()
    fill.fore_color.rgb = color


def add_header(slide, title, subtitle="", tag="PRIVILEGERWA"):
    bar = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0), Inches(0), Inches(13.333), Inches(0.08))
    bar.fill.solid()
    bar.fill.fore_color.rgb = ACCENT_CYAN
    bar.line.fill.background()

    pill = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(0.75), Inches(0.32), Inches(2.2), Inches(0.32))
    pill.adjustments[0] = 0.5
    pill.fill.solid()
    pill.fill.fore_color.rgb = TINT_CYAN
    pill.line.color.rgb = ACCENT_CYAN
    pill.line.width = Pt(1.2)
    ptf = pill.text_frame
    ptf.margin_left = ptf.margin_right = ptf.margin_top = ptf.margin_bottom = 0
    pp = ptf.paragraphs[0]
    pp.text = tag
    pp.alignment = PP_ALIGN.CENTER
    pp.font.size = Pt(9.5)
    pp.font.bold = True
    pp.font.color.rgb = ACCENT_CYAN
    pp.font.name = "Calibri"

    tb = slide.shapes.add_textbox(Inches(0.75), Inches(0.72), Inches(11.85), Inches(0.95))
    tf = tb.text_frame
    tf.word_wrap = True
    tf.margin_left = tf.margin_top = tf.margin_right = tf.margin_bottom = 0
    p = tf.paragraphs[0]
    p.text = title
    p.font.size = Pt(27)
    p.font.bold = True
    p.font.color.rgb = TEXT_WHITE
    p.font.name = "Calibri"

    if subtitle:
        p2 = tf.add_paragraph()
        p2.text = subtitle
        p2.font.size = Pt(14.5)
        p2.font.color.rgb = TEXT_MUTED
        p2.font.name = "Calibri"
        p2.space_before = Pt(3)


def add_footer(slide, num, total=TOTAL_SLIDES):
    line = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0.75), Inches(7.00), Inches(11.83), Inches(0.012))
    line.fill.solid()
    line.fill.fore_color.rgb = BORDER_SUBTLE
    line.line.fill.background()

    tb = slide.shapes.add_textbox(Inches(0.75), Inches(7.08), Inches(11.85), Inches(0.28))
    tf = tb.text_frame
    p = tf.paragraphs[0]
    p.text = f"PrivilegeRWA  •  Ankit Yadav (2018CS50401)  •  COL862 Project 2  |  {num} / {total}"
    p.font.size = Pt(10)
    p.font.color.rgb = TEXT_MUTED
    p.font.name = "Calibri"


def add_visual_card(
    slide, left, top, width, height, title, items,
    accent=ACCENT_CYAN, badge=None, title_size=17.5, body_size=13.5, badge_width=1.35
):
    card = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(left), Inches(top), Inches(width), Inches(height))
    card.adjustments[0] = 0.04
    card.fill.solid()
    card.fill.fore_color.rgb = BG_CARD
    card.line.color.rgb = accent
    card.line.width = Pt(1.6)

    strip = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(left + 0.22), Inches(top + 0.20), Inches(0.55), Inches(0.06))
    strip.fill.solid()
    strip.fill.fore_color.rgb = accent
    strip.line.fill.background()

    if badge:
        bshape = slide.shapes.add_shape(
            MSO_SHAPE.ROUNDED_RECTANGLE,
            Inches(left + width - badge_width - 0.18),
            Inches(top + 0.14),
            Inches(badge_width),
            Inches(0.30),
        )
        bshape.adjustments[0] = 0.5
        bshape.fill.solid()
        bshape.fill.fore_color.rgb = ACCENT_TINTS.get(accent, BG_CARD_LIGHT)
        bshape.line.color.rgb = accent
        bshape.line.width = Pt(1.0)
        btf = bshape.text_frame
        btf.margin_left = btf.margin_right = btf.margin_top = btf.margin_bottom = 0
        bp = btf.paragraphs[0]
        bp.text = badge
        bp.alignment = PP_ALIGN.CENTER
        bp.font.size = Pt(9)
        bp.font.bold = True
        bp.font.color.rgb = accent
        bp.font.name = "Calibri"

    tb = slide.shapes.add_textbox(Inches(left + 0.22), Inches(top + 0.36), Inches(width - 0.44), Inches(height - 0.46))
    tf = tb.text_frame
    tf.word_wrap = True
    tf.margin_left = tf.margin_top = tf.margin_right = tf.margin_bottom = 0

    p = tf.paragraphs[0]
    p.text = title
    p.font.size = Pt(title_size)
    p.font.bold = True
    p.font.color.rgb = TEXT_WHITE
    p.font.name = "Calibri"
    p.space_after = Pt(8)

    for item in items:
        ip = tf.add_paragraph()
        ip.text = f"•  {item}" if not item.startswith(("→", "▪", "+", "-")) else f"   {item}"
        ip.font.size = Pt(body_size)
        ip.font.color.rgb = TEXT_LIGHT
        ip.font.name = "Calibri"
        ip.space_after = Pt(5.5)

    return card


def add_stat_box(slide, left, top, width, height, big_value, label, sublabel, accent=ACCENT_GREEN, val_size=32):
    box = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(left), Inches(top), Inches(width), Inches(height))
    box.adjustments[0] = 0.05
    box.fill.solid()
    box.fill.fore_color.rgb = BG_CARD
    box.line.color.rgb = accent
    box.line.width = Pt(1.8)

    top_bar = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(left + 0.20), Inches(top + 0.14), Inches(0.65), Inches(0.06))
    top_bar.fill.solid()
    top_bar.fill.fore_color.rgb = accent
    top_bar.line.fill.background()

    tb = slide.shapes.add_textbox(Inches(left + 0.2), Inches(top + 0.26), Inches(width - 0.4), Inches(height - 0.34))
    tf = tb.text_frame
    tf.word_wrap = True
    tf.margin_left = tf.margin_top = tf.margin_right = tf.margin_bottom = 0

    p1 = tf.paragraphs[0]
    p1.text = big_value
    p1.font.size = Pt(val_size)
    p1.font.bold = True
    p1.font.color.rgb = accent
    p1.font.name = "Calibri"

    p2 = tf.add_paragraph()
    p2.text = label
    p2.font.size = Pt(13.5)
    p2.font.bold = True
    p2.font.color.rgb = TEXT_WHITE
    p2.font.name = "Calibri"
    p2.space_before = Pt(5)

    p3 = tf.add_paragraph()
    p3.text = sublabel
    p3.font.size = Pt(11)
    p3.font.color.rgb = TEXT_MUTED
    p3.font.name = "Calibri"
    p3.space_before = Pt(3)


def make_baseline_chart(save_preview: Path = None):
    """High-res 5-system grouped bar chart matching Table II & Fig. 3 of the IEEE report (Light Theme)."""
    fig, ax = plt.subplots(figsize=(6.8, 4.45), dpi=240)
    fig.patch.set_facecolor("#FFFFFF")
    fig.patch.set_edgecolor("#CBD5E1")
    fig.patch.set_linewidth(1.5)
    ax.set_facecolor("#FFFFFF")

    metrics = [
        "Access-Control\nTPR (↑)",
        "Control FPR /\nNoise Rate (↓)",
        "Formal Exploit\nProof Rate (↑)",
    ]
    ours = [100.0, 0.0, 100.0]
    gemini = [91.7, 33.3, 0.0]
    slither_mod = [83.3, 100.0, 0.0]
    slither_cli = [0.0, 100.0, 0.0]
    semgrep = [0.0, 100.0, 0.0]

    x = np.arange(len(metrics))
    w = 0.155

    bars_list = [
        ax.bar(x - 2 * w, ours, w, label="PrivilegeRWA (Ours)", color="#15803D"),
        ax.bar(x - 1 * w, gemini, w, label="Live Gemini-3.5-Flash-Lite", color="#4338CA"),
        ax.bar(x + 0 * w, slither_mod, w, label="Slither-Modifier (only*)", color="#D97706"),
        ax.bar(x + 1 * w, slither_cli, w, label="Stock Slither CLI (v0.11.6)", color="#DC2626"),
        ax.bar(x + 2 * w, semgrep, w, label="Semgrep CLI (p/smart-contracts)", color="#64748B"),
    ]

    ax.set_ylim(0, 130)
    ax.set_xticks(x)
    ax.set_xticklabels(metrics, color="#0F172A", fontsize=10, fontweight="bold")
    ax.tick_params(axis="y", colors="#475569", labelsize=9)
    ax.set_ylabel("Percentage (%)", color="#1E293B", fontsize=9.5, fontweight="bold")
    ax.grid(axis="y", linestyle="--", alpha=0.45, color="#CBD5E1")
    ax.set_axisbelow(True)
    for s in ["top", "right", "left"]:
        ax.spines[s].set_visible(False)
    ax.spines["bottom"].set_color("#94A3B8")

    for bars in bars_list:
        for bar in bars:
            h = bar.get_height()
            lbl = f"{h:.0f}" if h in (0.0, 100.0) else f"{h:.1f}"
            ax.annotate(
                lbl,
                xy=(bar.get_x() + bar.get_width() / 2, max(h, 1.5)),
                xytext=(0, 3),
                textcoords="offset points",
                ha="center",
                va="bottom",
                color="#0F172A",
                fontsize=7.5,
                fontweight="bold",
            )

    leg = ax.legend(
        loc="upper center",
        bbox_to_anchor=(0.5, 1.03),
        ncol=2,
        frameon=True,
        facecolor="#F8FAFC",
        edgecolor="#CBD5E1",
        fontsize=8.0,
    )
    for t in leg.get_texts():
        t.set_color("#0F172A")

    plt.tight_layout()
    if save_preview:
        plt.savefig(save_preview, format="png", facecolor=fig.get_facecolor(), edgecolor=fig.get_edgecolor())
    buf = io.BytesIO()
    plt.savefig(buf, format="png", facecolor=fig.get_facecolor(), edgecolor=fig.get_edgecolor())
    plt.close(fig)
    buf.seek(0)
    return buf


def make_ground_truth_chart(save_preview: Path = None):
    """Horizontal bar chart comparing Part A (26/26) & Part B Official ERC-3643 v4.1.3 (45/45) + FPs (Light Theme)."""
    fig, ax = plt.subplots(figsize=(6.0, 4.2), dpi=240)
    fig.patch.set_facecolor("#FFFFFF")
    fig.patch.set_edgecolor("#CBD5E1")
    fig.patch.set_linewidth(1.5)
    ax.set_facecolor("#FFFFFF")

    labels = [
        "Part A: TREXSuite\n(6 contracts)",
        "Part B: Official v4.1.3\n(9 contracts)",
        "Slither-Mod FPs\non Safe Official GT",
        "PrivilegeRWA FPs\non Safe Official GT",
    ]
    vals = [26, 45, 11, 0]
    colors = ["#0369A1", "#15803D", "#DC2626", "#15803D"]
    annots = ["26 / 26 (100%)", "45 / 45 (100%)", "11 False Positives", "0 False Positives"]

    y = np.arange(len(labels))[::-1]
    bars = ax.barh(y, vals, color=colors, height=0.52)
    ax.set_yticks(y)
    ax.set_yticklabels(labels, color="#0F172A", fontsize=9.5, fontweight="bold")
    ax.set_xlim(0, 66)
    ax.set_xlabel("Function Count", color="#1E293B", fontsize=9.5, fontweight="bold")
    fig.suptitle("Ground-Truth Recovery & False Positives (Part A & B)", color="#0F172A", fontsize=11, fontweight="bold", y=0.96)
    ax.tick_params(axis="x", colors="#475569", labelsize=9)
    ax.grid(axis="x", linestyle="--", alpha=0.45, color="#CBD5E1")
    ax.set_axisbelow(True)
    for s in ["top", "right"]:
        ax.spines[s].set_visible(False)
    for s in ["bottom", "left"]:
        ax.spines[s].set_color("#94A3B8")

    for bar, txt in zip(bars, annots):
        w = bar.get_width()
        ax.annotate(
            txt,
            xy=(w + 1.0, bar.get_y() + bar.get_height() / 2),
            va="center",
            ha="left",
            color="#0F172A",
            fontsize=9.2,
            fontweight="bold",
        )

    plt.tight_layout()
    if save_preview:
        plt.savefig(save_preview, format="png", facecolor=fig.get_facecolor(), edgecolor=fig.get_edgecolor())
    buf = io.BytesIO()
    plt.savefig(buf, format="png", facecolor=fig.get_facecolor(), edgecolor=fig.get_edgecolor())
    plt.close(fig)
    buf.seek(0)
    return buf


def make_llm_soundness_chart(save_preview: Path = None):
    """Side-by-side chart: Raw LLM vs. PrivilegeRWA LEMUR+SpecGen+Z3 (Light Theme)."""
    fig, ax = plt.subplots(figsize=(5.9, 4.1), dpi=240)
    fig.patch.set_facecolor("#FFFFFF")
    fig.patch.set_edgecolor("#CBD5E1")
    fig.patch.set_linewidth(1.5)
    ax.set_facecolor("#FFFFFF")

    groups = [
        "7-Fault Adversarial\nStress Test (45 funcs)",
        "Live Gemini-3.5-Flash-Lite\nCore Suite (15 funcs)",
    ]
    raw_valid = [84.4, 93.3]
    z3_cert = [100.0, 100.0]
    leakage = [0.0, 0.0]

    x = np.arange(len(groups))
    w = 0.24

    b1 = ax.bar(x - w, raw_valid, w, label="Raw Unverified LLM Validity", color="#D97706")
    b2 = ax.bar(x, z3_cert, w, label="PrivilegeRWA Z3-Certified", color="#15803D")
    b3 = ax.bar(x + w, leakage, w, label="Hallucination Leakage", color="#DC2626")

    ax.set_ylim(0, 124)
    ax.set_xticks(x)
    ax.set_xticklabels(groups, color="#0F172A", fontsize=9.5, fontweight="bold")
    ax.set_ylabel("Percentage (%)", color="#1E293B", fontsize=9.5, fontweight="bold")
    ax.set_title("Neuro-Symbolic Soundness & Completeness", color="#0F172A", fontsize=11, fontweight="bold", pad=10)
    ax.tick_params(axis="y", colors="#475569", labelsize=9)
    ax.grid(axis="y", linestyle="--", alpha=0.45, color="#CBD5E1")
    ax.set_axisbelow(True)
    for s in ["top", "right", "left"]:
        ax.spines[s].set_visible(False)
    ax.spines["bottom"].set_color("#94A3B8")

    for bars in (b1, b2, b3):
        for bar in bars:
            h = bar.get_height()
            ax.annotate(
                f"{h:.1f}%",
                xy=(bar.get_x() + bar.get_width() / 2, max(h, 1.5)),
                xytext=(0, 4),
                textcoords="offset points",
                ha="center",
                va="bottom",
                color="#0F172A",
                fontsize=8.5,
                fontweight="bold",
            )

    leg = ax.legend(loc="upper center", bbox_to_anchor=(0.5, 1.02), ncol=2, frameon=True, facecolor="#F8FAFC", edgecolor="#CBD5E1", fontsize=8)
    for t in leg.get_texts():
        t.set_color("#0F172A")

    plt.tight_layout()
    if save_preview:
        plt.savefig(save_preview, format="png", facecolor=fig.get_facecolor(), edgecolor=fig.get_edgecolor())
    buf = io.BytesIO()
    plt.savefig(buf, format="png", facecolor=fig.get_facecolor(), edgecolor=fig.get_edgecolor())
    plt.close(fig)
    buf.seek(0)
    return buf


def build_deck(output_path: Path, preview_dir: Path = None):
    prs = Presentation()
    prs.slide_width = Inches(13.333)
    prs.slide_height = Inches(7.5)
    blank = prs.slide_layouts[6]

    # =========================================================================
    # SLIDE 1: HERO TITLE SLIDE
    # =========================================================================
    s1 = prs.slides.add_slide(blank)
    set_bg(s1)

    bar = s1.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0), Inches(0), Inches(13.333), Inches(0.1))
    bar.fill.solid()
    bar.fill.fore_color.rgb = ACCENT_CYAN
    bar.line.fill.background()

    tb = s1.shapes.add_textbox(Inches(0.8), Inches(0.65), Inches(11.75), Inches(3.0))
    tf = tb.text_frame
    tf.word_wrap = True
    p0 = tf.paragraphs[0]
    p0.text = "COL862  •  PROJECT 2  •  DEPARTMENT OF COMPUTER SCIENCE AND ENGINEERING, IIT DELHI"
    p0.font.size = Pt(12.5)
    p0.font.bold = True
    p0.font.color.rgb = ACCENT_CYAN
    p0.font.name = "Calibri"

    p1 = tf.add_paragraph()
    p1.text = "PrivilegeRWA"
    p1.font.size = Pt(48)
    p1.font.bold = True
    p1.font.color.rgb = TEXT_WHITE
    p1.font.name = "Calibri"
    p1.space_before = Pt(4)

    p2 = tf.add_paragraph()
    p2.text = "Neuro-Symbolic Authorization Graph Analysis, Bounded Model Checking, and CEGIS Patch Verification for Regulated RWA Tokens"
    p2.font.size = Pt(19.5)
    p2.font.color.rgb = TEXT_LIGHT
    p2.font.name = "Calibri"
    p2.space_before = Pt(6)

    p3 = tf.add_paragraph()
    p3.text = "Ankit Yadav  (Entry No. 2018CS50401)   •   Benchmarked vs. Stock Slither CLI, Semgrep, Slither-Mod & Live Gemini"
    p3.font.size = Pt(13.5)
    p3.font.color.rgb = TEXT_MUTED
    p3.font.name = "Calibri"
    p3.space_before = Pt(10)

    stats = [
        ("26/26 & 45/45", "Role Recovery (100%)", "Part A (6 contracts) + Official v4.1.3 (9)", ACCENT_GREEN),
        ("100% / 0%", "TPR / FPR Across 20 Suites", "15 Part A + 5 Official vs. 4 Real Baselines", ACCENT_CYAN),
        ("12 / 12", "Foundry + Halmos + PyEVM", "Live concrete & Z3 symbolic exploit proofs", ACCENT_INDIGO),
        ("18 / 18", "4-Gate CEGIS Patches", "12 Part A + 6 Official (incl. upstream fix)", ACCENT_AMBER),
    ]
    for i, (val, lbl, sub, col) in enumerate(stats):
        add_stat_box(s1, 0.8 + i * 2.98, 4.35, 2.78, 2.15, val, lbl, sub, accent=col, val_size=28)

    add_footer(s1, 1)

    # =========================================================================
    # SLIDE 2: THE RWA SECURITY PARADOX (MOTIVATION)
    # =========================================================================
    s2 = prs.slides.add_slide(blank)
    set_bg(s2)
    add_header(
        s2,
        "Why Regulated RWA Tokens Break Existing Analyzers",
        "ERC-3643 (T-REX) legally mandates privileged seizure, freeze, and recovery controls",
        "01 • MOTIVATION",
    )

    add_visual_card(
        s2, 0.75, 1.85, 5.65, 4.85,
        "Standard DeFi (ERC-20) vs. Regulated RWA (ERC-3643)",
        [
            "ERC-20 DeFi: immutability of balances; any admin seizure = backdoor",
            "ERC-3643 RWA: SEC/MiCA/KYC laws require privileged entry points:",
            "→ forcedTransfer: court-ordered asset transfer",
            "→ recoveryAddress: lost investor wallet migration",
            "→ setAddressFrozen / freezePartialTokens: sanctions freeze",
            "→ setIdentityRegistry / setCompliance: governance upgrades",
        ],
        accent=ACCENT_CYAN, badge="RWA PARADIGM", title_size=18, body_size=14,
    )

    add_visual_card(
        s2, 6.9, 1.85, 5.65, 4.85,
        "Why Off-the-Shelf Tools & Standalone LLMs Fail",
        [
            "Stock Slither CLI & Semgrep: 0% access-control TPR amid 81–326 generic lint alerts per suite",
            "Syntactic Modifier Checkers: 100% FPR on inline require() / custom-error reverts & 11 FPs on official batch* wrappers",
            "Role Confusion & Domain Invariants: miss Agent-vs-Owner swaps (V05/O02) & missing ONCHAINID binding (V10 / official Token.sol)",
            "Standalone LLMs: Implementation-Bias Trap, stochastic misses, and 0% formal reachability proofs",
        ],
        accent=ACCENT_RED, badge="VERIFICATION GAP", title_size=18, body_size=14,
    )

    add_footer(s2, 2)

    # =========================================================================
    # SLIDE 3: ERC-3643 ARCHITECTURE & PRIVILEGE HIERARCHY
    # =========================================================================
    s3 = prs.slides.add_slide(blank)
    set_bg(s3)
    add_header(
        s3,
        "ERC-3643 Architecture & Separation-of-Duties Hierarchy",
        "6 Contracts (Part A) / 9 Production Upgradeable Contracts (Official v4.1.3) across Canonical Roles",
        "02 • DOMAIN MODEL",
    )

    roles = [
        ("1. Owner", "Root Governance", ["Appoints Agents (addAgent)", "Rebinds KYC & Compliance registries", "Upgrades proxies (useTREXVersion)", "Must NEVER be reachable by Agents"], ACCENT_PURPLE, "onlyOwner"),
        ("2. Agent", "Daily Operator", ["Executes forcedTransfer, mint, burn", "Freezes & recovers investor wallets", "Registers KYC identities", "Bounded by KYC & ONCHAINID checks"], ACCENT_CYAN, "onlyAgent"),
        ("3. System Roles", "Contract Services", ["bound_identity_registry writes storage", "bound_token calls compliance hooks", "deployer deploys via TREXGateway", "Isolated from public external calls"], ACCENT_GREEN, "Service Roles"),
        ("4. Public", "External Users", ["Standard transfer & approve", "Gated by IdentityRegistry.isVerified", "Gated by ModularCompliance caps", "Adversary Profile 1 in Threat Model"], ACCENT_AMBER, "Unprivileged"),
    ]
    for i, (title, sub, pts, col, bdg) in enumerate(roles):
        add_visual_card(s3, 0.75 + i * 3.0, 1.9, 2.82, 4.75, f"{title}\n({sub})", pts, accent=col, badge=bdg, title_size=16.5, body_size=13)

    add_footer(s3, 3)

    # =========================================================================
    # SLIDE 4: 6-MODULE NEURO-SYMBOLIC ARCHITECTURE
    # =========================================================================
    s4 = prs.slides.add_slide(blank)
    set_bg(s4)
    add_header(
        s4,
        "PrivilegeRWA: 6-Module Neuro-Symbolic Architecture",
        "Sound Specification Synthesis, Formal Exploit Validation, and 4-Gate CEGIS Repair",
        "03 • ARCHITECTURE",
    )

    stages = [
        ("1. Extractor", "extractor.py", ["Slither CFG dominance", "Transitive call guards", "Tarjan SCC ICFG", "Impl-blind projection"], ACCENT_CYAN),
        ("2. Reasoner", "neurosymbolic", ["AutoSpec bottom-up", "LEMUR calculus", "Z3 5-axiom verifier", "SpecGen P1 + P2"], ACCENT_PURPLE),
        ("3. Detector", "detector.py", ["Role diff & checks diff", "Privilege Graph BFS", "Multi-Tx chaining", "Tx1 → Tx2 → Tx3"], ACCENT_AMBER),
        ("4a. Validator", "validator.py", ["Z3 Arrays BMC (k≤3)", "19-guard Unsat Core", "Foundry + Halmos Z3", "Live PyEVM proofs"], ACCENT_RED),
        ("4b. CEGIS Fix", "patcher.py", ["AST span localization", "AlphaRepair <INFILL>", "ACFIX cost ranking", "4-Gate Oracle"], ACCENT_INDIGO),
        ("5. Dashboard", "dashboard.py", ["FastAPI + Mermaid", "Interactive graph", "Z3 & PyEVM receipts", ".md / .t.sol / .diff"], ACCENT_GREEN),
    ]

    for i, (stitle, sfile, spts, scol) in enumerate(stages):
        left = 0.45 + i * 2.11
        add_visual_card(s4, left, 1.95, 1.95, 4.75, stitle, spts, accent=scol, badge=sfile, title_size=15, body_size=11.5, badge_width=1.18)
        if i < 5:
            arr = s4.shapes.add_shape(MSO_SHAPE.RIGHT_ARROW, Inches(left + 1.97), Inches(4.2), Inches(0.12), Inches(0.24))
            arr.fill.solid()
            arr.fill.fore_color.rgb = TEXT_MUTED
            arr.line.fill.background()

    add_footer(s4, 4)

    # =========================================================================
    # SLIDE 5: MODULES 1 & 2 — EXTRACTION + SOUND NEURO-SYMBOLIC REASONING
    # =========================================================================
    s5 = prs.slides.add_slide(blank)
    set_bg(s5)
    add_header(
        s5,
        "Modules 1 & 2: Dominance-Aware Extraction & LEMUR/SpecGen/Z3",
        "Eliminating Modifier-Only False Positives and LLM Hallucination Leakage",
        "04 • EXTRACTION & AI",
    )

    add_visual_card(
        s5, 0.75, 1.85, 5.65, 4.85,
        "Module 1: Sound Slither Privilege Graph & ICFG",
        [
            "CFG-Dominance Inline Guards: parses require(...) and Solidity 0.8 if (...) revert CustomError(); rejects guards after state writes",
            "Transitive Internal-Call Auth: resolves Token.batch* → core fn, bindIdentityRegistry → addAgent, addAndUseTREXVersion → addTREXVersion",
            "Tarjan SCC Bottom-Up ICFG: partitions functions into 3 layers (L0 → L2) for AutoSpec compositional synthesis",
            "Implementation-Blind Projection: strips actual modifiers & guards before LLM prompting (defeats FM-Agent Implementation-Bias Trap)",
        ],
        accent=ACCENT_CYAN, badge="SLITHER CPG", title_size=17.5, body_size=13.5,
    )

    add_visual_card(
        s5, 6.9, 1.85, 5.65, 4.85,
        "Module 2: LEMUR Calculus + SpecGen + Z3 Verifier",
        [
            "Every LLM proposal is an untrusted candidate checked by Z3 against 5 formal axioms:",
            "→ Ax1 Schema/Vocab, Ax2 Z3 Policy Entailment, Ax3 Z3 Separation-of-Duties, Ax4 Regulatory Invariants, Ax5 NatSpec/Callee",
            "SpecGen Phase 1: Single-failure <Guidance> + Z3 witness for targeted LLM repair",
            "SpecGen Phase 2: 6 formal mutation operators ranked by heuristic score until Z3 certifies (0.0% hallucination leakage)",
        ],
        accent=ACCENT_PURPLE, badge="LEMUR + Z3", title_size=17.5, body_size=13.5,
    )

    add_footer(s5, 5)

    # =========================================================================
    # SLIDE 6: MODULES 3 & 4a — BFS PATH DETECTION & 3-TIER FORMAL VALIDATION
    # =========================================================================
    s6 = prs.slides.add_slide(blank)
    set_bg(s6)
    add_header(
        s6,
        "Modules 3 & 4a: Multi-Tx BFS & Three-Tier Formal Validation",
        "Proving Reachability via Z3 Theory-of-Arrays BMC, Foundry, Halmos Z3, and Live PyEVM",
        "05 • FORMAL VALIDATION",
    )

    add_visual_card(
        s6, 0.75, 1.85, 4.15, 4.85,
        "Privilege Graph BFS Detector",
        [
            "Computes role differential & missing regulatory checks against Z3-certified specs",
            "Runs bounded BFS (d ≤ 7 hops) over grants_role, mutates & cross-contract dependency edges",
            "→ Tx1: Escalate role or corrupt identity/compliance registry",
            "→ Tx2 / Tx3: Seize RWA tokens via forcedTransfer or recoveryAddress",
        ],
        accent=ACCENT_AMBER, badge="MODULE 3", title_size=17.5, body_size=13.5,
    )

    tiers = [
        ("Tier 1: Z3 Theory-of-Arrays BMC (k ≤ 3) + Unsat Cores",
         ["Models _agents, _balances, _identities, _frozen via SMT Select/Store arrays",
          "SAT discovers minimal attack depth k* ∈ {1,2,3}; UNSAT yields 19-guard Unsat Core"], ACCENT_CYAN),
        ("Tier 2: Real Foundry (forge 1.10.1) & Halmos (0.3.3 --solver z3)",
         ["Auto-synthesizes 15 .t.sol harnesses (test_Exploit_* & check_Reachability_*)",
          "Live runs: 12/12 Foundry PASS (446 ms) + 12/12 Halmos Z3 symbolic CEs (906 ms)"], ACCENT_PURPLE),
        ("Tier 3: Live In-Memory EVM (py-evm / eth-tester)",
         ["Deploys all 6 Part A or 9 official v4.1.3 contracts (+ real ONCHAINID contracts)",
          "Executes Tx1→Tx3, logs tx_hash, gas, balance diffs; 4/4 control probes reverted"], ACCENT_GREEN),
    ]
    for i, (ttitle, tpts, tcol) in enumerate(tiers):
        add_visual_card(s6, 5.15, 1.85 + i * 1.65, 7.42, 1.52, ttitle, tpts, accent=tcol, badge="TIER " + str(i + 1), title_size=15, body_size=12.5, badge_width=0.95)

    add_footer(s6, 6)

    # =========================================================================
    # SLIDE 7: MODULE 4b — 4-GATE CEGIS & ALPHAREPAIR AUTOMATED PATCHING
    # =========================================================================
    s7 = prs.slides.add_slide(blank)
    set_bg(s7)
    add_header(
        s7,
        "Module 4b: 4-Gate CEGIS & AlphaRepair Automated Patching",
        "Solving ∃y. ∀x. φ(P ⊕ y, x) with Minimal Patches Verified Against Regression",
        "06 • AUTOMATED REPAIR",
    )

    add_visual_card(
        s7, 0.75, 1.85, 5.65, 4.85,
        "Closed-Loop CEGIS Patch Synthesis",
        [
            "AutoCodeRover AST Localization: deduplicates inherited flaws (e.g., patching AgentRole.addAgent once fixes Token + IdentityRegistry)",
            "AlphaRepair <INFILL> + ACFIX Grammar Templates ranked by minimality cost C(y) = Lines + 0.25·TokenDelta + 0.5·Entropy",
            "4-Gate Soundness Oracle rejects every incomplete or over-restrictive fix:",
            "→ Gate 1: solc compilation (0.8.38 / 0.8.17)",
            "→ Gate 2: Slither 0 findings + Z3 Arrays BMC UNSAT (19-guard core)",
            "→ Gate 3: PyEVM Exploit Replay REVERTED",
            "→ Gate 4: 5/5 PyEVM Functional Regression Tests PASSED",
        ],
        accent=ACCENT_INDIGO, badge="CEGIS ORACLE", title_size=17.5, body_size=13,
    )

    add_visual_card(
        s7, 6.9, 1.85, 5.65, 2.30,
        "100% Verified Repair Rate Across All Suites",
        [
            "Part A Reference Benchmark: 12 / 12 (100%) repaired in 1 round (cost 2.04–7.30, 19-guard UNSAT core, 5/5 regression pass)",
            "Part B Official ERC-3643 v4.1.3: 5 / 5 official variants (O01–O05) + 1 real upstream Token.recoveryAddress flaw repaired (6/6, 5/5 reg.)",
        ],
        accent=ACCENT_GREEN, badge="18 / 18 VERIFIED", title_size=16.5, body_size=13, badge_width=1.45,
    )

    add_visual_card(
        s7, 6.9, 4.35, 5.65, 2.35,
        "Real Upstream ERC-3643 v4.1.3 Patch (Token.sol)",
        [
            "function recoveryAddress(_lostWallet, _newWallet, _investorOnchainID)",
            "+ require(address(_tokenIdentityRegistry.identity(_lostWallet))",
            "+     == _investorOnchainID, \"ONCHAINID mismatch\");",
            "→ Eliminates live 1,000 RWA drain; passes 5/5 official regression tests!",
        ],
        accent=ACCENT_AMBER, badge="UNIFIED DIFF", title_size=16, body_size=12.5,
    )

    add_footer(s7, 7)

    # =========================================================================
    # SLIDE 8: GROUND-TRUTH RECOVERY (PART A 26/26 & PART B 45/45)
    # =========================================================================
    s8 = prs.slides.add_slide(blank)
    set_bg(s8)
    add_header(
        s8,
        "Ground-Truth Recovery: Part A (26/26) & Official v4.1.3 (45/45)",
        "100.0% Recovery and 0 False Positives Across Both Reference and Production Standards",
        "07 • GROUND TRUTH",
    )

    gt_buf = make_ground_truth_chart(preview_dir / "chart_gt.png" if preview_dir else None)
    s8.shapes.add_picture(gt_buf, Inches(0.75), Inches(1.85), width=Inches(6.25))

    add_stat_box(s8, 7.25, 1.85, 2.55, 2.05, "26 / 26", "Part A Recovery", "6 contracts, 82 nodes, 3 ICFG layers", ACCENT_CYAN, val_size=30)
    add_stat_box(s8, 10.0, 1.85, 2.55, 2.05, "45 / 45", "Official v4.1.3", "9 contracts, 238 nodes, 0 FPs", ACCENT_GREEN, val_size=30)

    add_visual_card(
        s8, 7.25, 4.10, 5.30, 2.60,
        "Why Slither-Mod Raises 11 FPs on Official ERC-3643",
        [
            "6 Token.batch* functions guarded transitively via internal calls",
            "3 governance wrappers (bindIdentityRegistry → addAgent, unbind, addAndUseTREXVersion → addTREXVersion)",
            "2 inline guards (ModularCompliance.bindToken & TREXGateway.addDeployer custom-error revert OnlyAdminCall())",
        ],
        accent=ACCENT_RED, badge="0 vs 11 FPs", title_size=15.5, body_size=12.5,
    )

    add_footer(s8, 8)

    # =========================================================================
    # SLIDE 9: BENCHMARK SUITES (15 PART A + 5 OFFICIAL PART B VARIANTS)
    # =========================================================================
    s9 = prs.slides.add_slide(blank)
    set_bg(s9)
    add_header(
        s9,
        "Reproducible Benchmark Suites: 15 Part A + 5 Official Variants",
        "Covering Unauthorized Agent Access, Registry Config, Wallet Recovery, Proxy Takeover & Controls",
        "08 • BENCHMARKS",
    )

    classes = [
        ("Class 1: Agent Access", ["V01: Public forcedTransfer", "V02: Unprotected addAgent (2-Tx)", "V03: Public setAddressFrozen", "V04: Unprotected mint"], ACCENT_RED, "V01 – V04"),
        ("Class 2: Registry Config", ["V05: Agent swaps KYC Reg (2-Tx)", "V06: Public setCompliance (2-Tx)", "V07: Public bindIdReg (3-Tx)", "V08: Public addTrustedIssuer"], ACCENT_AMBER, "V05 – V08"),
        ("Class 3: Wallet Recovery", ["V09: Public recoveryAddress", "V10: Missing ONCHAINID check", "V11: Public registerIdentity", "V12: Public modifyStoredId (2-Tx)"], ACCENT_PURPLE, "V09 – V12"),
        ("Benign Controls", ["C01: Inline require() guards", "C02: Owner emergency pause", "C03: Inline registerIdentity", "Result: 0 / 3 False Positives"], ACCENT_GREEN, "C01 – C03"),
    ]
    for i, (ctitle, cpts, ccol, cbdg) in enumerate(classes):
        add_visual_card(s9, 0.75 + i * 3.0, 1.85, 2.82, 3.55, ctitle, cpts, accent=ccol, badge=cbdg, title_size=15.5, body_size=12.5, badge_width=1.05)

    add_visual_card(
        s9, 0.75, 5.58, 11.82, 1.25,
        "Part B: 5 Official ERC-3643 v4.1.3 Multi-File Production Variants (solc 0.8.17 + OpenZeppelin + ONCHAINID)",
        [
            "O01: AgentRoleUpgradeable.addAgent  •  O02: Token.setIdentityRegistry (onlyOwnerOrAgent)  •  O03: IdentityRegistryStorage.modifyStoredIdentity  •  O04: TREXImplementationAuthority.useTREXVersion (proxy takeover)  •  O05: TREXGateway.addDeployer (custom-error guard removed)",
        ],
        accent=ACCENT_CYAN, badge="O01 – O05", title_size=14.5, body_size=12, badge_width=1.1,
    )

    add_footer(s9, 9)

    # =========================================================================
    # SLIDE 10: VERIFIED MULTI-TX EXPLOITS (PYEVM + FOUNDRY + HALMOS Z3)
    # =========================================================================
    s10 = prs.slides.add_slide(blank)
    set_bg(s10)
    add_header(
        s10,
        "Verified Multi-Transaction Exploits (PyEVM + Foundry + Halmos)",
        "Concrete EVM Transactions AND Symbolic Z3 Counterexamples Confirmed Across All 12 Bugs",
        "09 • EXPLOIT PROOFS",
    )

    add_visual_card(
        s10, 0.75, 1.85, 5.65, 4.85,
        "V02: Unprotected addAgent Escalation (k* = 2)",
        [
            "TREXToken.forcedTransfer still has onlyAgent!",
            "→ Tx1 (public): TREXToken.addAgent(attacker) — 45,641 gas",
            "→ Tx2 (agent): forcedTransfer(victim, attacker, 1000e18) — 75,868 gas",
            "PyEVM State Diff: victim 1,000 → 0 RWA; attacker 0 → 1,000 RWA",
            "Foundry (forge 1.10.1): 2/2 PASS in 446.8 ms",
            "Halmos Z3 (0.3.3): 2 CEs in 1,050.8 ms (symbolicCaller = 0x1b03...504e)",
        ],
        accent=ACCENT_RED, badge="2-TX CHAIN", title_size=17.5, body_size=13.5,
    )

    add_visual_card(
        s10, 6.9, 1.85, 5.65, 4.85,
        "V12: Cross-Contract Recovery Hijack (k* = 2) & V07 (k* = 3)",
        [
            "V12: recoveryAddress retains onlyAgent & ONCHAINID check!",
            "→ Tx1 (public): IdentityRegistryStorage.modifyStoredIdentity (29.7k gas)",
            "→ Tx2 (agent): TREXToken.recoveryAddress drains 1,000 RWA (146.2k gas)",
            "V07 (3-Tx, k* = 3): bindIdentityRegistry → modifyStoredIdentity → recoveryAddress (223.5k total gas)",
            "Across All 12 Bugs: 12/12 Foundry PASS (avg 445.6 ms) & 12/12 Halmos Z3 CEs (avg 906.0 ms)",
        ],
        accent=ACCENT_PURPLE, badge="CROSS-CONTRACT", title_size=17.5, body_size=13.5, badge_width=1.5,
    )

    add_footer(s10, 10)

    # =========================================================================
    # SLIDE 11: HEAD-TO-HEAD BENCHMARKING VS 4 ESTABLISHED BASELINES (PART A)
    # =========================================================================
    s11 = prs.slides.add_slide(blank)
    set_bg(s11)
    add_header(
        s11,
        "Head-to-Head Benchmarking vs. 4 Established Baselines",
        "Real Off-the-Shelf Tool & Live Google Gemini Runs on the 15-Variant Part A Suite",
        "10 • BASELINES",
    )

    chart_buf = make_baseline_chart(preview_dir / "chart_baselines.png" if preview_dir else None)
    s11.shapes.add_picture(chart_buf, Inches(0.65), Inches(1.82), width=Inches(6.55))

    add_visual_card(
        s11, 7.40, 1.82, 5.18, 2.38,
        "Off-the-Shelf Static Tools (0% AC TPR)",
        [
            "Stock Slither CLI (v0.11.6): 0/12 AC detections; 81 identical noise alerts on clean, buggy & control suites",
            "Semgrep CLI (p/smart-contracts): 0/12 AC detections; 84–87 gas/style alerts (more alerts on safe C01–C03!)",
            "Slither-Modifier: 83.3% TPR (misses V05, V10), 100% FPR on C01–C03",
        ],
        accent=ACCENT_RED, badge="STATIC TOOLS", title_size=15, body_size=12,
    )

    add_visual_card(
        s11, 7.40, 4.38, 5.18, 2.40,
        "Live Zero-Shot Gemini (91.7% TPR, 33.3% FPR)",
        [
            "gemini-3.5-flash-lite (strict live API, 1.26s/call): misses V10 (missing ONCHAINID invariant) & falsely flags C01",
            "Stochasticity: gemini-3.6-flash returned [] on V05 on one run & missed official O02",
            "Emits 0% formal reachability proofs & 0% verified patches",
        ],
        accent=ACCENT_INDIGO, badge="LIVE GEMINI", title_size=15, body_size=12,
    )

    add_footer(s11, 11)

    # =========================================================================
    # SLIDE 12: EMPIRICAL LLM SOUNDNESS — STRESS TEST & LIVE GEMINI RUN
    # =========================================================================
    s12 = prs.slides.add_slide(blank)
    set_bg(s12)
    add_header(
        s12,
        "Empirical LLM Soundness: Stress Test & Live Gemini Verification",
        "Proving 0.0% Hallucination Leakage via LEMUR + SpecGen + Z3 Certification",
        "11 • LLM SOUNDNESS",
    )

    llm_buf = make_llm_soundness_chart(preview_dir / "chart_soundness.png" if preview_dir else None)
    s12.shapes.add_picture(llm_buf, Inches(0.70), Inches(1.85), width=Inches(6.0))

    add_visual_card(
        s12, 6.95, 1.85, 5.62, 2.35,
        "7-Fault Adversarial Stress Test (45 Functions)",
        [
            "Injected role confusion, 'superadmin' hallucination, dropped KYC/ONCHAINID invariants & sensitivity blindness",
            "Raw LLM: 84.4% valid (7 errors leaked)",
            "PrivilegeRWA: Z3 catches 7/7 → 2 Phase-1 <Guidance> + 5 Phase-2 SpecGen mutations → 100% Z3-certified, 0.0% leakage",
        ],
        accent=ACCENT_AMBER, badge="STRESS TEST", title_size=15.5, body_size=12.5,
    )

    add_visual_card(
        s12, 6.95, 4.40, 5.62, 2.35,
        "Live Gemini-3.5-Flash-Lite Inside PrivilegeRWA",
        [
            "15 core functions across AutoSpec L0→L2 on V05 (15/15 live calls, 22.2s)",
            "Raw Gemini got 14/15 (93.3%) & failed on TREXToken.pause; Z3 caught it & SpecGen M_ROLE_SUB (score 0.90) repaired it to 15/15 (100%)",
            "Downstream detection: 9/9 exact verdicts — fixing BOTH V10 (FN) & C01 (FP) that raw zero-shot Gemini got wrong!",
        ],
        accent=ACCENT_GREEN, badge="LIVE API RUN", title_size=15.5, body_size=12.2,
    )

    add_footer(s12, 12)

    # =========================================================================
    # SLIDE 13: PART B — UNMODIFIED OFFICIAL ERC-3643 v4.1.3 PRODUCTION AUDIT
    # =========================================================================
    s13 = prs.slides.add_slide(blank)
    set_bg(s13)
    add_header(
        s13,
        "Real-World Audit: Official ERC-3643 v4.1.3 Production Suite (Part B)",
        "9 Multi-File Upgradeable Contracts (solc 0.8.17 + OpenZeppelin + ONCHAINID) — 5/5 Variants + 2 Upstream Findings",
        "12 • PRODUCTION AUDIT",
    )

    add_visual_card(
        s13, 0.75, 1.85, 5.70, 4.85,
        "Unmodified Official v4.1.3 Audit Overview",
        [
            "Pinned to github.com/ERC-3643/ERC-3643 tag 4.1.3 (commit b6c5fabf), 109 functions, 238 graph nodes / 366 edges",
            "Ground-Truth Role Recovery: 45 / 45 (100.0%) with 0 False Positives (vs. 11 FPs for Slither-Modifier)",
            "Flagged 2 real upstream security findings on completely unmodified code — both confirmed live on PyEVM:",
            "→ Upstream Bug 1 (Slide 14): Token.recoveryAddress missing lost-wallet ONCHAINID binding (missed by ALL 4 baselines!)",
            "→ Upstream Bug 2 (Slide 15): Bare implementation init() front-run across all 6 upgradeable logic contracts",
        ],
        accent=ACCENT_RED, badge="REAL UPSTREAM", title_size=16.5, body_size=12.8, badge_width=1.45,
    )

    add_visual_card(
        s13, 6.75, 1.85, 5.82, 4.85,
        "5 Official Multi-File Variants (O01–O05) vs. Baselines",
        [
            "PrivilegeRWA: 5 / 5 (100%) detected, 5 / 5 live PyEVM exploited, 5 / 5 4-gate CEGIS repaired (5/5 official regression tests pass)",
            "Stock Slither CLI (v0.11.6): 0 / 5 AC detections (294 noise alerts)",
            "Semgrep CLI (p/smart-contracts): 0 / 5 AC detections (326 lint alerts)",
            "Slither-Modifier: 4 / 5 (80%) — misses O02 custom modifier onlyOwnerOrAgent (+ 11 FPs on safe official GT)",
            "Live Zero-Shot Gemini: 4 / 5 (80%) — misses O02 (Implementation-Bias Trap) AND misses upstream Token.recoveryAddress!",
        ],
        accent=ACCENT_CYAN, badge="PART B BENCH", title_size=16.5, body_size=13,
    )

    add_footer(s13, 13)

    # =========================================================================
    # SLIDE 14: UPSTREAM FINDING 1 — Token.recoveryAddress MISSING ONCHAINID BINDING
    # =========================================================================
    s14_bug1 = prs.slides.add_slide(blank)
    set_bg(s14_bug1)
    add_header(
        s14_bug1,
        "Upstream Bug 1: Token.recoveryAddress Missing ONCHAINID Binding",
        "Unmodified Official ERC-3643 v4.1.3 (Token.sol, L297–322) — Missed by All 4 Baselines, Proven Live & CEGIS-Patched",
        "13 • UPSTREAM BUG 1",
    )

    add_visual_card(
        s14_bug1, 0.75, 1.85, 5.75, 2.38,
        "Root Cause in Official Token.sol (L297–322)",
        [
            "recoveryAddress(_lostWallet, _newWallet, _investorOnchainID) checks keyHasPurpose(keccak256(_newWallet), 1) on caller-supplied _investorOnchainID",
            "NEVER checks address(_tokenIdentityRegistry.identity(_lostWallet)) == _investorOnchainID!",
            "Registers _newWallet under unrelated ONCHAINID, moves all tokens, deletes victim identity & emits RecoverySuccess",
        ],
        accent=ACCENT_RED, badge="ROOT CAUSE", title_size=15.5, body_size=12, badge_width=1.25,
    )

    add_visual_card(
        s14_bug1, 0.75, 4.40, 5.75, 2.35,
        "Security Significance & Honest Threat Model",
        [
            "Threat Model: compromised/rogue operational Agent — or an ops error pasting the wrong ONCHAINID",
            "Breaks ERC-3643's core on-chain regulatory invariant: wallet recovery must remain within the SAME verified ONCHAINID",
            "Missed by Stock Slither, Semgrep, Slither-Mod & Live Gemini — only PrivilegeRWA caught it via POL-REC-01",
        ],
        accent=ACCENT_AMBER, badge="THREAT MODEL", title_size=15.5, body_size=12, badge_width=1.35,
    )

    add_visual_card(
        s14_bug1, 6.75, 1.85, 5.82, 2.38,
        "Live PyEVM Exploit (Real @onchain-id/solidity)",
        [
            "Tx1 (agent): recoveryAddress(victim, attackerNewWallet, attackerOnchainID)",
            "Pre-State: victim_ONCHAINID (0x82c8..370F) ≠ attacker_ONCHAINID (0x060c..4CE6); victim = 1,000 RWA",
            "Post-State: victim = 0 RWA, attackerNewWallet = 1,000 RWA (141,359 gas, block 28, tx 0xb8df..3a26)",
        ],
        accent=ACCENT_PURPLE, badge="LIVE PyEVM PoC", title_size=15.5, body_size=12, badge_width=1.40,
    )

    add_visual_card(
        s14_bug1, 6.75, 4.40, 5.82, 2.35,
        "Auto-Synthesized 4-Gate CEGIS Patch (Token.sol)",
        [
            "+ require(address(_tokenIdentityRegistry.identity(_lostWallet))",
            "+     == _investorOnchainID, \"investor ONCHAINID does not match lost wallet\");",
            "→ Gate 1: solc 0.8.17 OK  •  Gate 2: Slither 0 findings  •  Gate 3: PyEVM PoC REVERTS  •  Gate 4: 5/5 Official Regression Tests PASS!",
        ],
        accent=ACCENT_GREEN, badge="4-GATE PATCH", title_size=15.5, body_size=12, badge_width=1.35,
    )

    add_footer(s14_bug1, 14)

    # =========================================================================
    # SLIDE 15: UPSTREAM FINDING 2 — BARE UPGRADEABLE init() FRONT-RUN
    # =========================================================================
    s15_bug2 = prs.slides.add_slide(blank)
    set_bg(s15_bug2)
    add_header(
        s15_bug2,
        "Upstream Bug 2: Bare Upgradeable Implementation init() Front-Run",
        "Unmodified Official ERC-3643 v4.1.3 — All 6 Upgradeable Logic Contracts Omit _disableInitializers()",
        "14 • UPSTREAM BUG 2",
    )

    add_visual_card(
        s15_bug2, 0.75, 1.85, 5.75, 2.38,
        "Root Cause Across 6 Official Logic Contracts",
        [
            "Affected contracts: Token, IdentityRegistry, IdentityRegistryStorage, TrustedIssuersRegistry, ClaimTopicsRegistry, ModularCompliance",
            "Each exposes external init(...) initializer { require(owner() == address(0)); ... } with NO constructor lock",
            "Proxy deployments initialize proxy storage only — leaving the bare implementation contract uninitialized (owner = 0x0)",
        ],
        accent=ACCENT_RED, badge="6 CONTRACTS", title_size=15.5, body_size=12, badge_width=1.30,
    )

    add_visual_card(
        s15_bug2, 0.75, 4.40, 5.75, 2.35,
        "Security Significance & Honest Threat Model",
        [
            "Zero-privilege attack: ANY unprivileged public caller can seize owner() on the bare implementation contract",
            "Nuance: does NOT directly drain an already-initialized TokenProxy (no selfdestruct/delegatecall in current v4.1.3)",
            "Classic OpenZeppelin upgradeable hardening gap: breaks off-chain trust/indexers, risks proxy init front-runs & future upgrades",
        ],
        accent=ACCENT_AMBER, badge="THREAT MODEL", title_size=15.5, body_size=12, badge_width=1.35,
    )

    add_visual_card(
        s15_bug2, 6.75, 1.85, 5.82, 2.38,
        "Live PyEVM Exploit on Bare Official Token.sol",
        [
            "Tx1 (public attacker 0x1efF..A718): Token.init(idReg, attackerComp, \"Hijacked\", \"HJK\", 18, attacker)",
            "Pre-State: bare_implementation.owner() == 0x0000...0000",
            "Post-State: bare_implementation.owner() == 0x1efF..A718 (Attacker owns implementation! 222,026 gas, block 31, tx 0xb3a6..3b7f)",
        ],
        accent=ACCENT_PURPLE, badge="LIVE PyEVM PoC", title_size=15.5, body_size=12, badge_width=1.40,
    )

    add_visual_card(
        s15_bug2, 6.75, 4.40, 5.82, 2.35,
        "Standard OpenZeppelin Remediation & Detection",
        [
            "Add OpenZeppelin Upgradeable constructor lock to all 6 implementation contracts:",
            "+ /// @custom:oz-upgrades-unsafe-allow constructor",
            "+ constructor() { _disableInitializers(); }",
            "→ Flagged cleanly by PrivilegeRWA (POL-INIT-01) across all 6 contracts with 0 FPs on safe proxy deployments",
        ],
        accent=ACCENT_GREEN, badge="HARDENING FIX", title_size=15.5, body_size=12, badge_width=1.40,
    )

    add_footer(s15_bug2, 15)

    # =========================================================================
    # SLIDE 16: INTERACTIVE SECURITY DASHBOARD & LIVE DEMO WORKFLOW
    # =========================================================================
    s16 = prs.slides.add_slide(blank)
    set_bg(s16)
    add_header(
        s16,
        "Module 5: Interactive Web Security Dashboard & CLI",
        "End-to-End FastAPI + Mermaid.js Auditor Workflow for Part A & Official ERC-3643 v4.1.3",
        "15 • LIVE DEMO",
    )

    wsteps = [
        ("Step 1: Select Suite", ["Choose TREXSuite, V01–C03, or Official ERC-3643 v4.1.3", "Toggle deterministic or live Gemini/OpenAI LEMUR loop"], ACCENT_CYAN),
        ("Step 2: Inspect Graph", ["Interactive Mermaid Privilege Graph", "Red nodes highlight vulnerable entry points & BFS chains"], ACCENT_PURPLE),
        ("Step 3: Verify Proofs", ["Inspect Z3 BMC k* / 19-guard Unsat Core", "View live PyEVM tx_hash, gas, diffs & Foundry/Halmos .t.sol"], ACCENT_AMBER),
        ("Step 4: Patch & Export", ["Inspect 4-gate CEGIS unified .diff patch", "Download Audit Report (.md), Harness (.t.sol) & Patch"], ACCENT_GREEN),
    ]
    for i, (stitle, spts, scol) in enumerate(wsteps):
        add_visual_card(s16, 0.75 + i * 3.0, 1.85, 2.82, 3.30, stitle, spts, accent=scol, badge="WEB UI", title_size=16, body_size=12.5, badge_width=0.9)

    add_visual_card(
        s16, 0.75, 5.35, 11.82, 1.48,
        "Reproducible CLI & Benchmark Commands",
        [
            "→  .venv/bin/python -m privilegerwa dashboard --port 8000     |     .venv/bin/python -m privilegerwa evaluate / evaluate-official",
            "→  .venv/bin/python scripts/benchmark_external_baselines.py --semgrep   |   scripts/benchmark_foundry_halmos.py   |   scripts/benchmark_live_gemini.py",
        ],
        accent=ACCENT_INDIGO, badge="REPRODUCIBLE", title_size=14.5, body_size=12, badge_width=1.4,
    )

    add_footer(s16, 16)

    # =========================================================================
    # SLIDE 17: FINAL CLEARANCE CRITERIA & BENCHMARK SCORECARD
    # =========================================================================
    s17 = prs.slides.add_slide(blank)
    set_bg(s17)
    add_header(
        s17,
        "Final Clearance Criteria & Formal Methods Scorecard",
        "All Project2.pdf Goals, Established External Baselines & Formal Verification Benchmarks Cleared",
        "16 • SUMMARY",
    )

    rows, cols = 10, 4
    tshape = s17.shapes.add_table(rows, cols, Inches(0.75), Inches(1.78), Inches(11.83), Inches(5.12))
    tbl = tshape.table
    headers = ["Evaluation Criterion", "Target / Baseline", "Achieved Result", "Status"]
    data = [
        ["1. Security-sensitive functions analyzed", "≥ 10 functions", "26 Part A (6 contracts) & 45 Official v4.1.3 (9)", "CLEARED"],
        ["2. Ground-truth role-permission recovery", "≥ 85% recovery", "100.0% (26/26 & 45/45), 0 FPs vs. 11 Slither FPs", "CLEARED"],
        ["3. Reproducible benchmark suites", "12–15 variants", "15 Part A (12 bug + 3 ctrl) + 5 Official (O01–O05)", "CLEARED"],
        ["4. Vulnerability detection (TPR) & Control FPR", "≥ 75% / ≤ 15%", "100.0% TPR (12/12 & 5/5) / 0.0% FPR (0/3)", "CLEARED"],
        ["5. Real Foundry + Halmos Z3 + Live PyEVM Proofs", "≥ 70% evidence", "12/12 Forge (446ms), 12/12 Halmos (906ms), 12/12 PyEVM", "PROVEN"],
        ["6. Head-to-head vs. 4 Established Baselines", "Slither/Semg/LLM", "100% vs. 0% Slither / 0% Semgrep / 83.3% Mod / 91.7% Gemini", "CLEARED"],
        ["7. LLM Soundness (7-Fault Stress + Live Gemini)", "LEMUR + SpecGen", "7/7 stress + 15/15 live Gemini → 0.0% leakage", "PROVEN"],
        ["8. Z3 Theory-of-Arrays BMC (k ≤ 3) & CEGIS Patch", "SMT + 4-Gate Fix", "15/15 BMC (19-guard core) & 18/18 CEGIS patches", "VERIFIED"],
        ["9. Real Upstream ERC-3643 v4.1.3 Audit & Web UI", "Production + Demo", "2 real upstream PyEVM PoCs + 1 CEGIS fix + FastAPI UI", "CLEARED"],
    ]

    widths = [Inches(4.35), Inches(1.90), Inches(4.33), Inches(1.25)]
    for i, w in enumerate(widths):
        tbl.columns[i].width = w

    for c, h in enumerate(headers):
        cell = tbl.cell(0, c)
        cell.fill.solid()
        cell.fill.fore_color.rgb = TABLE_HEADER_BG
        p = cell.text_frame.paragraphs[0]
        p.text = h
        p.font.size = Pt(12)
        p.font.bold = True
        p.font.color.rgb = TABLE_HEADER_FG
        p.font.name = "Calibri"
        if c == 3:
            p.alignment = PP_ALIGN.CENTER

    for r, row in enumerate(data, start=1):
        for c, val in enumerate(row):
            cell = tbl.cell(r, c)
            cell.fill.solid()
            cell.fill.fore_color.rgb = STATUS_BADGE_BG if c == 3 else (BG_CARD if r % 2 == 1 else BG_CARD_LIGHT)
            p = cell.text_frame.paragraphs[0]
            p.text = val
            p.font.size = Pt(11)
            p.font.bold = c in (2, 3)
            if c == 3:
                p.font.color.rgb = STATUS_BADGE_FG
                p.alignment = PP_ALIGN.CENTER
            elif c == 2:
                p.font.color.rgb = ACCENT_GREEN
            else:
                p.font.color.rgb = TEXT_WHITE
            p.font.name = "Calibri"

    add_footer(s17, 17)

    prs.save(str(output_path))
    print(f"Saved upgraded {len(prs.slides)}-slide presentation to: {output_path}")


if __name__ == "__main__":
    project_root = Path(__file__).resolve().parent.parent
    out = project_root / "PrivilegeRWA_Presentation.pptx"
    scratch_preview = Path("/Users/anyada/.gemini/antigravity-cli/brain/029b3601-6121-4e75-bf85-1c84eabab6b3/scratch")
    scratch_preview.mkdir(parents=True, exist_ok=True)
    build_deck(out, preview_dir=scratch_preview)
