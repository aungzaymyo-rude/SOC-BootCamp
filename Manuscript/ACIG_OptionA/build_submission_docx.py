#!/usr/bin/env python3
"""ACIG Option A final submission merger & compliance checker.

Checks sections 01-08 for ACIG compliance (word count 6,000-8,000, zero US
spellings, zero double-blind leaks, zero vertical table borders, alt text on
every embedded figure, remaining [TBD] count) and merges 01-08 into:
  Manuscript/ACIG_OptionA/VaultSOC_ACIG_Submission.docx

Preserves official ACIG template headers, footers, page margins, and page counter.

Usage:
  python3 Manuscript/ACIG_OptionA/build_submission_docx.py
"""

from __future__ import annotations

import re
from copy import deepcopy
from pathlib import Path
import docx
from docx.oxml.ns import qn

BASE = Path(__file__).resolve().parent
SEC_DIR = BASE / "sections"
TEMPLATE = BASE / "ACIG---Template-for-Authors-word-2023.docx"
OUT_PATH = BASE / "VaultSOC_ACIG_Submission.docx"

SECTION_FILES = [
    "01_Title_Abstract_Introduction.docx",
    "02_Literature_Review.docx",
    "03_Threat_Model_and_VaultSOC_Architecture.docx",
    "04_Methodology_and_Experimental_Setup.docx",
    "05_Results_and_Analysis.docx",
    "06_Discussion_Governance_and_Conclusion.docx",
    "07_Declarations_and_AI_Disclosure.docx",
    "08_References.docx",
]

US_PAT = re.compile(
    r"\b(organization|organizations|organized|organize|operationalize|"
    r"analyze|analyzed|analyzing|analyzer|utilize|prioritize|"
    r"optimize|optimization|optimizing|summarize|characterize|"
    r"defense|defenses|artifact|artifacts|center|centers|"
    r"behavior|behaviors|behavioral|unauthorized|authorized|"
    r"labeled|labeling|verbalized|color|modeling|minimize|maximize|"
    r"categorize|synchronize|synchronized|recognized|realize|quantized|specialized)\b",
    re.I,
)
LEAK_PAT = re.compile(r"aungzaymyo|/workspaces/|D:\\\\|github\.com/aungzaymyo|khon kaen|codespace|SOC-BootCamp", re.I)


def audit_all() -> dict[str, int]:
    body_words = 0
    total_tbd = 0
    total_us = 0
    total_leaks = 0
    total_figs = 0
    figs_missing_alt = 0
    vertical_borders = 0

    for fn in SECTION_FILES:
        d = docx.Document(str(SEC_DIR / fn))
        ptxt = "\n".join(p.text for p in d.paragraphs)
        all_t = ptxt + "\n" + "\n".join(c.text for tb in d.tables for r in tb.rows for c in r.cells)
        if not fn.startswith("08_"):
            body_words += len(ptxt.split())
            total_us += len(US_PAT.findall(all_t))
        total_tbd += all_t.count("[TBD") + all_t.count("[Placeholder")
        total_leaks += len(LEAK_PAT.findall(all_t))
        for p in d.paragraphs:
            for el in p._p.iter(qn("wp:docPr")):
                total_figs += 1
                if not (el.get("descr") or "").strip():
                    figs_missing_alt += 1
        for tb in d.tables:
            for tag in ("w:left", "w:right", "w:insideV"):
                for node in tb._tbl.iter(qn(tag)):
                    if node.get(qn("w:val")) not in (None, "none", "nil"):
                        vertical_borders += 1

    print("=== ACIG PRE-SUBMISSION COMPLIANCE AUDIT ===")
    print(f"  Body words (01-07) : {body_words}  (ACIG limit: 6,000-8,000) -> {'OK' if 6000 <= body_words <= 8000 else 'CHECK'}")
    print(f"  US spelling hits   : {total_us}  -> {'OK' if total_us == 0 else 'FIX'}")
    print(f"  Double-blind leaks : {total_leaks}  -> {'OK' if total_leaks == 0 else 'FIX'}")
    print(f"  Figures / no-alt   : {total_figs} / {figs_missing_alt}  -> {'OK' if figs_missing_alt == 0 else 'FIX'}")
    print(f"  Vertical tbl lines : {vertical_borders}  -> {'OK' if vertical_borders == 0 else 'FIX'}")
    print(f"  [TBD]/[Placeholder]: {total_tbd}  -> {'READY' if total_tbd == 0 else 'PENDING FINAL RUNS'}")
    return {
        "body_words": body_words, "tbd": total_tbd, "us": total_us,
        "leaks": total_leaks, "figs": total_figs, "no_alt": figs_missing_alt,
        "vert": vertical_borders,
    }


def merge_submission() -> None:
    if not TEMPLATE.is_file():
        raise FileNotFoundError(f"Missing official ACIG template: {TEMPLATE}")
    # Start from the official ACIG template shell and clear its sample body paragraphs/tables
    # while keeping sectPr (headers, footers, page counter, A4 margins).
    master = docx.Document(str(TEMPLATE))
    body = master.element.body
    sect_pr = body.find(qn("w:sectPr"))
    for child in list(body):
        if child is not sect_pr:
            body.remove(child)

    for idx, fn in enumerate(SECTION_FILES):
        src = docx.Document(str(SEC_DIR / fn))
        # Copy image relationships for embedded drawings
        rid_map: dict[str, str] = {}
        for rel in src.part.rels.values():
            if "image" in rel.reltype:
                new_part = master.part.package.part_related_by if False else None
                _, r_id = master.part.relate_to(rel.target_part, rel.reltype) if False else (None, master.part.relate_to(rel.target_part, rel.reltype))
                rid_map[rel.rId] = r_id

        src_body = src.element.body
        for child in src_body:
            if child.tag == qn("w:sectPr"):
                continue
            cloned = deepcopy(child)
            if rid_map:
                for blip in cloned.iter(qn("a:blip")):
                    old_rid = blip.get(qn("r:embed"))
                    if old_rid in rid_map:
                        blip.set(qn("r:embed"), rid_map[old_rid])
            body.insert(list(body).index(sect_pr), cloned)

        if idx < len(SECTION_FILES) - 1:
            master.add_page_break()
            # Keep sectPr as final element
            pb_p = body[-1]
            if pb_p is not sect_pr:
                body.remove(pb_p)
                body.insert(list(body).index(sect_pr), pb_p)

    master.save(str(OUT_PATH))
    print(f"MERGED DRAFT -> {OUT_PATH} ({OUT_PATH.stat().st_size:,} bytes)")


if __name__ == "__main__":
    audit_all()
    merge_submission()
