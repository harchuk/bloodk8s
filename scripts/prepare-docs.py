#!/usr/bin/env python3
"""Generate manual pages from canonical root documents for each RTD version."""
from pathlib import Path
import re

root = Path(__file__).resolve().parents[1]
for source, dest in (("ARCHITECTURE.md", "architecture.md"), ("ROADMAP.md", "roadmap.md")):
    text = (root / source).read_text(encoding="utf-8")
    # Existing source links to repository paths remain navigable from the manual.
    def local_link(match):
        target = match.group(1)
        if target.startswith("docs/"):
            return "](" + target[5:] + ")"
        if target == "ARCHITECTURE.md":
            return "](architecture.md)"
        if target == "ROADMAP.md":
            return "](roadmap.md)"
        if re.match(r"^(https?://|#|mailto:)", target):
            return match.group(0)
        return "](https://github.com/harchuk/bloodk8s/blob/main/" + target.removeprefix("./") + ")"
    text = re.sub(r"\]\(([^)]+)\)", local_link, text)
    (root / "docs" / dest).write_text(text, encoding="utf-8")
