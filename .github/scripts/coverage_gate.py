"""Coverage gate without third-party actions or containers.

Reads the Cobertura report(s) produced by `dotnet test --collect:"XPlat Code Coverage"`,
writes a short Markdown summary to $GITHUB_STEP_SUMMARY and exits non-zero if overall
line coverage is below the threshold (first argument, percent; default 85).
"""
import glob
import os
import sys
import xml.etree.ElementTree as ET

threshold = float(sys.argv[1]) if len(sys.argv) > 1 else 85.0
reports = sorted(glob.glob("coverage/**/coverage.cobertura.xml", recursive=True))
if not reports:
    print("No coverage.cobertura.xml found under ./coverage", file=sys.stderr)
    sys.exit(1)

lines_valid = lines_covered = branches_valid = branches_covered = 0
for path in reports:
    root = ET.parse(path).getroot()
    lines_valid += int(root.get("lines-valid", 0))
    lines_covered += int(root.get("lines-covered", 0))
    branches_valid += int(root.get("branches-valid", 0))
    branches_covered += int(root.get("branches-covered", 0))

line_pct = 100.0 * lines_covered / lines_valid if lines_valid else 0.0
branch_pct = 100.0 * branches_covered / branches_valid if branches_valid else 0.0
passed = line_pct >= threshold

summary = (
    "### Code coverage\n\n"
    "| Metric | Covered | Total | Percent |\n|---|---|---|---|\n"
    f"| Lines | {lines_covered} | {lines_valid} | {line_pct:.1f} % |\n"
    f"| Branches | {branches_covered} | {branches_valid} | {branch_pct:.1f} % |\n\n"
    f"Gate: line coverage >= {threshold:.0f} % → **{'PASS' if passed else 'FAIL'}**\n"
)
print(summary)
step_summary = os.environ.get("GITHUB_STEP_SUMMARY")
if step_summary:
    with open(step_summary, "a", encoding="utf-8") as fh:
        fh.write(summary)

sys.exit(0 if passed else 1)
