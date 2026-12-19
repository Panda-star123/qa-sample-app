"""Write a pass/fail/xfail/flaky summary of pytest JUnit + Playwright JSON results to the CI step summary."""

import json
import os
import sys
import xml.etree.ElementTree as ET
from pathlib import Path


def pytest_summary(path: Path) -> list[str]:
    if not path.exists():
        return [f"| {path.name} | _missing_ | | | |"]
    suite = ET.parse(path).getroot()
    suite = suite if suite.tag == "testsuite" else suite.find("testsuite")
    total = int(suite.get("tests", 0))
    failed = int(suite.get("failures", 0)) + int(suite.get("errors", 0))
    skipped = int(suite.get("skipped", 0))
    xfail = sum(1 for s in suite.iter("skipped") if "xfail" in (s.get("type", "") + s.get("message", "")).lower())
    return [f"| {path.stem} | {total - failed - skipped} | {failed} | {xfail} | {skipped - xfail} |"]


def playwright_summary(path: Path) -> tuple[list[str], list[str]]:
    if not path.exists():
        return ["| e2e | _missing_ | | | |"], []
    stats = json.loads(path.read_text())["stats"]
    flaky_titles: list[str] = []

    def walk(suite):
        for spec in suite.get("specs", []):
            for t in spec["tests"]:
                if t.get("status") == "flaky":
                    flaky_titles.append(f"{spec['file']} › {spec['title']}")
        for child in suite.get("suites", []):
            walk(child)

    for s in json.loads(path.read_text())["suites"]:
        walk(s)
    row = f"| e2e (Playwright) | {stats['expected']} | {stats['unexpected']} | (in passed) | {stats['skipped']} |"
    return [row], flaky_titles


def main() -> int:
    reports = Path(sys.argv[1] if len(sys.argv) > 1 else "reports")
    lines = [
        "## QA suite summary",
        "",
        "| Suite | Passed | Failed | XFail (known bugs) | Skipped |",
        "|---|---|---|---|---|",
    ]
    for name in ("scanner.xml", "api.xml"):
        lines += pytest_summary(reports / name)
    pw_rows, flaky = playwright_summary(Path("tests/e2e/reports/results.json"))
    lines += pw_rows
    total_e2e = sum(1 for _ in flaky)
    lines += ["", f"**Flaky E2E tests (passed only on retry): {total_e2e}**"]
    lines += [f"- {t}" for t in flaky] or ["- none"]
    out = "\n".join(lines) + "\n"
    print(out)
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write(out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
