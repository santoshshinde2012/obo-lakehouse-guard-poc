"""Capture real 2x HiDPI screenshots of the live Streamlit SIEM Explorer (port 8502)."""

from __future__ import annotations

import shutil
from pathlib import Path

from playwright.sync_api import sync_playwright

OUT_DIR = Path("docs/images")
BASE_URL = "http://127.0.0.1:8502"

VIEWS = [
    ("overview", "01-siem-executive-overview.png", 1040),
    ("experiments", "02-security-experiments-scorecard.png", 1120),
    ("siem", "03-delta-siem-audit-trail.png", 1040),
    ("playground", "04-live-obo-mcp-playground.png", 920),
]


def _find_chrome() -> str | None:
    for candidate in (
        shutil.which("google-chrome"),
        shutil.which("chromium"),
        shutil.which("chromium-browser"),
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    ):
        if candidate and Path(candidate).exists():
            return candidate
    return None


def capture() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    chrome_path = _find_chrome()
    launch_kwargs: dict[str, object] = {"headless": True}
    if chrome_path:
        launch_kwargs["executable_path"] = chrome_path

    with sync_playwright() as p:
        browser = p.chromium.launch(**launch_kwargs)
        for view_key, filename, height in VIEWS:
            context = browser.new_context(
                viewport={"width": 1440, "height": height},
                device_scale_factor=2,
            )
            page = context.new_page()
            url = f"{BASE_URL}/?view={view_key}"
            page.goto(url, wait_until="networkidle", timeout=30000)
            page.wait_for_selector("h1", timeout=20000)
            page.wait_for_timeout(2500)

            out_path = OUT_DIR / filename
            page.screenshot(path=str(out_path), full_page=True)
            print(f"Captured {out_path} ({out_path.stat().st_size:,} bytes)")
            context.close()

        browser.close()


if __name__ == "__main__":
    capture()
