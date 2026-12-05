"""Shared Playwright setup. Env: BASE (instance URL); screenshots go to /out, key fixtures are in /fixtures."""
import os, re
from playwright.sync_api import sync_playwright

BASE = os.environ["BASE"]
OUT = "/out"
FIX = "/fixtures"


def fixture(name: str) -> str:
    with open(f"{FIX}/{name}") as f:
        return f.read()


def run(test, viewport=(1400, 1000)):
    """Logs in as admin and runs test(page). Uncaught page errors fail the test."""
    errors = []
    with sync_playwright() as p:
        b = p.chromium.launch()
        ctx = b.new_context(ignore_https_errors=True, viewport={"width": viewport[0], "height": viewport[1]})
        page = ctx.new_page()
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.goto(BASE + "/login")
        page.get_by_label("Username").fill("admin")
        page.get_by_label("Password").fill("AdminPassword-123")
        page.keyboard.press("Enter")
        page.wait_for_url(re.compile(".*/cas$"))
        page.wait_for_load_state("networkidle")
        test(page)
        b.close()
    if errors:
        raise SystemExit("page errors:\n" + "\n".join(errors))
