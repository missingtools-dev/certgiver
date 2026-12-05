"""Smoke test: every page renders, and a certificate can be issued through the form."""
import re
from common import BASE, OUT, run


def test(page):
    for path in ["/cas", "/cas/new", "/cas/import", "/certs", "/keys", "/users", "/certs/new"]:
        page.goto(BASE + path)
        page.wait_for_load_state("networkidle")
        page.screenshot(path=f"{OUT}/{path.strip('/').replace('/', '_')}.png", full_page=True)
    page.locator("[role=combobox]").first.click()
    page.get_by_role("option", name=re.compile("Classic Issuing CA")).click()
    page.get_by_label("Common Name (CN)").fill("ui-test.example.internal")
    page.get_by_role("button", name=re.compile("^Issue", re.I)).last.click()
    page.wait_for_selector("text=/never be shown again/i", timeout=20000)
    page.screenshot(path=f"{OUT}/issue_result.png")


run(test)
print("smoke OK")
