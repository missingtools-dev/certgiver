"""Self-signed certificate flow: form restrictions, one-time key download, no revoke button."""
import re
from common import BASE, OUT, run


def test(page):
    page.get_by_role("link", name="Self-signed certificate").first.click()
    page.wait_for_selector("text=/signed by its own key/i")
    page.screenshot(path=f"{OUT}/ss_form.png")
    assert page.get_by_label("Sign a CSR (key stays with you)").is_disabled(), "CSR option should be disabled"
    page.get_by_label("Common Name (CN)").fill("ui-selfsigned.test.local")
    page.get_by_role("button", name=re.compile("^Issue", re.I)).last.click()
    page.wait_for_selector("text=/never be shown again/i", timeout=20000)
    with page.expect_download() as d:
        page.get_by_role("button", name=re.compile("private key", re.I)).first.click()
    assert d.value.suggested_filename == "ui-selfsigned.test.local.key", d.value.suggested_filename
    page.get_by_role("button", name=re.compile("^close$", re.I)).click()
    page.wait_for_url(re.compile(".*/cas/self-signed/certs/.*"))
    page.wait_for_load_state("networkidle")
    page.screenshot(path=f"{OUT}/ss_detail.png", full_page=True)
    assert page.get_by_role("button", name="Revoke").count() == 0, "Revoke should be hidden"


run(test)
print("self-signed OK")
