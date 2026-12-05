"""Post-quantum (ML-DSA-87) UI: key types follow the selected CA, mixing warnings, PQ self-signed issue."""
import re
from playwright.sync_api import expect
from common import OUT, BASE, fixture, run


def key_type_options(page):
    page.locator("[role=combobox]").nth(1).click()
    opts = [o.inner_text() for o in page.get_by_role("option").all()]
    page.keyboard.press("Escape")
    return opts


def select_ca(page, name):
    page.locator("[role=combobox]").first.click()
    page.get_by_role("option", name=re.compile(name)).click()


def test(page):
    page.screenshot(path=f"{OUT}/pq_cas.png", full_page=True)
    page.goto(BASE + "/certs/new")
    page.wait_for_load_state("networkidle")
    # PQ CA: only ML-DSA-87, with the client-support note
    select_ca(page, "PQ Issuing.*post-quantum")
    expect(page.get_by_test_id("pq-note")).to_be_visible()
    assert key_type_options(page) == ["ML-DSA-87 (post-quantum)"]
    page.screenshot(path=f"{OUT}/pq_issue.png", full_page=True)
    # pasted classic key under a PQ CA -> warning; ML-DSA-87 key -> fine
    page.get_by_label("Paste private key").check()
    pem = page.get_by_label(re.compile("Private key \\(PEM\\)"))
    pem.fill(fixture("ec-p384.key"))
    expect(page.get_by_test_id("key-warning")).to_contain_text("can only sign ML-DSA-87")
    pem.fill(fixture("mldsa87.key"))
    expect(page.get_by_test_id("key-warning")).to_have_count(0)
    # classic CA: the pasted ML-DSA key is flagged, ML-DSA is not offered for generation
    select_ca(page, "Classic Issuing CA")
    expect(page.get_by_test_id("key-warning")).to_contain_text("cannot sign post-quantum")
    page.get_by_label("Generate new key").check()
    opts = key_type_options(page)
    assert "ML-DSA-87 (post-quantum)" not in opts and "ECDSA P-384" in opts, opts
    # self-signed: every type offered; issue an ML-DSA-87 certificate end to end
    select_ca(page, "Self-signed")
    assert len(key_type_options(page)) == 4
    page.locator("[role=combobox]").nth(1).click()
    page.get_by_role("option", name="ML-DSA-87 (post-quantum)").click()
    page.get_by_label("Common Name (CN)").fill("ui-pq.test.local")
    page.get_by_role("button", name=re.compile("^Issue", re.I)).last.click()
    page.wait_for_selector("text=/never be shown again/i", timeout=20000)
    page.screenshot(path=f"{OUT}/pq_result.png")


run(test)
print("post-quantum UI OK")
