"""Legacy weak keys (runs on data created by an image that still accepted EC-P256): badges, frozen
CA, paste warnings, forced new key on renew, weak CAs hidden from the issue form."""
import re
from playwright.sync_api import expect
from common import BASE, OUT, fixture, run


def test(page):
    expect(page.get_by_text("Insecure – deprecated").first).to_be_visible()
    page.screenshot(path=f"{OUT}/weak_cas.png", full_page=True)
    page.get_by_role("link", name="Old P256 Root").first.click()
    page.wait_for_load_state("networkidle")
    expect(page.get_by_text(re.compile("no longer considered secure"))).to_be_visible()
    assert page.get_by_role("link", name="Issue certificate").get_attribute("aria-disabled") == "true"
    page.screenshot(path=f"{OUT}/weak_ca_detail.png", full_page=True)
    page.goto(BASE + "/keys")
    page.wait_for_load_state("networkidle")
    page.get_by_role("button", name="Add key").click()
    page.get_by_label("Paste existing key").check()
    pem = page.get_by_label(re.compile("Private key \\(PEM\\)"))
    for f, want in [("ec-p256.key", "EC-P256 keys are no longer considered secure"),
                    ("rsa-2048.key", "RSA-2048 keys are no longer considered secure")]:
        pem.fill(fixture(f))
        expect(page.get_by_test_id("key-warning")).to_contain_text(want)
    page.screenshot(path=f"{OUT}/weak_paste.png")
    pem.fill(fixture("ec-p384.key"))
    expect(page.get_by_test_id("key-warning")).to_have_count(0)
    pem.fill(fixture("ec-p256.key"))
    page.get_by_role("button", name=re.compile("^(Add|Save|Store)", re.I)).last.click()
    expect(page.get_by_role("dialog").get_by_text(re.compile("EC-P256 keys are no longer considered secure")).first).to_be_visible()
    page.keyboard.press("Escape")
    page.goto(BASE + "/certs")
    page.wait_for_load_state("networkidle")
    page.get_by_role("link", name="weakleaf.new").click()
    page.wait_for_load_state("networkidle")
    page.get_by_role("button", name="Renew").click()
    expect(page.get_by_text(re.compile("so a new key is generated"))).to_be_visible()
    page.screenshot(path=f"{OUT}/weak_renew.png")
    page.goto(BASE + "/certs/new")
    page.wait_for_load_state("networkidle")
    page.locator("[role=combobox]").first.click()
    assert page.get_by_role("option", name=re.compile("Old P256 Root")).count() == 0, "weak CA must not be offered"


run(test)
print("weak-key UI OK")
