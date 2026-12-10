"""Optional Chromium smoke test; requires playwright and a Chromium binary."""
import os, subprocess, sys, tempfile
from pathlib import Path
from playwright.sync_api import sync_playwright, expect
ROOT=Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory() as tmp:
    proc=subprocess.Popen([sys.executable,'-u','app.py','--trusted-local','--port','0'],cwd=ROOT,env={**os.environ,'TRUSTAI_DB':str(Path(tmp)/'db.sqlite3')},stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True)
    try:
        url=proc.stdout.readline().split(' at ')[1].split('  ')[0]
        with sync_playwright() as p:
            opts={'headless':True};binary=os.environ.get('CHROMIUM_PATH')
            if binary:opts['executable_path']=binary
            browser=p.chromium.launch(**opts);page=browser.new_page(viewport={'width':1440,'height':1000},accept_downloads=True)
            errors=[];page.on('pageerror',lambda err:errors.append(str(err)))
            page.goto(url);expect(page.get_by_text('Local server online')).to_be_visible();expect(page.get_by_role('heading',name='Executive overview')).to_be_visible()
            page.get_by_role('button',name='Run banking demo').click();expect(page.get_by_text('Sample assessment saved successfully.')).to_be_visible();expect(page.get_by_text('Blocked — investigate')).to_be_visible();expect(page.get_by_text('60% weighted evidence coverage')).to_be_visible()
            with page.expect_download() as dl:page.get_by_role('button',name='Export JSON').click()
            assert dl.value.suggested_filename.endswith('.json')
            with page.expect_download() as dl:page.get_by_role('button',name='Export CSV').click()
            assert dl.value.suggested_filename.endswith('.csv')
            page.get_by_label('Decision').select_option('rejected');page.get_by_label('Review note').fill('Synthetic test review');page.get_by_role('button',name='Record human review').click();expect(page.get_by_text('Human review recorded.')).to_be_visible()
            page.locator('nav button[data-page="registry"]').click();page.get_by_label('Application name').fill('Second test application');page.get_by_label('Owner / team').fill('QA');page.get_by_label('Model version').fill('1.0');page.get_by_label('Intended use').fill('Synthetic');page.get_by_role('button',name='Register application').click();expect(page.get_by_text('Application registered.')).to_be_visible()
            page.locator('nav button[data-page="evaluation"]').click();page.get_by_role('button',name='Fill sample inputs').click();page.get_by_role('button',name='Execute assessment').click();expect(page.get_by_text('Assessment completed and saved.')).to_be_visible()
            page.locator('nav button[data-page="security"]').click();page.get_by_role('button',name='Fill synthetic example').click();page.get_by_role('button',name='Scan text').click();expect(page.get_by_text('Flagged for review')).to_be_visible();expect(page.get_by_text('[EMAIL_REDACTED]',exact=False)).to_be_visible()
            page.locator('nav button[data-page="lab"]').click();expect(page.get_by_role('heading',name='Distribution drift')).to_be_visible()
            page.locator('nav button[data-page="governance"]').click();expect(page.get_by_text('Sensitive information disclosure',exact=True)).to_be_visible();page.get_by_role('textbox',name='Search query').fill('monitoring');page.get_by_role('button',name='Search',exact=True).click();expect(page.get_by_text('Measure: evaluate AI risks')).to_be_visible()
            page.locator('nav button[data-page="analytics"]').click();page.get_by_role('button',name='Load sample CSV').click();page.get_by_role('button',name='Run analysis').click();expect(page.get_by_text('Analysis completed and saved.')).to_be_visible()
            page.locator('nav button[data-page="benchmark"]').click();expect(page.get_by_role('heading',name='Measured classification results')).to_be_visible()
            page.locator('nav button[data-page="activity"]').click();expect(page.get_by_text('Review: rejected')).to_be_visible()
            page.locator('nav button[data-page="overview"]').click();expect(page.get_by_role('heading',name='Executive overview')).to_be_visible()
            if os.environ.get('TRUSTAI_SCREENSHOT'):page.screenshot(path=os.environ['TRUSTAI_SCREENSHOT'],full_page=True)
            page.set_viewport_size({'width':390,'height':844});assert page.evaluate('document.documentElement.scrollWidth <= window.innerWidth')
            assert not errors,errors
            browser.close();print('PASS: Chromium end-to-end demo, registry, evaluation, review, exports, scan, lab, governance, activity and mobile overflow check; no uncaught JS errors.')
    finally:proc.terminate();proc.wait(timeout=5);proc.stdout.close()
