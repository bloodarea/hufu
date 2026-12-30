"""Use the real modal step-up workflow, including the no-reprompt path."""

from playwright.sync_api import expect


def submit_protected(page, base, response, path, method, password):
    submit = page.locator('#modalSubmit')
    current = page.locator('#modalBody [name="admin_password"]')
    if not current.is_visible():
        assert page.url.startswith(base + '/')
        remaining = page.evaluate("""async () => {
            const r = await fetch('/api/v1/session', {cache:'no-store'});
            if (!r.ok) throw Error('session status unavailable');
            return (await r.json()).stepUpRemainingMs;
        }""")
        if remaining <= 500:
            # Ordinary forms prompt only after the user chooses to save.
            submit.click()
            expect(current).to_be_focused()
    if current.is_visible():
        current.fill(password)
        with response('/auth/step-up', 'POST') as verified, response(path, method) as completed:
            submit.click()
        assert verified.value.ok, ('password confirmation', verified.value.status)
    else:
        with response(path, method) as completed:
            submit.click()
    return completed.value
