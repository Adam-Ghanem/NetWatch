# Browser Blob download lifecycle

NetWatch creates temporary object URLs for report downloads and traffic-flow exports. Revoking a Blob URL in the same JavaScript task as `anchor.click()` can race the browser's download handoff and produce an empty or failed download in some browsers.

The report-download helper and both Traffic Explorer export paths now:

1. Create the Blob URL and a temporary anchor.
2. Trigger the download.
3. Remove the anchor in a `finally` block, including when the click throws.
4. Schedule `URL.revokeObjectURL` **60 seconds** after the handoff with `window.setTimeout`.

The delay is bounded and only keeps the Blob URL available in the current browser session long enough for the download consumer to open it. The URL is not persisted, transmitted, or added to application state. The browser releases the resource automatically on page teardown as well.

Regression tests in `tests/test_frontend_download_lifecycle.py` guard all three download paths against same-task revocation and require the cleanup to remain in `finally`.

The Security CI also runs `node --test tests/frontend_download_lifecycle.test.js`. This Node runtime harness executes the actual download functions with mocked DOM, URL, and timer APIs. It verifies that the anchor is clicked and removed before cleanup is scheduled, that revocation does not happen until the 60-second timer fires, and that cleanup is still scheduled when clicking fails. It is a runtime contract test, not a full browser-engine end-to-end test; retain browser smoke testing for supported browsers.

The TLS Investigator export has a separate, equivalent lifecycle fix tracked in [PR #341](https://github.com/Adam-Ghanem/NetWatch/pull/341); keep the behavior consistent when reviewing the frontend download changes.
