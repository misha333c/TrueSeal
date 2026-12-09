// Drives the shareable /report/:domain page: kicks off the check that's
// already embedded in the URL (reusing the exact same checker UI code as
// index.html via script.js), then builds the "what this means" bullets and
// wires up the lead-capture form. Loaded after script.js and
// report-findings.js, so runCheck/revealSelectorDiscovery/buildReportFindings
// are all already defined as globals by the time this runs.
(function () {
  // Read off a data attribute rather than an inline <script> value — this
  // site's CSP (script-src 'self', no 'unsafe-inline') would silently
  // block an inline script entirely, so the server-rendered domain has to
  // reach the client some other way.
  const reportDomain = document.body.dataset.reportDomain || '';

  const meaningSection = document.getElementById('report-meaning');
  const meaningList = document.getElementById('meaning-list');

  function createMeaningItem(severity, icon, text, withConfirmLink) {
    const li = document.createElement('li');
    li.className = `meaning-item ${severity}`;

    const iconEl = document.createElement('span');
    iconEl.className = 'meaning-icon';
    iconEl.textContent = icon;
    li.appendChild(iconEl);

    const body = document.createElement('span');
    body.appendChild(document.createTextNode(withConfirmLink ? `${text} ` : text));
    if (withConfirmLink) {
      const link = document.createElement('button');
      link.type = 'button';
      link.className = 'meaning-confirm-link';
      link.textContent = 'Confirm it now';
      link.addEventListener('click', () => {
        // Defined in script.js; opens the "Know your DKIM selector?" panel
        // and starts the test-email flow — the same one the DKIM check
        // card's own "Confirm it now" button uses.
        if (typeof revealSelectorDiscovery === 'function') revealSelectorDiscovery();
      });
      body.appendChild(link);
    }
    li.appendChild(body);

    return li;
  }

  // Built ONLY from the real findings in a finished check — never shown
  // speculatively, so the section stays hidden until a check actually
  // completes (and stays hidden entirely for a nonexistent domain/error,
  // where there's nothing meaningful to say here).
  function renderMeaning(data) {
    if (!meaningSection || !meaningList || !data || !data.spf || !data.dkim || !data.dmarc) return;
    if (typeof buildReportFindings !== 'function') return;

    const { bullets, allGood, goodText } = buildReportFindings(data.spf, data.dkim, data.dmarc);
    meaningList.replaceChildren();

    if (allGood) {
      meaningList.appendChild(createMeaningItem('good', '✓', goodText, false));
    } else {
      bullets.forEach((bullet) => {
        const icon = bullet.severity === 'fail' ? '✕' : '!';
        meaningList.appendChild(createMeaningItem(bullet.severity, icon, bullet.text, !!bullet.confirmLink));
      });
    }

    meaningSection.hidden = false;
  }

  // script.js's shared renderResult() builds the score ring/verdict/check
  // cards AND the recommendations + "Additional signals" blocks as one
  // tree inside #result (same as index.html). Rather than forking that
  // shared code, this just relocates the result afterward: recommendations
  // move into the collapsed "How to fix it yourself" section further down
  // the page, and "Additional signals" is dropped entirely on this page.
  // Runs on every check-complete, since a re-check (e.g. after discovering
  // a DKIM selector) rebuilds #result from scratch each time.
  function relocateResultSections() {
    const extras = document.querySelector('#result .extras-section');
    if (extras) extras.remove();

    const recommendations = document.querySelector('#result .recommendations');
    const container = document.getElementById('recommendations-container');
    if (recommendations && container) {
      // Re-parents the existing node (and so removes it from #result) —
      // no cloning needed since nothing else still needs it there.
      container.replaceChildren(recommendations);
    }
  }

  // The DKIM selector confirm flow (the "Know your DKIM selector?" panel)
  // only matters once DKIM has actually come back "not found" — otherwise
  // it stays out of the way entirely, rather than sitting at the top of
  // the page for every visitor regardless of whether they need it.
  const dkimConfirmFrame = document.getElementById('dkim-confirm-frame');

  function updateDkimConfirmFrame(data) {
    if (!dkimConfirmFrame) return;
    const shouldShow = !!(data && data.dkim && data.dkim.status === 'not_found');
    dkimConfirmFrame.hidden = !shouldShow;
    if (shouldShow && typeof ensureDiscoverAddress === 'function') {
      // Generates the test-email address and starts polling for it
      // immediately, rather than waiting for a click on the DKIM card's
      // "Confirm it now" button — the panel is already visible, so there's
      // nothing left to gate that on. Safe to call repeatedly (a no-op
      // once a token already exists).
      ensureDiscoverAddress();
    }
  }

  document.addEventListener('trueseal:check-complete', (e) => {
    relocateResultSections();
    updateDkimConfirmFrame(e.detail);
    renderMeaning(e.detail);
  });

  // Runs the exact same checker code path as index.html (same /check
  // endpoint, same server-side domain normalization, same rendering) —
  // just triggered automatically from the domain already in the URL
  // instead of waiting for someone to type it in and click "Check".
  if (reportDomain && window.trueSealChecker) {
    window.trueSealChecker.runCheck(reportDomain, '');
  }

  // --- Lead form -----------------------------------------------------

  const leadForm = document.getElementById('lead-form');
  const leadError = document.getElementById('lead-error');
  const leadSuccess = document.getElementById('lead-success');
  const leadSubmit = document.getElementById('lead-submit');

  function showLeadError(text) {
    if (leadSuccess) leadSuccess.hidden = true;
    if (!leadError) return;
    leadError.textContent = text;
    leadError.hidden = false;
  }

  function showLeadSuccess() {
    if (leadError) leadError.hidden = true;
    if (leadSuccess) leadSuccess.hidden = false;
  }

  if (leadForm) {
    leadForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      if (leadError) leadError.hidden = true;
      if (leadSuccess) leadSuccess.hidden = true;
      if (leadSubmit) leadSubmit.disabled = true;

      const field = (id) => (document.getElementById(id) || {}).value || '';
      const payload = {
        name: field('lead-name').trim(),
        email: field('lead-email').trim(),
        store_url: field('lead-store-url').trim(),
        message: field('lead-message').trim(),
        domain: field('lead-domain').trim(),
        // Honeypot — a real visitor never sees or fills this (see the
        // .lead-honeypot CSS). Sent as-is; the server rejects anything
        // non-empty here as a bot submission.
        company: field('lead-company').trim()
      };

      try {
        const response = await fetch('/lead', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload)
        });
        const data = await response.json().catch(() => ({}));

        if (!response.ok) {
          showLeadError(data.error || 'Something went wrong. Please try again.');
          return;
        }

        showLeadSuccess();
        leadForm.reset();
        // reset() also clears the store_url prefill and the hidden domain
        // field — put the report's domain back in both.
        const storeUrlInput = document.getElementById('lead-store-url');
        const domainInput = document.getElementById('lead-domain');
        if (storeUrlInput) storeUrlInput.value = reportDomain;
        if (domainInput) domainInput.value = reportDomain;
      } catch (err) {
        showLeadError("Couldn't connect. Check your connection and try again.");
      } finally {
        if (leadSubmit) leadSubmit.disabled = false;
      }
    });
  }
})();
