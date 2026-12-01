/**
 * ScamShield AI - Dashboard UI Controller
 */

(function () {
  'use strict';

  const Detector = window.ScamShieldDetector;
  const Storage = window.ScamShieldStorage;

  if (!Detector || !Storage) {
    console.error('ScamShield AI modules failed to load.');
    return;
  }

  const GAUGE_CIRCUMFERENCE = 2 * Math.PI * 50; // r=50 -> ~314.16

  const state = {
    activeView: 'scanner',
    scannerMode: 'message',
    historyFilter: 'All',
    historyQuery: '',
    lastResult: null,
    clearConfirmPending: false,
    clearConfirmTimer: null,
    toastTimer: null
  };

  // DOM References
  const el = {
    mobileMenuBtn: document.getElementById('mobileMenuBtn'),
    primaryNav: document.getElementById('primaryNav'),
    navBtns: document.querySelectorAll('.nav-btn'),
    brandLink: document.querySelector('.brand'),
    navHistoryCount: document.getElementById('navHistoryCount'),

    viewScanner: document.getElementById('viewScanner'),
    viewHistory: document.getElementById('viewHistory'),
    viewGuide: document.getElementById('viewGuide'),

    statTotal: document.getElementById('statTotal'),
    statSafe: document.getElementById('statSafe'),
    statSuspicious: document.getElementById('statSuspicious'),
    statDangerous: document.getElementById('statDangerous'),

    tabMessage: document.getElementById('tabMessage'),
    tabUrl: document.getElementById('tabUrl'),
    panelMessage: document.getElementById('panelMessage'),
    panelUrl: document.getElementById('panelUrl'),

    messageSamples: document.getElementById('messageSamples'),
    urlSamples: document.getElementById('urlSamples'),

    messageInput: document.getElementById('messageInput'),
    messageCharCount: document.getElementById('messageCharCount'),
    messageError: document.getElementById('messageError'),
    analyzeMessageBtn: document.getElementById('analyzeMessageBtn'),
    clearMessageBtn: document.getElementById('clearMessageBtn'),

    urlInput: document.getElementById('urlInput'),
    urlError: document.getElementById('urlError'),
    scanUrlBtn: document.getElementById('scanUrlBtn'),
    clearUrlBtn: document.getElementById('clearUrlBtn'),

    resultEmpty: document.getElementById('resultEmpty'),
    resultContent: document.getElementById('resultContent'),
    resultTypeLabel: document.getElementById('resultTypeLabel'),
    resultVerdictHeading: document.getElementById('resultVerdictHeading'),
    copyReportBtn: document.getElementById('copyReportBtn'),
    gaugeProgress: document.getElementById('gaugeProgress'),
    resultScoreValue: document.getElementById('resultScoreValue'),
    resultClassBadge: document.getElementById('resultClassBadge'),
    resultFindingsCount: document.getElementById('resultFindingsCount'),
    resultSummary: document.getElementById('resultSummary'),
    parsedUrlSection: document.getElementById('parsedUrlSection'),
    parsedUrlGrid: document.getElementById('parsedUrlGrid'),
    findingsList: document.getElementById('findingsList'),
    embeddedUrlsSection: document.getElementById('embeddedUrlsSection'),
    embeddedUrlsList: document.getElementById('embeddedUrlsList'),
    recommendationsList: document.getElementById('recommendationsList'),
    resultDisclaimer: document.getElementById('resultDisclaimer'),

    filterPills: document.querySelectorAll('.filter-pill'),
    historySearch: document.getElementById('historySearch'),
    historyList: document.getElementById('historyList'),
    exportHistoryBtn: document.getElementById('exportHistoryBtn'),
    clearHistoryBtn: document.getElementById('clearHistoryBtn'),

    toast: document.getElementById('toast')
  };

  function showToast(message) {
    if (!el.toast) return;
    el.toast.textContent = message;
    el.toast.classList.add('show');
    clearTimeout(state.toastTimer);
    state.toastTimer = setTimeout(() => {
      el.toast.classList.remove('show');
    }, 2600);
  }

  function getBadgeClass(classification) {
    if (classification === 'Dangerous') return 'badge-dangerous';
    if (classification === 'Suspicious') return 'badge-suspicious';
    return 'badge-safe';
  }

  function getGaugeColor(classification) {
    if (classification === 'Dangerous') return '#ef4444';
    if (classification === 'Suspicious') return '#f59e0b';
    return '#10b981';
  }

  function formatTimestamp(iso) {
    try {
      const date = new Date(iso);
      return date.toLocaleString(undefined, {
        month: 'short',
        day: 'numeric',
        hour: '2-digit',
        minute: '2-digit'
      });
    } catch (_err) {
      return iso;
    }
  }

  // Navigation & Mode Switching
  function switchView(viewName, optionalMode) {
    state.activeView = viewName;

    el.viewScanner.hidden = viewName !== 'scanner';
    el.viewHistory.hidden = viewName !== 'history';
    el.viewGuide.hidden = viewName !== 'guide';

    el.viewScanner.classList.toggle('active', viewName === 'scanner');
    el.viewHistory.classList.toggle('active', viewName === 'history');
    el.viewGuide.classList.toggle('active', viewName === 'guide');

    if (viewName === 'scanner' && optionalMode) {
      switchScannerMode(optionalMode);
    }

    el.navBtns.forEach((btn) => {
      const btnView = btn.dataset.view;
      const btnMode = btn.dataset.mode;
      const isMatch =
        btnView === viewName &&
        (viewName !== 'scanner' || !btnMode || btnMode === state.scannerMode);
      btn.classList.toggle('active', isMatch);
    });

    if (viewName === 'history') {
      renderHistory();
    }

    // Close mobile drawer after navigation
    el.primaryNav.classList.remove('open');
    el.mobileMenuBtn.setAttribute('aria-expanded', 'false');
  }

  function switchScannerMode(mode) {
    state.scannerMode = mode === 'url' ? 'url' : 'message';
    const isMessage = state.scannerMode === 'message';

    el.tabMessage.classList.toggle('active', isMessage);
    el.tabMessage.setAttribute('aria-selected', String(isMessage));
    el.panelMessage.hidden = !isMessage;
    el.panelMessage.classList.toggle('active', isMessage);

    el.tabUrl.classList.toggle('active', !isMessage);
    el.tabUrl.setAttribute('aria-selected', String(!isMessage));
    el.panelUrl.hidden = isMessage;
    el.panelUrl.classList.toggle('active', !isMessage);

    el.navBtns.forEach((btn) => {
      if (btn.dataset.view === 'scanner') {
        btn.classList.toggle('active', btn.dataset.mode === state.scannerMode);
      }
    });
  }

  // Stats & KPI Updates
  function updateDashboardStats() {
    const stats = Storage.getStats();
    el.statTotal.textContent = String(stats.total);
    el.statSafe.textContent = String(stats.safe);
    el.statSuspicious.textContent = String(stats.suspicious);
    el.statDangerous.textContent = String(stats.dangerous);
    el.navHistoryCount.textContent = String(stats.total);
  }

  // Render Sample Pills
  function renderSampleButtons() {
    el.messageSamples.innerHTML = '';
    Detector.SAMPLES.messages.forEach((sample) => {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'sample-pill';
      btn.textContent = sample.label;
      btn.addEventListener('click', () => {
        el.messageInput.value = sample.text;
        updateCharCount();
        el.messageError.textContent = '';
        runMessageScan();
      });
      el.messageSamples.appendChild(btn);
    });

    el.urlSamples.innerHTML = '';
    Detector.SAMPLES.urls.forEach((sample) => {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'sample-pill';
      btn.textContent = sample.label;
      btn.addEventListener('click', () => {
        el.urlInput.value = sample.url;
        el.urlError.textContent = '';
        runUrlScan();
      });
      el.urlSamples.appendChild(btn);
    });
  }

  function updateCharCount() {
    const len = el.messageInput.value.length;
    el.messageCharCount.textContent = `${len} character${len === 1 ? '' : 's'}`;
  }

  // Animate Gauge & Score
  function animateScoreGauge(targetScore, classification) {
    const offset = GAUGE_CIRCUMFERENCE * (1 - targetScore / 100);
    el.gaugeProgress.style.stroke = getGaugeColor(classification);
    el.gaugeProgress.style.strokeDasharray = String(GAUGE_CIRCUMFERENCE);
    // Force reflow so transition always animates cleanly
    el.gaugeProgress.getBoundingClientRect();
    el.gaugeProgress.style.strokeDashoffset = String(offset);

    const start = 0;
    const duration = 450;
    const startTime = performance.now();

    function tick(now) {
      const elapsed = now - startTime;
      const progress = Math.min(1, elapsed / duration);
      const eased = 1 - Math.pow(1 - progress, 3);
      const value = Math.round(start + (targetScore - start) * eased);
      el.resultScoreValue.textContent = String(value);
      if (progress < 1) {
        requestAnimationFrame(tick);
      }
    }
    requestAnimationFrame(tick);
  }

  // Render Analysis Result
  function renderResult(result) {
    state.lastResult = result;
    el.resultEmpty.hidden = true;
    el.resultContent.hidden = false;

    const isUrl = result.type === 'url';
    el.resultTypeLabel.textContent = isUrl ? 'URL THREAT SCAN' : 'MESSAGE THREAT ANALYSIS';
    el.resultVerdictHeading.textContent = `${result.classification} (${result.score}/100)`;

    el.resultClassBadge.textContent = result.classification;
    el.resultClassBadge.className = `badge badge-lg ${getBadgeClass(result.classification)}`;

    const signalCount = result.findings.length;
    el.resultFindingsCount.textContent = `${signalCount} signal${signalCount === 1 ? '' : 's'} reviewed`;
    el.resultSummary.textContent = result.summary;

    animateScoreGauge(result.score, result.classification);

    // Parsed URL breakdown
    el.parsedUrlGrid.innerHTML = '';
    if (isUrl && result.parsed) {
      el.parsedUrlSection.hidden = false;
      const fields = [
        ['Protocol', result.parsed.protocol],
        ['Hostname', result.parsed.hostname],
        ['Root Domain', result.parsed.registrableDomain],
        ['TLD', result.parsed.tld],
        ['Port', result.parsed.port],
        ['Path', result.parsed.path]
      ];
      fields.forEach(([label, val]) => {
        const box = document.createElement('div');
        box.className = 'parsed-item';
        const lbl = document.createElement('span');
        lbl.textContent = label;
        const code = document.createElement('code');
        code.textContent = val;
        box.appendChild(lbl);
        box.appendChild(code);
        el.parsedUrlGrid.appendChild(box);
      });
    } else {
      el.parsedUrlSection.hidden = true;
    }

    // Findings list
    el.findingsList.innerHTML = '';
    result.findings.forEach((item) => {
      const li = document.createElement('li');
      li.className = `finding-item sev-${item.severity}`;

      const head = document.createElement('div');
      head.className = 'finding-head';

      const cat = document.createElement('span');
      cat.className = 'finding-cat';
      cat.textContent = item.category;

      const sev = document.createElement('span');
      sev.className = `sev-pill ${item.severity}`;
      sev.textContent = item.severity;

      head.appendChild(cat);
      head.appendChild(sev);

      const title = document.createElement('div');
      title.className = 'finding-title';
      title.textContent = item.title;

      const desc = document.createElement('p');
      desc.className = 'finding-desc';
      desc.textContent = item.description;

      li.appendChild(head);
      li.appendChild(title);
      li.appendChild(desc);

      if (item.matchedEvidence) {
        const ev = document.createElement('div');
        ev.className = 'finding-evidence';
        ev.textContent = `Evidence: ${item.matchedEvidence}`;
        li.appendChild(ev);
      }

      el.findingsList.appendChild(li);
    });

    // Embedded URLs in messages
    el.embeddedUrlsList.innerHTML = '';
    if (!isUrl && result.extractedUrls && result.extractedUrls.length > 0) {
      el.embeddedUrlsSection.hidden = false;
      result.extractedUrls.forEach((urlRes) => {
        const row = document.createElement('div');
        row.className = 'embedded-url-row';

        const urlText = document.createElement('span');
        urlText.className = 'embedded-url-text';
        urlText.textContent = urlRes.input;

        const meta = document.createElement('div');
        meta.className = 'embedded-url-meta';

        const badge = document.createElement('span');
        badge.className = `badge ${getBadgeClass(urlRes.classification)}`;
        badge.textContent = `${urlRes.classification} (${urlRes.score})`;

        const inspectBtn = document.createElement('button');
        inspectBtn.type = 'button';
        inspectBtn.className = 'btn btn-sm btn-outline';
        inspectBtn.textContent = 'Inspect URL';
        inspectBtn.addEventListener('click', () => {
          switchScannerMode('url');
          el.urlInput.value = urlRes.input;
          el.urlError.textContent = '';
          runUrlScan();
        });

        meta.appendChild(badge);
        meta.appendChild(inspectBtn);
        row.appendChild(urlText);
        row.appendChild(meta);
        el.embeddedUrlsList.appendChild(row);
      });
    } else {
      el.embeddedUrlsSection.hidden = true;
    }

    // Recommendations
    el.recommendationsList.innerHTML = '';
    (result.recommendations || []).forEach((rec) => {
      const li = document.createElement('li');
      li.textContent = rec;
      el.recommendationsList.appendChild(li);
    });

    // Honest disclaimer
    el.resultDisclaimer.textContent = result.disclaimer;
  }

  // Scan Actions
  function runMessageScan(saveToHistory = true) {
    el.messageError.textContent = '';
    const res = Detector.analyzeMessage(el.messageInput.value);
    if (!res.valid) {
      el.messageError.textContent = res.error;
      el.messageInput.focus();
      return;
    }
    if (saveToHistory) {
      Storage.saveScan(res);
      updateDashboardStats();
    }
    renderResult(res);
  }

  function runUrlScan(saveToHistory = true) {
    el.urlError.textContent = '';
    const res = Detector.analyzeUrl(el.urlInput.value);
    if (!res.valid) {
      el.urlError.textContent = res.error;
      el.urlInput.focus();
      return;
    }
    if (saveToHistory) {
      Storage.saveScan(res);
      updateDashboardStats();
    }
    renderResult(res);
  }

  function resetResultPanel() {
    state.lastResult = null;
    el.resultContent.hidden = true;
    el.resultEmpty.hidden = false;
  }

  // Copy Formatted Report
  async function copyCurrentReport() {
    if (!state.lastResult) return;
    const r = state.lastResult;
    const lines = [
      `ScamShield AI Report (${r.type.toUpperCase()})`,
      `Classification: ${r.classification}`,
      `Risk Score: ${r.score}/100`,
      `Summary: ${r.summary}`,
      `Input: ${r.input}`,
      '',
      'Findings:'
    ];
    r.findings.forEach((f, idx) => {
      lines.push(`${idx + 1}. [${f.severity.toUpperCase()}] ${f.title} — ${f.description}`);
    });
    lines.push('', `Note: ${r.disclaimer}`);

    const text = lines.join('\n');
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
      } else {
        const tmp = document.createElement('textarea');
        tmp.value = text;
        document.body.appendChild(tmp);
        tmp.select();
        document.execCommand('copy');
        document.body.removeChild(tmp);
      }
      showToast('Report copied to clipboard');
    } catch (_err) {
      showToast('Could not copy report automatically');
    }
  }

  // History Rendering & Controls
  function renderHistory() {
    const allItems = Storage.loadHistory();
    const query = state.historyQuery.trim().toLowerCase();

    const filtered = allItems.filter((item) => {
      const matchesClass =
        state.historyFilter === 'All' || item.classification === state.historyFilter;
      const matchesQuery =
        !query ||
        (item.fullInput || '').toLowerCase().includes(query) ||
        (item.topReason || '').toLowerCase().includes(query);
      return matchesClass && matchesQuery;
    });

    el.historyList.innerHTML = '';

    if (filtered.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'history-empty';
      empty.textContent =
        allItems.length === 0
          ? 'No scans saved yet. Analyze a message or URL to build your local history.'
          : 'No scans match the selected filter or search query.';
      el.historyList.appendChild(empty);
      return;
    }

    filtered.forEach((item) => {
      const row = document.createElement('article');
      row.className = 'history-item';

      const main = document.createElement('div');
      main.className = 'history-main';

      const metaRow = document.createElement('div');
      metaRow.className = 'history-meta-row';

      const typeBadge = document.createElement('span');
      typeBadge.className = 'type-pill';
      typeBadge.textContent = item.type === 'url' ? 'URL' : 'Message';

      const classBadge = document.createElement('span');
      classBadge.className = `badge ${getBadgeClass(item.classification)}`;
      classBadge.textContent = item.classification;

      const timeEl = document.createElement('span');
      timeEl.className = 'history-time';
      timeEl.textContent = formatTimestamp(item.timestamp);

      metaRow.appendChild(typeBadge);
      metaRow.appendChild(classBadge);
      metaRow.appendChild(timeEl);

      const preview = document.createElement('div');
      preview.className = 'history-preview';
      preview.textContent = item.inputPreview;

      const reason = document.createElement('div');
      reason.className = 'history-reason';
      reason.textContent = `Top signal: ${item.topReason}`;

      main.appendChild(metaRow);
      main.appendChild(preview);
      main.appendChild(reason);

      const actions = document.createElement('div');
      actions.className = 'history-item-actions';

      const scorePill = document.createElement('span');
      scorePill.className = 'score-pill';
      scorePill.textContent = `${item.score}/100`;

      const rerunBtn = document.createElement('button');
      rerunBtn.type = 'button';
      rerunBtn.className = 'btn btn-sm btn-outline';
      rerunBtn.textContent = 'Re-scan';
      rerunBtn.addEventListener('click', () => {
        switchView('scanner', item.type);
        if (item.type === 'url') {
          el.urlInput.value = item.fullInput;
          el.urlError.textContent = '';
          runUrlScan(false);
        } else {
          el.messageInput.value = item.fullInput;
          updateCharCount();
          el.messageError.textContent = '';
          runMessageScan(false);
        }
        showToast('Loaded scan from history');
      });

      const delBtn = document.createElement('button');
      delBtn.type = 'button';
      delBtn.className = 'btn btn-sm btn-danger-outline';
      delBtn.textContent = 'Delete';
      delBtn.addEventListener('click', () => {
        Storage.deleteScan(item.id);
        updateDashboardStats();
        renderHistory();
        showToast('Scan removed from history');
      });

      actions.appendChild(scorePill);
      actions.appendChild(rerunBtn);
      actions.appendChild(delBtn);

      row.appendChild(main);
      row.appendChild(actions);
      el.historyList.appendChild(row);
    });
  }

  function exportHistoryJson() {
    const data = Storage.loadHistory();
    if (data.length === 0) {
      showToast('No history to export yet');
      return;
    }
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `scamshield-history-${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
    showToast('Exported scan history as JSON');
  }

  function handleClearHistoryClick() {
    const items = Storage.loadHistory();
    if (items.length === 0) {
      showToast('History is already empty');
      return;
    }

    if (!state.clearConfirmPending) {
      state.clearConfirmPending = true;
      el.clearHistoryBtn.textContent = 'Confirm Clear All';
      el.clearHistoryBtn.classList.add('confirming');
      clearTimeout(state.clearConfirmTimer);
      state.clearConfirmTimer = setTimeout(() => {
        state.clearConfirmPending = false;
        el.clearHistoryBtn.textContent = 'Clear All';
        el.clearHistoryBtn.classList.remove('confirming');
      }, 4000);
      return;
    }

    clearTimeout(state.clearConfirmTimer);
    state.clearConfirmPending = false;
    el.clearHistoryBtn.textContent = 'Clear All';
    el.clearHistoryBtn.classList.remove('confirming');

    Storage.clearHistory();
    updateDashboardStats();
    renderHistory();
    showToast('All saved history cleared');
  }

  // Event Wiring
  function bindEvents() {
    el.mobileMenuBtn.addEventListener('click', () => {
      const isOpen = el.primaryNav.classList.toggle('open');
      el.mobileMenuBtn.setAttribute('aria-expanded', String(isOpen));
    });

    el.brandLink.addEventListener('click', (e) => {
      e.preventDefault();
      switchView('scanner', 'message');
    });

    el.navBtns.forEach((btn) => {
      btn.addEventListener('click', () => {
        switchView(btn.dataset.view, btn.dataset.mode);
      });
    });

    el.tabMessage.addEventListener('click', () => switchScannerMode('message'));
    el.tabUrl.addEventListener('click', () => switchScannerMode('url'));

    el.messageInput.addEventListener('input', () => {
      updateCharCount();
      if (el.messageError.textContent) el.messageError.textContent = '';
    });

    el.messageInput.addEventListener('keydown', (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
        e.preventDefault();
        runMessageScan();
      }
    });

    el.analyzeMessageBtn.addEventListener('click', () => runMessageScan());
    el.clearMessageBtn.addEventListener('click', () => {
      el.messageInput.value = '';
      el.messageError.textContent = '';
      updateCharCount();
      resetResultPanel();
    });

    el.urlInput.addEventListener('input', () => {
      if (el.urlError.textContent) el.urlError.textContent = '';
    });

    el.urlInput.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        runUrlScan();
      }
    });

    el.scanUrlBtn.addEventListener('click', () => runUrlScan());
    el.clearUrlBtn.addEventListener('click', () => {
      el.urlInput.value = '';
      el.urlError.textContent = '';
      resetResultPanel();
    });

    el.copyReportBtn.addEventListener('click', copyCurrentReport);

    el.filterPills.forEach((pill) => {
      pill.addEventListener('click', () => {
        state.historyFilter = pill.dataset.filter;
        el.filterPills.forEach((p) => p.classList.toggle('active', p === pill));
        renderHistory();
      });
    });

    el.historySearch.addEventListener('input', (e) => {
      state.historyQuery = e.target.value;
      renderHistory();
    });

    el.exportHistoryBtn.addEventListener('click', exportHistoryJson);
    el.clearHistoryBtn.addEventListener('click', handleClearHistoryClick);
  }

  // Initialize App
  function init() {
    renderSampleButtons();
    updateCharCount();
    updateDashboardStats();
    bindEvents();
  }

  init();
})();
