(() => {
  const STAGES = ['extract', 'crossexamine', 'linkmap', 'audit', 'verdict'];
  const TAB_ORDER = [
    'tab-intake', 'tab-dossier', 'tab-ledger', 'tab-timeline',
    'tab-matrix', 'tab-contradictions', 'tab-suspects', 'tab-validation', 'tab-query'
  ];
  const ANNOTATION_KEY = 'veritas_v4_annotations';
  const HISTORY_KEY = 'veritas_v4_run_history';

  const state = {
    cases: [],
    activeCaseId: null,
    activeCaseMeta: null,
    activeTab: 'tab-intake',
    evidence: [],
    expandedRecords: new Set([0]),
    parsed: null,
    health: null,
    spansMap: {},
    evidenceMap: {},
    running: false,
    abortRequested: false,
    primaryModel: '',
    stageResults: {},
    dossier: { extract: null, crossexamine: null, linkmap: null, audit: null, verdict: null },
    ledgerSort: { key: 'id', asc: true },
    expandedLedger: new Set(),
    clockDriftMode: false,
    annotations: JSON.parse(localStorage.getItem(ANNOTATION_KEY) || '{}'),
    undoStack: [],
    runHistory: JSON.parse(localStorage.getItem(HISTORY_KEY) || '[]'),
    flagCursor: -1,
    queryCount: 0
  };

  const el = {
    caseStamp: document.getElementById('caseStamp'),
    sourceHashVal: document.getElementById('sourceHashVal'),
    artifactHashVal: document.getElementById('artifactHashVal'),
    engineHealthVal: document.getElementById('engineHealthVal'),
    validationStatusBadge: document.getElementById('validationStatusBadge'),
    themeToggle: document.getElementById('themeToggle'),
    sourcePanelToggle: document.getElementById('sourcePanelToggle'),
    closeSourcePanelBtn: document.getElementById('closeSourcePanelBtn'),
    instrumentGrid: document.getElementById('instrumentGrid'),
    printBtn: document.getElementById('printBtn'),
    exportMdBtn: document.getElementById('exportMdBtn'),
    exportJsonBtn: document.getElementById('exportJsonBtn'),
    globalSearch: document.getElementById('globalSearch'),
    epistemicFilter: document.getElementById('epistemicFilter'),
    entityFilter: document.getElementById('entityFilter'),
    prevFlagBtn: document.getElementById('prevFlagBtn'),
    nextFlagBtn: document.getElementById('nextFlagBtn'),
    caseSelect: document.getElementById('caseSelect'),
    caseTitleInput: document.getElementById('caseTitleInput'),
    modeSelect: document.getElementById('modeSelect'),
    domainAdapterSelect: document.getElementById('domainAdapterSelect'),
    subjectTypeSelect: document.getElementById('subjectTypeSelect'),
    dropZone: document.getElementById('dropZone'),
    fileUploadInput: document.getElementById('fileUploadInput'),
    addRecordBtn: document.getElementById('addRecordBtn'),
    clearCaseBtn: document.getElementById('clearCaseBtn'),
    recordCountLbl: document.getElementById('recordCountLbl'),
    recordsContainer: document.getElementById('recordsContainer'),
    parsePreviewBtn: document.getElementById('parsePreviewBtn'),
    runAnalysisBtn: document.getElementById('runAnalysisBtn'),
    stopAnalysisBtn: document.getElementById('stopAnalysisBtn'),
    pipelineStatusMsg: document.getElementById('pipelineStatusMsg'),
    injectionAlertBox: document.getElementById('injectionAlertBox'),
    errorAlert: document.getElementById('errorAlert'),
    domainBannerBox: document.getElementById('domainBannerBox'),
    quarantinedPreviewBox: document.getElementById('quarantinedPreviewBox'),
    pvSpans: document.getElementById('pvSpans'),
    pvIds: document.getElementById('pvIds'),
    pvPeople: document.getElementById('pvPeople'),
    pvTimeline: document.getElementById('pvTimeline'),
    pvEntities: document.getElementById('pvEntities'),
    parseConditionFlags: document.getElementById('parseConditionFlags'),
    parseIdsPreview: document.getElementById('parseIdsPreview'),
    pvSchemaCount: document.getElementById('pvSchemaCount'),
    parseTaskChecklist: document.getElementById('parseTaskChecklist'),
    parseSchemaChecklist: document.getElementById('parseSchemaChecklist'),
    dossierEmpty: document.getElementById('dossierEmpty'),
    dossierContent: document.getElementById('dossierContent'),
    legalBoundaryBox: document.getElementById('legalBoundaryBox'),
    verdictDisposition: document.getElementById('verdictDisposition'),
    verdictFocus: document.getElementById('verdictFocus'),
    verdictLadderBar: document.getElementById('verdictLadderBar'),
    ladderMetaLine: document.getElementById('ladderMetaLine'),
    verdictHeadline: document.getElementById('verdictHeadline'),
    verdictSummary: document.getElementById('verdictSummary'),
    solvabilityAnswerVal: document.getElementById('solvabilityAnswerVal'),
    plainSummaryBox: document.getElementById('plainSummaryBox'),
    counterTheoryBox: document.getElementById('counterTheoryBox'),
    actVsIntentVal: document.getElementById('actVsIntentVal'),
    causeVsMannerVal: document.getElementById('causeVsMannerVal'),
    whyRungBox: document.getElementById('whyRungBox'),
    separateDetBox: document.getElementById('separateDetBox'),
    altRebuttalsBox: document.getElementById('altRebuttalsBox'),
    missingEvidenceBox: document.getElementById('missingEvidenceBox'),
    injectionFindingsBox: document.getElementById('injectionFindingsBox'),
    workedClockBox: document.getElementById('workedClockBox'),
    calStrength: document.getElementById('calStrength'),
    calFit: document.getElementById('calFit'),
    calCompleteness: document.getElementById('calCompleteness'),
    calAttribution: document.getElementById('calAttribution'),
    calIntent: document.getElementById('calIntent'),
    tickStrength: document.getElementById('tickStrength'),
    tickFit: document.getElementById('tickFit'),
    tickCompleteness: document.getElementById('tickCompleteness'),
    tickAttribution: document.getElementById('tickAttribution'),
    tickIntent: document.getElementById('tickIntent'),
    calibrationCriteriaNote: document.getElementById('calibrationCriteriaNote'),
    dossierSectionsHost: document.getElementById('dossierSectionsHost'),
    ledgerEmpty: document.getElementById('ledgerEmpty'),
    ledgerContent: document.getElementById('ledgerContent'),
    ledgerTableBody: document.getElementById('ledgerTableBody'),
    recoveredDocsWrap: document.getElementById('recoveredDocsWrap'),
    recoveredDocsBody: document.getElementById('recoveredDocsBody'),
    timelineEmpty: document.getElementById('timelineEmpty'),
    timelineContent: document.getElementById('timelineContent'),
    timelineIntervalBox: document.getElementById('timelineIntervalBox'),
    clockEngineTableWrap: document.getElementById('clockEngineTableWrap'),
    timelineRailHost: document.getElementById('timelineRailHost'),
    clockDriftToggle: document.getElementById('clockDriftToggle'),
    timelineMethodNote: document.getElementById('timelineMethodNote'),
    matrixEmpty: document.getElementById('matrixEmpty'),
    matrixContent: document.getElementById('matrixContent'),
    matrixTableWrap: document.getElementById('matrixTableWrap'),
    identityChainsHost: document.getElementById('identityChainsHost'),
    discriminatingPairsHost: document.getElementById('discriminatingPairsHost'),
    accessConflictsHost: document.getElementById('accessConflictsHost'),
    hypothesesContent: document.getElementById('hypothesesContent'),
    contradictionsEmpty: document.getElementById('contradictionsEmpty'),
    contradictionsContent: document.getElementById('contradictionsContent'),
    strictContradictionsHost: document.getElementById('strictContradictionsHost'),
    apparentContradictionsHost: document.getElementById('apparentContradictionsHost'),
    tensionsHost: document.getElementById('tensionsHost'),
    suspectsEmpty: document.getElementById('suspectsEmpty'),
    suspectsContent: document.getElementById('suspectsContent'),
    suspectsHost: document.getElementById('suspectsHost'),
    witnessTableBody: document.getElementById('witnessTableBody'),
    validationEmpty: document.getElementById('validationEmpty'),
    validationContent: document.getElementById('validationContent'),
    stabilityBtn: document.getElementById('stabilityBtn'),
    certStatusLabel: document.getElementById('certStatusLabel'),
    validationSummaryBody: document.getElementById('validationSummaryBody'),
    redTeamCaseBox: document.getElementById('redTeamCaseBox'),
    openFlagsHost: document.getElementById('openFlagsHost'),
    correctionsHost: document.getElementById('correctionsHost'),
    alternativeReadingsHost: document.getElementById('alternativeReadingsHost'),
    unresolvedHost: document.getElementById('unresolvedHost'),
    runStagesBody: document.getElementById('runStagesBody'),
    stabilityResultBox: document.getElementById('stabilityResultBox'),
    runDiffBox: document.getElementById('runDiffBox'),
    queryForm: document.getElementById('queryForm'),
    queryInput: document.getElementById('queryInput'),
    querySubmitBtn: document.getElementById('querySubmitBtn'),
    queryLog: document.getElementById('queryLog'),
    sourcePanelSub: document.getElementById('sourcePanelSub'),
    sourcePanelEmpty: document.getElementById('sourcePanelEmpty'),
    sourcePanelBody: document.getElementById('sourcePanelBody'),
    sourceEvidenceSummary: document.getElementById('sourceEvidenceSummary'),
    sourceContextList: document.getElementById('sourceContextList'),
    citingClaimsList: document.getElementById('citingClaimsList'),
    hoverTooltip: document.getElementById('hoverTooltip')
  };

  function esc(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }

  function safeStr(val, fallback = 'Not provided in submitted records.') {
    if (val === undefined || val === null) return fallback;
    const s = String(val).trim();
    if (!s || s.toLowerCase() === 'undefined' || s.toLowerCase() === 'null') return fallback;
    return s;
  }

  function asArr(val) {
    if (Array.isArray(val)) return val;
    if (val === undefined || val === null || val === '') return [];
    return [val];
  }

  function clockClass(status) {
    const c = String(status || '').toLowerCase();
    if (c.includes('verified')) return 'clock-verified';
    if (c.includes('drift')) return 'clock-drift';
    if (c.includes('untested')) return 'clock-untested';
    return 'clock-missing';
  }

  function setBinderCount(id, val) {
    const node = document.getElementById(id);
    if (node) node.textContent = String(val);
  }

  function switchTab(tabId) {
    if (!TAB_ORDER.includes(tabId)) return;
    state.activeTab = tabId;
    document.querySelectorAll('.folder-tab').forEach((btn) => {
      const on = btn.dataset.tab === tabId;
      btn.classList.toggle('active', on);
      btn.setAttribute('aria-selected', String(on));
    });
    document.querySelectorAll('.toc-link').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.tab === tabId);
    });
    document.querySelectorAll('.tab-panel').forEach((sec) => {
      sec.classList.toggle('active', sec.id === tabId);
    });
  }

  function epTagHtml(label) {
    const l = String(label || 'Unknown').toLowerCase();
    if (l.includes('verified')) return '<span class="ep-tag ep-fact">■ Verified fact</span>';
    if (l.includes('reported') || l.includes('claim')) return '<span class="ep-tag ep-claim">□ Reported claim</span>';
    if (l.includes('inference')) return '<span class="ep-tag ep-inference">◆ Inference</span>';
    if (l.includes('assumption') || l.includes('unverified')) return '<span class="ep-tag ep-assumption">▲ Assumption</span>';
    if (l.includes('contradict')) return '<span class="ep-tag ep-contradicted">× Contradicted</span>';
    return '<span class="ep-tag ep-unknown">○ Unknown</span>';
  }

  function citeChipsHtml(evidenceIds, spanIds) {
    const eChips = (Array.isArray(evidenceIds) ? evidenceIds : []).map((id) =>
      `<button type="button" class="cite-chip ev-chip" data-ev="${esc(id)}">${esc(id)}</button>`
    ).join('');
    const sChips = (Array.isArray(spanIds) ? spanIds : []).map((sid) =>
      `<button type="button" class="cite-chip span-chip" data-span="${esc(sid)}">${esc(sid)}</button>`
    ).join('');
    return `${eChips}${sChips}`;
  }

  function setStatusSeal(status) {
    el.validationStatusBadge.className = 'validation-seal';
    if (status === 'VALIDATED') {
      el.validationStatusBadge.classList.add('status-validated');
      el.validationStatusBadge.textContent = '■ Validated';
    } else if (String(status || '').includes('UNRESOLVED FLAGS')) {
      el.validationStatusBadge.classList.add('status-flags');
      el.validationStatusBadge.textContent = `▲ ${status}`;
    } else if (String(status || '').startsWith('VALIDATED WITH')) {
      el.validationStatusBadge.classList.add('status-flags');
      el.validationStatusBadge.textContent = `▲ ${status}`;
    } else if (status === 'FAILED VALIDATION') {
      el.validationStatusBadge.classList.add('status-failed');
      el.validationStatusBadge.textContent = '× Failed validation';
    } else {
      el.validationStatusBadge.classList.add('status-unrun');
      el.validationStatusBadge.textContent = '○ Unrun';
    }
  }

  function setError(msg) {
    if (!msg) {
      el.errorAlert.classList.add('hidden');
      el.errorAlert.textContent = '';
      return;
    }
    el.errorAlert.textContent = msg;
    el.errorAlert.classList.remove('hidden');
  }

  function tickScale(val) {
    const v = String(val || '').toLowerCase();
    let n = 1;
    if (v.includes('strong') || v.includes('complete') || v.includes('conclusive')) n = 4;
    else if (v.includes('moderate') || v.includes('partial')) n = 3;
    else if (v.includes('limited') || v.includes('tentative')) n = 2;
    else if (v.includes('weak') || v.includes('insufficient') || v.includes('unattributed')) n = 1;
    return '▪'.repeat(n) + '▫'.repeat(4 - n);
  }

  function initials(name) {
    const parts = String(name || 'XX').trim().split(/\s+/).filter(Boolean);
    if (parts.length >= 2) return (parts[0][0] + parts[parts.length - 1][0]).toUpperCase();
    return String(parts[0] || 'XX').slice(0, 2).toUpperCase();
  }

  async function init() {
    bindEvents();
    await Promise.all([loadHealth(), loadCases()]);
  }

  async function loadHealth() {
    try {
      const res = await fetch('/api/health');
      const data = await res.json();
      state.health = data;
      el.engineHealthVal.textContent = data.ok && data.hasApiKey ? `Ready (${data.projectId})` : 'Missing API key';
    } catch {
      el.engineHealthVal.textContent = 'Offline';
    }
  }

  async function loadCases() {
    try {
      const res = await fetch('/api/cases');
      state.cases = await res.json();
      el.caseSelect.innerHTML = state.cases.map((c) =>
        `<option value="${esc(c.id)}">${esc(c.title)} [${esc(c.badge)}]</option>`
      ).join('') + '<option value="__custom">Custom empty case</option>';
      if (state.cases.length > 0) {
        await selectCase(state.cases[0].id);
      }
    } catch {
      el.pipelineStatusMsg.textContent = 'Unable to load preset cases.';
    }
  }

  async function selectCase(caseId) {
    if (caseId === '__custom') {
      state.activeCaseId = null;
      state.activeCaseMeta = null;
      el.caseStamp.textContent = 'CUSTOM';
      el.caseTitleInput.value = 'Untitled Investigation';
      state.evidence = [{ title: 'Record #1', type: 'document', content: '' }];
    } else {
      const found = state.cases.find((c) => c.id === caseId);
      if (!found) return;
      state.activeCaseId = found.id;
      state.activeCaseMeta = found.requestedSchema ? { requestedSchema: found.requestedSchema } : null;
      const numMatch = found.title.match(/(\d{3})/);
      el.caseStamp.textContent = numMatch ? `CASE-${numMatch[1]}` : found.id.toUpperCase().slice(0, 12);
      el.caseTitleInput.value = found.title;
      state.evidence = found.evidence.map((e) => ({ ...e }));
    }
    state.expandedRecords = new Set([0]);
    renderRecords();
    resetOutputs();
    await runParsePreview();
  }

  function renderRecords() {
    const types = [
      ['document', 'Document'], ['statement', 'Statement'], ['access_log', 'Access log'],
      ['digital_log', 'Digital log'], ['email', 'Email / Report'], ['sms', 'SMS'], ['communication', 'Message']
    ];
    el.recordCountLbl.textContent = String(state.evidence.length);
    setBinderCount('cnt-intake', state.evidence.length);

    el.recordsContainer.innerHTML = state.evidence.map((r, i) => {
      const isOpen = state.expandedRecords.has(i);
      const lineCount = String(r.content || '').split(/\r?\n/).filter(Boolean).length;
      const charCount = String(r.content || '').length;
      return `
        <div class="binder-row ${isOpen ? 'open' : ''}" data-idx="${i}">
          <div class="binder-summary" tabindex="0" role="button" aria-expanded="${isOpen}">
            <span class="binder-num">${String(i + 1).padStart(2, '0')}</span>
            <span class="binder-title">${esc(r.title || `Record #${i + 1}`)}</span>
            <span class="binder-type">${esc(r.type || 'document')}</span>
            <span class="binder-stats">${lineCount}L · ${charCount}c</span>
            <span class="binder-chevron">${isOpen ? '▾' : '▸'}</span>
          </div>
          <div class="binder-drawer">
            <div class="record-item-bar">
              <input type="text" class="input-plain rec-title" value="${esc(r.title)}" placeholder="Record title" />
              <select class="select-plain rec-type">
                ${types.map(([v, l]) => `<option value="${v}" ${r.type === v ? 'selected' : ''}>${l}</option>`).join('')}
              </select>
              <button type="button" class="btn btn-sm rec-remove">Remove</button>
            </div>
            <textarea class="textarea-mono rec-content" placeholder="Paste verbatim record text...">${esc(r.content)}</textarea>
          </div>
        </div>`;
    }).join('');

    el.recordsContainer.querySelectorAll('.binder-row').forEach((row) => {
      const idx = Number(row.dataset.idx);
      const summary = row.querySelector('.binder-summary');
      const toggleRow = () => {
        if (state.expandedRecords.has(idx)) state.expandedRecords.delete(idx);
        else state.expandedRecords.add(idx);
        renderRecords();
      };
      summary.addEventListener('click', toggleRow);
      summary.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); toggleRow(); }
      });
      row.querySelector('.rec-title').addEventListener('input', (e) => {
        state.evidence[idx].title = e.target.value;
        row.querySelector('.binder-title').textContent = e.target.value || `Record #${idx + 1}`;
      });
      row.querySelector('.rec-type').addEventListener('change', (e) => {
        state.evidence[idx].type = e.target.value;
        row.querySelector('.binder-type').textContent = e.target.value;
      });
      row.querySelector('.rec-content').addEventListener('input', (e) => {
        state.evidence[idx].content = e.target.value;
      });
      row.querySelector('.rec-remove').addEventListener('click', () => {
        if (state.evidence.length <= 1 || confirm('Remove this submitted record?')) {
          state.evidence.splice(idx, 1);
          state.expandedRecords = new Set([0]);
          renderRecords();
          runParsePreview();
        }
      });
    });
  }

  async function runParsePreview() {
    const valid = state.evidence.filter((e) => e.content && e.content.trim());
    if (!valid.length) {
      el.pvSpans.textContent = '0';
      el.pvIds.textContent = '0';
      el.pvPeople.textContent = '0 / 0';
      el.pvTimeline.textContent = '0';
      el.parseConditionFlags.innerHTML = '';
      el.parseIdsPreview.innerHTML = '<div class="empty-note">Add records to inspect deterministic parse output.</div>';
      return;
    }
    try {
      const domainAdapter = el.domainAdapterSelect ? el.domainAdapterSelect.value : 'auto';
      const res = await fetch('/api/parse', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ evidence: valid, caseMeta: state.activeCaseMeta, domainAdapter })
      });
      const data = await res.json();
      if (!data.ok) return;
      state.parsed = data;
      state.spansMap = {};
      (data.spans || []).forEach((s) => { state.spansMap[s.id] = s; });
      state.evidenceMap = {};
      (data.sourceEvidenceItems || []).forEach((e) => { state.evidenceMap[e.id] = e; });

      el.sourceHashVal.textContent = (data.sourceHash || '').slice(0, 12);
      el.pvSpans.textContent = String(data.spans.length);
      el.pvIds.textContent = String(data.sourceEvidenceItems.length);
      el.pvPeople.textContent = `${data.sourceSuspects.length} / ${data.sourceWitnesses.length}`;
      el.pvTimeline.textContent = String(data.sourceTimelineRows.length);
      el.pvEntities.textContent = String((data.sourceEntities || []).length);

      const da = data.domainAdapter;
      if (da && el.domainBannerBox) {
        const lad = data.verdictLadderPreview || {};
        el.domainBannerBox.innerHTML = `<strong>Domain Adapter:</strong> ${esc(da.label)} (<code>${esc(da.id)}</code>) · <strong>Typed Claims:</strong> ${data.typedCaseSummary?.claimCount || 0} · <strong>Pre-Analysis Ladder:</strong> ${esc(lad.verdictRungLabel || '—')}${da.isGenericFallback ? `<br/><span class="ep-tag ep-assumption" style="margin-top:4px;">GENERIC FALLBACK CAUTION</span> ${esc(da.cautionNote)}` : ''}`;
        el.domainBannerBox.classList.remove('hidden');
      }

      const inj = data.injectionWarnings || [];
      if (inj.length) {
        el.injectionAlertBox.textContent = `PROMPT-INJECTION DEFENSE ACTIVE (${inj.length} warning): ${inj.map((w) => `[${w.spanId}] "${w.matchedPattern}"`).join(' · ')}. Case records are isolated as untrusted data.`;
        el.injectionAlertBox.classList.remove('hidden');
      } else {
        el.injectionAlertBox.classList.add('hidden');
      }

      const qClaims = data.quarantinedInjections || [];
      if (el.quarantinedPreviewBox) {
        if (qClaims.length || (data.duplicateDocumentVersions || []).length) {
          const parts = qClaims.map((q) => `<div><strong>${esc(q.claimId)} [${esc(q.sourceSpan)} · QUARANTINED REJECTED]:</strong> ${esc(q.text)}</div>`);
          (data.duplicateDocumentVersions || []).forEach((d) => parts.push(`<div><strong>CONFLICTING VERSION:</strong> ${esc(d.title)}</div>`));
          el.quarantinedPreviewBox.innerHTML = parts.join('');
          el.quarantinedPreviewBox.classList.remove('hidden');
        } else {
          el.quarantinedPreviewBox.classList.add('hidden');
        }
      }

      const flags = [
        `<span class="cond-flag ${data.timelineReliabilityRestricted ? 'warn' : ''}">Clock sync caveat: ${data.timelineReliabilityRestricted ? 'YES' : 'NO'}</span>`,
        `<span class="cond-flag ${data.hasCauseOfDeathUnknown ? 'warn' : ''}">CoD unknown: ${data.hasCauseOfDeathUnknown ? 'YES' : 'NO'}</span>`,
        `<span class="cond-flag">Metadata excluded: ${data.metadataCards.length}</span>`,
        `<span class="cond-flag">Provenance explicit: ${data.explicitProvenanceInSource ? 'YES' : 'DEFAULT'}</span>`,
        `<span class="cond-flag">Injection warnings: ${inj.length}</span>`
      ];
      el.parseConditionFlags.innerHTML = flags.join('');

      el.parseIdsPreview.innerHTML = data.sourceEvidenceItems.length
        ? data.sourceEvidenceItems.map((e) => `
          <button type="button" class="preserved-id-btn" data-ev="${esc(e.id)}">
            <span class="preserved-id-code">${esc(e.id)}</span>
            <span>${esc(e.title)}</span>
          </button>`).join('')
        : '<div class="empty-note">No E-xx evidence inventory items detected.</div>';

      el.parseIdsPreview.querySelectorAll('.preserved-id-btn').forEach((btn) => {
        btn.addEventListener('click', () => openSourcePanel('', btn.dataset.ev, ''));
      });

      el.parseTaskChecklist.innerHTML = (data.taskChecklist || []).map((c) =>
        `<span class="cond-flag">[${esc(c.id)}] ${esc(c.requirement)}</span>`
      ).join('');

      el.pvSchemaCount.textContent = String(data.requestedSections.length);
      el.parseSchemaChecklist.innerHTML = data.requestedSections.length
        ? data.requestedSections.map((s) => `<li>${esc(s)}</li>`).join('')
        : '<li class="muted-cell">No fixed report schema specified.</li>';

      const opts = ['<option value="all">All actors &amp; IDs</option>'];
      data.sourceEvidenceItems.forEach((e) => opts.push(`<option value="${esc(e.id)}">${esc(e.id)} (${esc(e.title)})</option>`));
      data.sourceSuspects.forEach((s) => opts.push(`<option value="${esc(s.name)}">${esc(s.name)}</option>`));
      el.entityFilter.innerHTML = opts.join('');
    } catch {}
  }

  function resetOutputs() {
    state.stageResults = {};
    state.dossier = { extract: null, crossexamine: null, linkmap: null, audit: null, verdict: null };
    state.primaryModel = '';
    state.expandedLedger.clear();
    setStatusSeal('UNRUN');
    el.artifactHashVal.textContent = 'unrun';
    el.printBtn.disabled = true;
    el.exportMdBtn.disabled = true;
    el.exportJsonBtn.disabled = true;
    el.stabilityBtn.disabled = true;
    el.stabilityResultBox.classList.add('hidden');
    el.timelineIntervalBox.classList.add('hidden');
    if (el.workedClockBox) { el.workedClockBox.classList.add('hidden'); el.workedClockBox.innerHTML = ''; }
    if (el.whyRungBox) { el.whyRungBox.classList.add('hidden'); el.whyRungBox.innerHTML = ''; }
    if (el.separateDetBox) { el.separateDetBox.classList.add('hidden'); el.separateDetBox.innerHTML = ''; }
    if (el.altRebuttalsBox) { el.altRebuttalsBox.classList.add('hidden'); el.altRebuttalsBox.innerHTML = ''; }
    if (el.missingEvidenceBox) { el.missingEvidenceBox.classList.add('hidden'); el.missingEvidenceBox.innerHTML = ''; }
    if (el.injectionFindingsBox) { el.injectionFindingsBox.classList.add('hidden'); el.injectionFindingsBox.innerHTML = ''; }
    if (el.dossierSectionsHost) el.dossierSectionsHost.innerHTML = '';
    if (el.strictContradictionsHost) el.strictContradictionsHost.innerHTML = '';
    if (el.apparentContradictionsHost) el.apparentContradictionsHost.innerHTML = '';
    if (el.tensionsHost) el.tensionsHost.innerHTML = '';
    if (el.suspectsHost) el.suspectsHost.innerHTML = '';
    if (el.openFlagsHost) el.openFlagsHost.innerHTML = '';
    if (el.correctionsHost) el.correctionsHost.innerHTML = '';
    setError('');
    STAGES.forEach((s) => setPipeState(s, 'idle', 'Idle', defaultStageMeta(s)));
    el.runStagesBody.innerHTML = '<tr><td colspan="5" class="muted-cell">No pipeline stages executed in this session.</td></tr>';
    el.runDiffBox.classList.add('hidden');

    ['dossier', 'ledger', 'timeline', 'matrix', 'contradictions', 'suspects', 'validation'].forEach((k) => {
      setBinderCount(`cnt-${k}`, '—');
    });

    el.dossierEmpty.classList.remove('hidden'); el.dossierContent.classList.add('hidden');
    el.ledgerEmpty.classList.remove('hidden'); el.ledgerContent.classList.add('hidden');
    el.timelineEmpty.classList.remove('hidden'); el.timelineContent.classList.add('hidden');
    el.matrixEmpty.classList.remove('hidden'); el.matrixContent.classList.add('hidden');
    el.contradictionsEmpty.classList.remove('hidden'); el.contradictionsContent.classList.add('hidden');
    el.suspectsEmpty.classList.remove('hidden'); el.suspectsContent.classList.add('hidden');
    el.validationEmpty.classList.remove('hidden'); el.validationContent.classList.add('hidden');
  }

  function defaultStageMeta(s) {
    return {
      extract: 'Verbatim spans & custody',
      crossexamine: 'Timeline, drift & conflicts',
      linkmap: 'Hypotheses & matrix',
      audit: 'Distinct strong model',
      verdict: '3-round hash-locked audit'
    }[s];
  }

  function setPipeState(stage, cls, stateText, metaText) {
    const row = document.querySelector(`.pipe-row[data-stage="${stage}"]`);
    const st = document.getElementById(`pstate-${stage}`);
    const mt = document.getElementById(`pmeta-${stage}`);
    if (!row || !st || !mt) return;
    row.className = `pipe-row ${cls === 'idle' ? '' : cls}`;
    st.textContent = stateText;
    if (metaText) mt.textContent = metaText;
  }

  async function runAnalysis() {
    const valid = state.evidence.filter((e) => e.content && e.content.trim());
    if (!valid.length) {
      setError('Add at least one text record before running analysis.');
      return;
    }
    setError('');
    resetOutputs();
    await runParsePreview();

    state.running = true;
    state.abortRequested = false;
    el.runAnalysisBtn.classList.add('hidden');
    el.stopAnalysisBtn.classList.remove('hidden');

    const caseTitle = el.caseTitleInput.value.trim() || 'Untitled Investigation';
    const mode = el.modeSelect.value;

    try {
      el.pipelineStatusMsg.textContent = 'Stage 1/5: Extractor indexing verbatim spans and custody gaps...';
      setPipeState('extract', 'running', 'Running', 'Extracting spans');
      const s1 = await callStage('extract', { caseTitle, mode, evidence: valid, caseMeta: state.activeCaseMeta });
      state.primaryModel = s1.model;
      state.stageResults.extract = s1;
      state.dossier.extract = s1.data;
      if (Array.isArray(s1.sourceSpans)) {
        state.spansMap = {};
        s1.sourceSpans.forEach((sp) => { state.spansMap[sp.id] = sp; });
      }
      setPipeState('extract', 'done', s1.validationStatus, `${s1.model} · ${s1.latencyMs}ms`);
      renderStage1();

      if (state.abortRequested) return;
      el.pipelineStatusMsg.textContent = 'Stage 2/5: Cross-Examiner auditing chronology, clock drift, and conflicts...';
      setPipeState('crossexamine', 'running', 'Running', 'Auditing sequence');
      const s2 = await callStage('crossexamine', { caseTitle, mode: s1.data.detectedMode || mode, evidence: valid, caseMeta: state.activeCaseMeta, previous: { extract: s1.data } });
      state.stageResults.crossexamine = s2;
      state.dossier.crossexamine = s2.data;
      setPipeState('crossexamine', 'done', s2.validationStatus, `${s2.model} · ${s2.latencyMs}ms`);
      renderStage2();

      if (state.abortRequested) return;
      el.pipelineStatusMsg.textContent = 'Stage 3/5: Mechanism Analyst checking hypotheses against safety rules...';
      setPipeState('linkmap', 'running', 'Running', 'Testing safeguards');
      const s3 = await callStage('linkmap', { caseTitle, mode: s1.data.detectedMode || mode, evidence: valid, caseMeta: state.activeCaseMeta, previous: { extract: s1.data, crossexamine: s2.data } });
      state.stageResults.linkmap = s3;
      state.dossier.linkmap = s3.data;
      setPipeState('linkmap', 'done', s3.validationStatus, `${s3.model} · ${s3.latencyMs}ms`);
      renderStage3();

      if (state.abortRequested) return;
      el.pipelineStatusMsg.textContent = 'Stage 4/5: Distinct strong Adversary attacking draft claims...';
      setPipeState('audit', 'running', 'Running', 'Adversary attacking');
      const s4 = await callStage('audit', { caseTitle, mode: s1.data.detectedMode || mode, primaryModel: state.primaryModel, evidence: valid, caseMeta: state.activeCaseMeta, previous: { extract: s1.data, crossexamine: s2.data, linkmap: s3.data } });
      state.stageResults.audit = s4;
      state.dossier.audit = s4.data;
      setPipeState('audit', 'done', s4.distinctAdversarialModel ? 'Distinct' : s4.validationStatus, `${s4.model} · ${s4.latencyMs}ms`);

      if (state.abortRequested) return;
      el.pipelineStatusMsg.textContent = 'Stage 5/5: Compiling dossier, repairing flagged fields, and verifying SHA-256...';
      setPipeState('verdict', 'running', 'Running', 'Hash re-audit');
      const s5 = await callStage('verdict', { caseTitle, mode: s1.data.detectedMode || mode, evidence: valid, caseMeta: state.activeCaseMeta, previous: { extract: s1.data, crossexamine: s2.data, linkmap: s3.data, audit: s4.data } });
      state.stageResults.verdict = s5;
      state.dossier.verdict = s5.data;

      const vStat = s5.validationStatus || 'FAILED VALIDATION';
      setPipeState('verdict', vStat.startsWith('VALIDATED') ? 'done' : 'error', vStat, `${s5.model} · R${s5.repairRounds}`);
      setStatusSeal(vStat);
      el.artifactHashVal.textContent = (s5.shippedArtifactHash || '').slice(0, 12);

      renderStage5(s5);
      renderValidationReport(s5);
      recordRunHistory(caseTitle, s5);

      el.printBtn.disabled = false;
      el.exportMdBtn.disabled = false;
      el.exportJsonBtn.disabled = false;
      el.stabilityBtn.disabled = false;
      el.pipelineStatusMsg.textContent = `Completed (${vStat}). Dossier hash verified.`;
      switchTab('tab-dossier');
    } catch (err) {
      if (!state.abortRequested) {
        setError(err.message || 'Pipeline halted.');
        setStatusSeal('FAILED VALIDATION');
        el.pipelineStatusMsg.textContent = 'Halted due to validation error.';
        STAGES.forEach((s) => {
          const st = document.getElementById(`pstate-${s}`);
          if (st && st.textContent === 'Running') setPipeState(s, 'error', 'Failed', 'Rejected by validator');
        });
      }
    } finally {
      state.running = false;
      el.runAnalysisBtn.classList.remove('hidden');
      el.stopAnalysisBtn.classList.add('hidden');
    }
  }

  async function callStage(stage, payload) {
    const subjectType = el.subjectTypeSelect ? el.subjectTypeSelect.value : 'fictional';
    const domainAdapter = el.domainAdapterSelect ? el.domainAdapterSelect.value : 'auto';
    const res = await fetch('/api/agent/stage', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ stage, subjectType, domainAdapter, ...payload })
    });
    const json = await res.json();
    if (!res.ok || !json.ok) {
      throw new Error(json.error || `Stage ${stage} rejected.`);
    }
    return json;
  }

  function renderStage1() {
    const ex = state.dossier.extract;
    if (!ex) return;
    (ex.evidenceLedger || []).forEach((item) => {
      state.evidenceMap[item.id] = { ...(state.evidenceMap[item.id] || {}), ...item };
    });

    el.ledgerEmpty.classList.add('hidden'); el.ledgerContent.classList.remove('hidden');
    setBinderCount('cnt-ledger', (ex.evidenceLedger || []).length);
    renderLedgerTable();

    const recs = ex.recoveredDocuments || [];
    if (recs.length) {
      el.recoveredDocsWrap.classList.remove('hidden');
      el.recoveredDocsBody.innerHTML = recs.map((r) => `
        <tr>
          <td><strong>${esc(r.title)}</strong></td>
          <td>${esc(r.headersAndMetadata || '—')}<br/><span class="mono-sm">Recipient: ${esc(r.recipientStatus || '—')} | Consistency: ${esc(r.internalConsistency || '—')}</span></td>
          <td>${esc(r.authenticityAssessment)}</td>
          <td>${esc(r.relevanceAssessment)}${r.candidateMatches ? `<div class="mono-sm" style="margin-top:3px;">Candidate match check: ${esc(r.candidateMatches)}</div>` : ''}</td>
          <td>${esc(r.reliabilityAssessment)}</td>
          <td>${citeChipsHtml([], r.spanIds)}</td>
        </tr>`).join('');
    } else {
      el.recoveredDocsWrap.classList.add('hidden');
    }

    el.suspectsEmpty.classList.add('hidden'); el.suspectsContent.classList.remove('hidden');
    const susp = ex.suspectProfiles || [];
    const wits = ex.witnessAssessments || [];
    setBinderCount('cnt-suspects', `${susp.length}/${wits.length}`);

    const elims = state.parsed?.eliminations || [];
    const disps = state.dossier.verdict?.suspectDispositions || [];
    renderSuspectCards(susp, elims, disps);

    el.witnessTableBody.innerHTML = wits.map((w) => `
      <tr>
        <td><strong>${esc(w.witness)}</strong>${w.accountType ? `<br/><span class="mono-sm">${esc(w.accountType)}</span>` : ''}</td>
        <td><span class="mono-sm">${esc(w.vantagePoint || '—')}</span><br/><span class="mono-sm">Time: ${esc(w.observationTime || '—')} · Certainty: ${esc(w.certaintyLanguage || '—')}</span></td>
        <td><span class="mono">${esc(w.reliability)}</span>${w.potentialBias ? `<br/><span class="mono-sm">Bias: ${esc(w.potentialBias)}</span>` : ''}</td>
        <td>${esc(w.couldObserve)}</td>
        <td>${esc(w.couldNotObserve)}</td>
        <td>${esc(w.corroborationStatus)}</td>
        <td>${citeChipsHtml([], w.spanIds)}</td>
      </tr>`).join('');
  }

  function renderSuspectCards(susp, elims, disps) {
    const detCards = state.stageResults.verdict?.suspectCards || state.parsed?.suspectCards || [];
    const normSus = (x) => String(x || '').toLowerCase()
      .replace(/^suspect\s+[a-z]\s*[—–\-:]\s*/i, '')
      .replace(/\|.*$/, '')
      .replace(/\s+/g, ' ')
      .trim();
    const matchSus = (a, b) => {
      const na = normSus(a), nb = normSus(b);
      if (!na || !nb) return false;
      return na === nb || (na.length >= 4 && nb.length >= 4 && (na.includes(nb) || nb.includes(na)));
    };
    const list = (Array.isArray(susp) && susp.length) ? susp : detCards;
    el.suspectsHost.innerHTML = (list || []).map((s) => {
      const dMatch = (disps || []).find((d) => matchSus(d.name, s.name));
      const eMatch = (elims || []).find((e) => matchSus(e.name, s.name));
      const cMatch = (detCards || []).find((c) => matchSus(c.name, s.name));
      const rawGrade = String(eMatch?.grade || cMatch?.clearanceGrade || (dMatch?.disposition === 'CLEARED' ? 'cleared' : (dMatch?.disposition === 'ACTIVE_SUSPECT' ? 'not cleared' : 'indeterminate'))).toLowerCase();
      const grade = ['cleared', 'probably cleared', 'not cleared', 'indeterminate'].includes(rawGrade) ? rawGrade : 'indeterminate';
      const badgeCls = grade === 'cleared' ? 'cleared' : (grade === 'probably cleared' ? 'probably-cleared' : (grade === 'not cleared' ? 'active' : 'insufficient'));
      const badgeText = grade.toUpperCase();
      const clkStat = safeStr(eMatch?.clockStatus || cMatch?.clockStatus, 'not provided');
      const clearNote = safeStr(dMatch?.clearanceEvidence || eMatch?.weakeningNote || cMatch?.clearanceBasis, 'Absence of positive clearance is not elimination.');
      const evIds = (eMatch?.evidenceIds?.length ? eMatch.evidenceIds : (dMatch?.evidenceIds?.length ? dMatch.evidenceIds : s.evidenceIds)) || [];
      const spIds = (eMatch?.spanIds?.length ? eMatch.spanIds : (dMatch?.spanIds?.length ? dMatch.spanIds : s.spanIds)) || [];
      const supTxt = safeStr(s.supportingEvidence || s.supporting || cMatch?.supporting, 'None established in submitted records.');
      const weakTxt = safeStr(s.weakeningEvidence || s.weakening || cMatch?.weakening, clearNote);
      const circTxt = safeStr(s.circumstantialEvidence || s.circumstantial || cMatch?.circumstantial, 'None stated.');
      const unkTxt = safeStr(s.unknowns || s.unknown || cMatch?.unknown, 'Full verification pending independent records.');
      const chgTxt = safeStr(s.whatWouldChangeAssessment || eMatch?.whatWouldChange || cMatch?.whatWouldChange, 'Independent calibrated telemetry confirming physical location.');
      return `
      <article class="suspect-record">
        <div class="suspect-head">
          <div class="suspect-id-wrap">
            <span class="monogram-stamp">${esc(initials(s.name))}</span>
            <div>
              <h3>${esc(safeStr(s.name))} <span class="elim-badge ${badgeCls}">${esc(badgeText)}</span> <span class="clock-pill ${clockClass(clkStat)}">Clock: ${esc(clkStat)}</span></h3>
              <div class="mono-sm">${esc(safeStr(s.role || s.code, 'Subject in record'))}</div>
            </div>
          </div>
          <div>${citeChipsHtml(evIds, spIds)}</div>
        </div>
        <div class="suspect-buckets">
          <div class="bucket-box"><h4>Supporting evidence</h4>${esc(supTxt)}</div>
          <div class="bucket-box"><h4>Weakening &amp; Clearance Grade Basis</h4>${esc(weakTxt)}<br/><span class="mono-sm">Basis: ${esc(clearNote)}</span></div>
          <div class="bucket-box"><h4>Circumstantial evidence</h4>${esc(circTxt)}</div>
          <div class="bucket-box"><h4>Unknowns</h4>${esc(unkTxt)}</div>
          <div class="bucket-box full"><h4>What would change clearance grade</h4>${esc(chgTxt)}</div>
        </div>
      </article>`;
    }).join('');
  }

  function renderLedgerTable() {
    const ex = state.dossier.extract;
    if (!ex) return;
    const rows = [...(ex.evidenceLedger || [])];
    const { key, asc } = state.ledgerSort;
    rows.sort((a, b) => {
      const av = String(a[key] ?? '').toLowerCase();
      const bv = String(b[key] ?? '').toLowerCase();
      return asc ? av.localeCompare(bv) : bv.localeCompare(av);
    });

    el.ledgerTableBody.innerHTML = rows.map((r) => {
      const expanded = state.expandedLedger.has(r.id);
      const qr = r.qualityRubric || {};
      const ind = (state.parsed?.evidenceIndependence || []).find((x) => x.id === r.id) || {};
      return `
        <tr class="ledger-main-row" data-id="${esc(r.id)}" style="cursor:pointer;">
          <td class="mono-strong">${esc(r.id)}</td>
          <td>${esc(r.description)}</td>
          <td class="mono">${esc(r.reliability)}</td>
          <td class="mono">${esc(ind.integrity || r.integrityStatus)}</td>
          <td class="mono">${(ind.independentCorroborationIds || []).length ? `${ind.independentCorroborationIds.length} ind. (${ind.independentCorroborationIds.join(', ')})` : (r.corroborated ? 'Corroborated' : 'Uncorroborated')}</td>
          <td class="mono">${esc(ind.chainOfCustody || r.custodian || 'not provided')}</td>
          <td>${esc(ind.verificationCriteria || r.verificationNeeded)}</td>
        </tr>
        ${expanded ? `
        <tr class="expand-row">
          <td colspan="7">
            <div class="rubric-strip">
              <span class="rubric-pill">Provenance: ${esc(ind.provenance || qr.provenance || 'not provided')}</span>
              <span class="rubric-pill">Integrity: ${esc(ind.integrity || qr.integrity || r.integrityStatus)}</span>
              <span class="rubric-pill">Custody: ${esc(ind.chainOfCustody || qr.custody || 'not provided')}</span>
              <span class="rubric-pill">Clock: ${esc(ind.clockReliability || 'not provided')}</span>
              <span class="rubric-pill">System Group: ${esc(ind.systemIndependenceGroup || 'not provided')}</span>
              <span class="rubric-pill">Custodian Group: ${esc(ind.custodianIndependenceGroup || 'not provided')}</span>
            </div>
            <div><strong>Independent Corroboration (distinct systems &amp; custodians only):</strong> <code>${(ind.independentCorroborationIds || []).join(', ') || 'None'}</code></div>
            <div><strong>Provenance:</strong> Date: <code>${esc(r.collectionDate || 'not provided')}</code> · Method: <code>${esc(r.collectionMethod || 'not provided')}</code> · Custodian: <code>${esc(r.custodian || 'not provided')}</code></div>
            <div><strong>Chain-of-custody gaps:</strong> ${esc(r.chainOfCustodyGaps)}</div>
            <div><strong>Stated in source:</strong> <span class="mono">${esc(safeStr(r.statedInSource))}</span></div>
            <div><strong>Inferred by Veritas:</strong> ${esc(safeStr(r.inferredByVeritas, 'None'))}</div>
            <div style="margin-top:6px;">${citeChipsHtml([r.id], r.spanIds)}</div>
          </td>
        </tr>` : ''}`;
    }).join('');

    el.ledgerTableBody.querySelectorAll('.ledger-main-row').forEach((tr) => {
      tr.addEventListener('click', () => {
        const id = tr.dataset.id;
        if (state.expandedLedger.has(id)) state.expandedLedger.delete(id);
        else state.expandedLedger.add(id);
        renderLedgerTable();
      });
    });
  }

  function renderStage2() {
    const ce = state.dossier.crossexamine;
    if (!ce) return;
    el.timelineEmpty.classList.add('hidden'); el.timelineContent.classList.remove('hidden');
    const tl = ce.timeline || [];
    setBinderCount('cnt-timeline', tl.length);
    renderTimelineRail();

    el.contradictionsEmpty.classList.add('hidden'); el.contradictionsContent.classList.remove('hidden');
    const cs = ce.contradictions || [];
    const ts = ce.tensions || [];
    setBinderCount('cnt-contradictions', `${cs.length}/${ts.length}`);

    el.strictContradictionsHost.innerHTML = cs.length
      ? cs.map((c) => {
        const innAlt = Array.isArray(c.innocentAlternatives) && c.innocentAlternatives.length ? c.innocentAlternatives.join('; ') : 'Innocent misremembering or non-inculpatory shared/authorized access.';
        return `
        <div class="conflict-row">
          <div class="report-entry-head">
            <strong>${esc(safeStr(c.id))} · ${esc(safeStr(c.title))} [${esc(safeStr(c.type, 'Contradiction'))}]</strong>
            <span class="ep-tag ep-contradicted">× ${esc(safeStr(c.isGenuine, 'Yes'))} · Resolvable: ${c.resolvable ? 'Yes' : 'No'}</span>
          </div>
          <div class="conflict-quotes">
            <div class="stated-quote"><span class="block-cap">${esc(safeStr(c.sourceA))} ${c.spanIdA ? `[${esc(c.spanIdA)}]` : ''}</span>${esc(safeStr(c.claimA))}</div>
            <div class="stated-quote"><span class="block-cap">${esc(safeStr(c.sourceB))} ${c.spanIdB ? `[${esc(c.spanIdB)}]` : ''}</span>${esc(safeStr(c.claimB))}</div>
          </div>
          <div class="mono-sm" style="margin-bottom:4px;"><strong>Innocent alternatives:</strong> ${esc(innAlt)}</div>
          <div class="mono-sm">Remaining uncertainty: ${esc(safeStr(c.whatRemainsUncertain))} ${citeChipsHtml(c.evidenceIds, [c.spanIdA, c.spanIdB].filter(Boolean))}</div>
        </div>`;
      }).join('')
      : '<div class="empty-note">No strict cross-source or multi-point contradictions detected.</div>';

    el.tensionsHost.innerHTML = ts.length
      ? `<div class="table-wrap"><table class="data-table"><thead><tr><th>Entity</th><th>Statement</th><th>Role / Counter-Context</th><th>Analytical Explanation</th><th>Citations</th></tr></thead><tbody>` +
        ts.map((t) => `
          <tr>
            <td><strong>${esc(t.personOrEntity)}</strong></td>
            <td class="mono">${esc(t.statementClaim)}</td>
            <td>${esc(t.counterContext)}</td>
            <td>${esc(t.explanation)}</td>
            <td>${citeChipsHtml(t.evidenceIds, t.spanIds)}</td>
          </tr>`).join('') + `</tbody></table></div>`
      : '<div class="empty-note">No role/statement tensions recorded.</div>';

    const iaApparent = ce.timelineIntervalAnalysis?.apparentContradictionsResolved || [];
    const llmApparent = ce.apparentContradictions || [];
    const appCombined = [
      ...llmApparent.map((ac) => ({ title: ac.title, sub: ac.assumptionUsed, body: ac.resolutionExplanation })),
      ...iaApparent.map((ac) => ({ title: 'Clock-Drift Ordering Resolution', sub: `${ac.rawConflict} | Assumption: ${ac.assumption}`, body: ac.resolution }))
    ];
    setBinderCount('cnt-contradictions', `${cs.length}/${appCombined.length}/${ts.length}`);
    if (el.apparentContradictionsHost) {
      el.apparentContradictionsHost.innerHTML = appCombined.length
        ? appCombined.map((ac) => `<div class="conflict-row"><strong>${esc(ac.title)}</strong><div class="mono-sm">${esc(ac.sub)}</div><p class="prose-block" style="margin:4px 0 0;font-size:13px;">${esc(ac.body)}</p></div>`).join('')
        : '<div class="empty-note">No apparent contradictions requiring clock-drift assumption resolution.</div>';
    }
  }

  function renderTimelineRail() {
    const ce = state.dossier.crossexamine;
    if (!ce) return;

    const ia = ce.timelineIntervalAnalysis || state.parsed?.timelineIntervalPreview;
    if (ia) {
      el.timelineIntervalBox.classList.remove('hidden');
      const invCount = (ia.invertiblePairs || []).length;
      const conv = ia.crossSourceConvergences || [];
      el.timelineIntervalBox.innerHTML = `
        <div>
          <strong>Clock &amp; Interval Engine (<code>corrected = raw + correction</code>):</strong> ${invCount} overlapping pair(s), ${conv.length} cross-source convergence(s).<br/>
          <span class="mono-sm">${conv.length ? conv.map((c) => `${esc(c.eventA)} &hArr; ${esc(c.eventB)} (Δ${c.deltaSec}s)`).join('<br/>') : ((ia.invertiblePairs || []).slice(0, 3).map((p) => `${esc(p.eventA)} <-> ${esc(p.eventB)}`).join(' | ') || 'No overlapping intervals detected.')}</span>
        </div>
        <div>
          <strong>Rule-Out Scope &amp; Stability:</strong><br/>
          <span class="mono-sm">Can rule out: ${esc((ia.canRuleOut || []).join(' '))}<br/>Cannot rule out: ${esc((ia.cannotRuleOut || []).join(' '))}</span>
        </div>`;

      if (el.workedClockBox) {
        const wLines = asArr(ia.workedLines?.length ? ia.workedLines : state.parsed?.workedClockLines);
        const wwd = ia.withAndWithoutDrift || state.parsed?.withAndWithoutDrift || {};
        const sWarn = asArr(ia.stabilityWarnings);
        if (wLines.length || wwd.conclusionsWithoutCorrection || wwd.conclusionsWithCorrection) {
          el.workedClockBox.classList.remove('hidden');
          el.workedClockBox.innerHTML = `
            <div class="v7-panel-head">
              <h3 class="v7-panel-title">Worked Clock Corrections &amp; Drift Impact</h3>
              <span class="clock-pill ${wLines.length ? 'clock-drift' : 'clock-verified'}">${wLines.length} worked device calculation(s)</span>
            </div>
            ${wLines.length ? wLines.map((w) => `<div class="v7-worked-line">${esc(safeStr(w.workedLine))}</div>`).join('') : '<div class="mono-sm">No measured clock offsets require numeric shift.</div>'}
            <div class="v7-grid-2" style="margin-top:8px;">
              <div class="v7-subcard"><div class="v7-subcard-lbl">Conclusion Without Correction</div>${esc(safeStr(wwd.conclusionsWithoutCorrection))}</div>
              <div class="v7-subcard"><div class="v7-subcard-lbl">Conclusion With Correction</div>${esc(safeStr(wwd.conclusionsWithCorrection))}</div>
            </div>
            ${sWarn.length ? `<div class="mono-sm" style="margin-top:6px;"><strong>Drift-Stability Assumptions:</strong> ${esc(sWarn.join(' | '))}</div>` : ''}`;
        }
      }

      if (el.clockEngineTableWrap && Array.isArray(ia.intervals) && ia.intervals.length) {
        el.clockEngineTableWrap.classList.remove('hidden');
        el.clockEngineTableWrap.innerHTML = `<table class="data-table"><thead><tr><th>Raw Time</th><th>Device / System</th><th>Correction</th><th>Corrected Interval</th><th>Clock Reliability &amp; Timing</th><th>Event</th></tr></thead><tbody>` +
          ia.intervals.map((iv) => `
            <tr>
              <td class="mono">${esc(safeStr(iv.rawTime || iv.time))}</td>
              <td>${esc(safeStr(iv.device))}</td>
              <td class="mono">${iv.correctionSeconds > 0 ? `+${iv.correctionSeconds}s` : `${iv.correctionSeconds || 0}s`}</td>
              <td class="mono-strong">${esc(safeStr(iv.windowLabel))}</td>
              <td class="mono-sm"><span class="clock-pill ${clockClass(iv.clockReliability)}">${esc(safeStr(iv.clockReliability, 'not provided'))}</span> (${esc(safeStr(iv.measurementTiming, 'standard'))})</td>
              <td>${esc(safeStr(iv.event))}</td>
            </tr>`).join('') + `</tbody></table>`;
      }
    }

    const rows = ce.timeline || [];
    el.timelineRailHost.innerHTML = rows.map((t) => {
      const driftWarn = state.clockDriftMode && (t.canInvertOrder || String(t.timeReliability).toLowerCase() !== 'reliable');
      const statusLower = String(t.status || '').toLowerCase();
      const isConfirmed = statusLower === 'confirmed' || String(t.eventReliability || '').toLowerCase().includes('confirmed');
      const isGap = String(t.event || '').toLowerCase().includes('gap') || String(t.event || '').toLowerCase().includes('offline') || String(t.event || '').toLowerCase().includes('disabled');
      const stateCls = `${isConfirmed ? 'confirmed' : ''} ${isGap ? 'gap' : ''} ${driftWarn ? 'drift-invert' : ''}`.trim();

      return `
        <article class="chrono-item ${stateCls}">
          <div class="chrono-time-pin">${esc(t.recordedTime)}</div>
          <span class="chrono-dot" aria-hidden="true"></span>
          <div class="chrono-head">
            <h3 class="chrono-title">${esc(t.event)}</h3>
            ${epTagHtml(isConfirmed ? 'Verified fact' : (statusLower === 'disputed' ? 'Contradicted' : 'Reported claim'))}
          </div>
          <div class="drift-bracket">
            <span class="drift-bar" aria-hidden="true"></span>
            <span>Uncertainty: ${esc(t.uncertaintyRange || 'Unverified')} · Basis: ${esc(t.provisionalReason || t.timeReliability)}${driftWarn ? ' · [ORDER SENSITIVE TO CLOCK DRIFT]' : ''}</span>
          </div>
          <div class="dual-treatment" style="margin-top:6px;">
            <div class="stated-quote"><span class="block-cap">Stated in source (${esc(t.source)})</span>${esc(t.statedInSource)}</div>
            <div class="inferred-margin"><span class="block-cap">Inferred by Veritas · ${esc(t.corroboration)}</span>${esc(t.inferredByVeritas)}</div>
          </div>
          <div style="margin-top:6px;">${citeChipsHtml(t.evidenceIds, t.spanIds)}</div>
        </article>`;
    }).join('');
  }

  function renderStage3() {
    const lm = state.dossier.linkmap;
    if (!lm) return;

    const hypos = lm.hypotheses || [];
    const matrix = lm.evidenceMatrix || [];
    setBinderCount('cnt-matrix', `${matrix.length}×${hypos.length}`);

    el.hypothesesContent.innerHTML = hypos.map((h) => `
      <div class="hypo-block">
        <div class="report-entry-head">
          <h3 class="report-entry-title">${esc(h.id || '')}${h.categoryCode ? ` [Cat. ${esc(h.categoryCode)}]` : ''} · ${esc(h.title)}</h3>
          <span class="ep-tag ep-inference">${esc(h.status)} · Support: ${esc(h.evidenceSupport)} · Attribution: ${esc(h.attributionCertainty)}</span>
        </div>
        <p class="prose-block">${esc(h.summary)}</p>
        <div class="hypo-grid">
          <div class="stated-quote"><span class="block-cap">Against / Weakening Evidence</span>${esc(h.weakeningEvidence)}</div>
          <div class="inferred-margin"><span class="block-cap">Missing &amp; Discriminating Evidence</span>Missing: ${esc(h.missingEvidence)}<br/>Discriminating test: ${esc(h.discriminatingEvidence)}</div>
        </div>
        <div style="margin-top:8px;">${citeChipsHtml(h.supportingEvidenceIds, h.supportingSpanIds)}</div>
      </div>`).join('');

    const chains = (state.parsed?.identityChains && state.parsed.identityChains.length) ? state.parsed.identityChains : (lm.identityChains || []);
    if (el.identityChainsHost) {
      el.identityChainsHost.innerHTML = chains.length
        ? chains.map((ch) => {
          const sysCnt = ch.independentSystemCount || new Set((ch.links || []).map((l) => l.systemGroup).filter(Boolean)).size;
          return `
          <div class="chain-card">
            <div class="chain-card-head">
              <strong>${esc(ch.suspect)}</strong>
              <span class="ep-tag ${ch.convergenceRating === 'CONVERGENT_STRONG' ? 'ep-fact' : (ch.convergenceRating === 'CONVERGENT_SUPPORTED' ? 'ep-inference' : 'ep-claim')}">${esc(ch.convergenceRating)} · ${sysCnt} distinct system(s)</span>
            </div>
            ${(ch.links || []).length ? (ch.links || []).map((lk) => `
              <div class="chain-link-row">
                <code>[${esc(lk.systemGroup)} · ${esc(lk.strength)}]</code> <strong>${esc(lk.chainType)}</strong>: ${esc(lk.summary || '')}
                <div class="mono-sm">Weakness: ${esc(lk.weakness)} ${citeChipsHtml(lk.evidenceIds, lk.spanIds)}</div>
              </div>`).join('') : '<div class="mono-sm">No convergent identity links documented.</div>'}
          </div>`;
        }).join('')
        : '<div class="empty-note">No identity chains extracted.</div>';
    }

    const pairs = lm.discriminatingPairs || [];
    el.discriminatingPairsHost.innerHTML = pairs.length
      ? `<div class="table-wrap"><table class="data-table"><thead><tr><th>Hypothesis Pair</th><th>Single Separating Evidence / Test</th><th>Expected Resolution</th></tr></thead><tbody>` +
        pairs.map((p) => `<tr><td class="mono-strong">${esc(p.pair)}</td><td>${esc(p.separatingEvidence)}</td><td>${esc(p.expectedOutcome)}</td></tr>`).join('') + `</tbody></table></div>`
      : '<div class="empty-note">No pairwise discriminating tests logged.</div>';

    const conflicts = lm.accessConflicts || [];
    el.accessConflictsHost.innerHTML = conflicts.length
      ? `<div class="table-wrap"><table class="data-table"><thead><tr><th>Actor</th><th>Access Scope</th><th>Conflict-of-Interest / Oversight Note</th><th>Spans</th></tr></thead><tbody>` +
        conflicts.map((c) => `<tr><td><strong>${esc(c.actor)}</strong></td><td>${esc(c.accessScope)}</td><td>${esc(c.conflictNote)}</td><td>${citeChipsHtml([], c.spanIds)}</td></tr>`).join('') + `</tbody></table></div>`
      : '<div class="empty-note">No institutional access or oversight conflicts logged.</div>';

    if (matrix.length && hypos.length) {
      el.matrixEmpty.classList.add('hidden'); el.matrixContent.classList.remove('hidden');
      const headCols = hypos.map((h) => `<th>${esc(h.id || h.title)}: ${esc(h.title)}</th>`).join('');
      const bodyRows = matrix.map((row) => {
        const evInfo = state.evidenceMap[row.evidenceId];
        const grade = String(row.diagnosticityGrade || (row.isDiscriminating ? 'High' : 'Low')).toUpperCase();
        const gradeCls = grade === 'HIGH' ? 'diag-high' : (grade === 'MODERATE' ? 'diag-moderate' : '');
        const cellsHtml = hypos.map((h) => {
          const cell = (row.cells || []).find((c) => c.hypothesisId === h.id) || { stance: 'neutral', reasoning: 'No direct bearing.', spanIds: [] };
          const st = String(cell.stance || 'neutral').toLowerCase();
          const sym = st === 'consistent' ? '● CONSISTENT' : (st === 'inconsistent' ? '× INCONSISTENT' : '· NEUTRAL');
          return `<td class="matrix-cell stance-${esc(st)}" data-ev="${esc(row.evidenceId)}" data-hyp="${esc(h.title)}" data-reason="${esc(cell.reasoning)}" data-spans="${esc((cell.spanIds || []).join(','))}">${sym}</td>`;
        }).join('');
        return `
          <tr class="${row.isDiscriminating ? 'row-discriminating' : ''}">
            <td><strong>${esc(row.evidenceId)}</strong>${evInfo ? ` · ${esc(evInfo.description)}` : ''}<br/><span class="diag-badge ${gradeCls}">${grade} DIAGNOSTICITY</span></td>
            ${cellsHtml}
          </tr>`;
      }).join('');
      el.matrixTableWrap.innerHTML = `<table class="data-table"><thead><tr><th>Evidence &amp; Diagnosticity</th>${headCols}</tr></thead><tbody>${bodyRows}</tbody></table>`;

      el.matrixTableWrap.querySelectorAll('.matrix-cell').forEach((td) => {
        td.addEventListener('click', () => {
          const spans = td.dataset.spans ? td.dataset.spans.split(',').filter(Boolean) : [];
          openSourcePanel(spans[0] || '', td.dataset.ev, `${td.dataset.hyp}: ${td.dataset.reason}`);
        });
      });
    } else if (hypos.length) {
      el.matrixEmpty.classList.add('hidden'); el.matrixContent.classList.remove('hidden');
      el.matrixTableWrap.innerHTML = '<div class="empty-note">Matrix rows omitted for this run; competing mechanism hypotheses follow below.</div>';
    }
  }

  function renderStage5(s5) {
    const v = s5.data;
    if (!v) return;
    el.dossierEmpty.classList.add('hidden'); el.dossierContent.classList.remove('hidden');

    const subjectMode = s5.subjectType || (el.subjectTypeSelect ? el.subjectTypeSelect.value : 'fictional');
    if (el.legalBoundaryBox) {
      if (subjectMode === 'real_world' || v.legalBoundaryNotice) {
        el.legalBoundaryBox.textContent = v.legalBoundaryNotice || 'NOT LEGAL ADVICE — Investigative evidence convergence analysis differs from judicial proof beyond a reasonable doubt.';
        el.legalBoundaryBox.classList.remove('hidden');
      } else {
        el.legalBoundaryBox.classList.add('hidden');
      }
    }

    const lad = s5.verdictLadder || {};
    const activeRung = Number(v.verdictRung || lad.verdictRung || 1);
    const canResolve = Boolean(v.canResolveWithCurrentEvidence ?? lad.canResolveWithCurrentEvidence);
    const attrEnt = v.attributedEntity || lad.attributedEntity || 'None';
    const rungNames = [
      [1, '1 · No Supportable Conclusion'],
      [2, '2 · Plausible Leads Only'],
      [3, '3 · Supported Attribution'],
      [4, '4 · Strongly Supported'],
      [5, '5 · Established']
    ];
    if (el.verdictLadderBar) {
      el.verdictLadderBar.innerHTML = rungNames.map(([n, lbl]) => `
        <div class="ladder-rung ${activeRung === n ? `active ${n >= 3 ? 'rung-resolved' : ''}` : ''}">${esc(lbl)}</div>`
      ).join('');
    }
    if (el.ladderMetaLine) {
      el.ladderMetaLine.innerHTML = `<strong>Can resolve with current evidence:</strong> <code>${canResolve ? 'YES' : 'NO'}</code> · <strong>Attributed entity:</strong> <code>${esc(attrEnt)}</code> · <strong>Domain:</strong> <code>${esc(s5.domainAdapter?.label || state.parsed?.domainAdapter?.label || 'Generic')}</code><br/>${esc(v.rungJustification || lad.rungJustification || '')}`;
    }

    el.verdictDisposition.textContent = v.classification;
    el.verdictFocus.textContent = v.primaryFocus || '';
    el.verdictHeadline.textContent = v.verdictHeadline;
    el.verdictSummary.textContent = v.executiveReport;
    el.solvabilityAnswerVal.textContent = v.solvabilityAnswer || 'Cannot be determined conclusively from the currently available records.';
    el.plainSummaryBox.textContent = v.plainLanguageSummary || v.executiveReport;
    el.counterTheoryBox.textContent = v.counterTheory || 'All observed correlations may reflect routine business timing, incomplete logging, or unverified third-party access.';
    if (el.actVsIntentVal) el.actVsIntentVal.textContent = v.actVsIntentNote || lad.actVsIntentNote || '—';
    if (el.causeVsMannerVal) el.causeVsMannerVal.textContent = v.causeVsMannerNote || lad.causeVsMannerNote || '—';

    const cal = s5.calibration || v;
    el.calStrength.textContent = cal.evidenceStrength || '—';
    el.calFit.textContent = cal.hypothesisFit || '—';
    el.calCompleteness.textContent = cal.evidenceCompleteness || '—';
    el.calAttribution.textContent = cal.attributionCertainty || '—';
    if (el.calIntent) el.calIntent.textContent = cal.intentCertainty || lad.intentCertainty || '—';
    el.tickStrength.textContent = tickScale(cal.evidenceStrength);
    el.tickFit.textContent = tickScale(cal.hypothesisFit);
    el.tickCompleteness.textContent = tickScale(cal.evidenceCompleteness);
    el.tickAttribution.textContent = tickScale(cal.attributionCertainty);
    if (el.tickIntent) el.tickIntent.textContent = tickScale(cal.intentCertainty || lad.intentCertainty);
    el.calibrationCriteriaNote.textContent = safeStr(cal.calibrationCriteria, '');

    const wr = v.whyRung || lad.whyRung;
    if (el.whyRungBox && wr) {
      el.whyRungBox.classList.remove('hidden');
      const rNum = Number(wr.rung || activeRung);
      const rTitle = rNum <= 1 ? 'Why Rung 1, Not Rung 2' : (rNum >= 5 ? 'Why Rung 5, Not Rung 4' : `Why Rung ${rNum}, Not Rung ${rNum + 1} or Rung ${rNum - 1}`);
      const chainsH = asArr(wr.independentChains).map((c) => `<li>${esc(safeStr(c))}</li>`).join('') || '<li>No independent chains reached convergence.</li>';
      const elimH = asArr(wr.eliminatedAlternatives).map((a) => `<li>${esc(safeStr(a))}</li>`).join('') || '<li>No alternative suspects positively eliminated.</li>';
      const resH = asArr(wr.unexplainedResidue).map((r) => `<li>${esc(safeStr(r))}</li>`).join('') || '<li>None.</li>';
      const assumpH = asArr(wr.loadBearingAssumptions).map((a) => `<li>${esc(safeStr(a))}</li>`).join('');
      el.whyRungBox.innerHTML = `
        <div class="v7-panel-head">
          <h3 class="v7-panel-title">${esc(rTitle)}</h3>
          <span class="clock-pill clock-drift">Tested-clock corrob: ${esc(String(cal.independentTestedCorroboratedCount ?? s5.renderedDossier?.header?.independentTestedCorroboratedCount ?? 0))}/${esc(String(cal.totalEvidenceCount ?? asArr(state.parsed?.sourceEvidenceItems).length))}</span>
        </div>
        <p class="prose-block" style="margin-bottom:8px;">${esc(safeStr(wr.whyThisRung))}</p>
        <div class="v7-grid-2">
          <div class="v7-subcard"><div class="v7-subcard-lbl">Why Not Higher</div>${esc(safeStr(wr.whyNotHigher))}</div>
          <div class="v7-subcard"><div class="v7-subcard-lbl">Why Not Lower</div>${esc(safeStr(wr.whyNotLower))}</div>
          <div class="v7-subcard"><div class="v7-subcard-lbl">Independent Chains (Strength &amp; Weakness)</div><ul class="citing-list">${chainsH}</ul></div>
          <div class="v7-subcard"><div class="v7-subcard-lbl">Eliminated Alternatives (Named Evidence)</div><ul class="citing-list">${elimH}</ul></div>
          <div class="v7-subcard"><div class="v7-subcard-lbl">Unexplained Residue</div><ul class="citing-list">${resH}</ul></div>
          <div class="v7-subcard"><div class="v7-subcard-lbl">What Would Move the Rung</div>${esc(safeStr(wr.whatWouldMoveRung))}${assumpH ? `<div class="v7-subcard-lbl" style="margin-top:6px;">Load-Bearing Assumptions</div><ul class="citing-list">${assumpH}</ul>` : ''}</div>
        </div>`;
    }

    const fiveQ = s5.fiveQuestions || v.fiveQuestions || s5.renderedDossier?.separateDeterminations || state.parsed?.fiveQuestions;
    if (el.separateDetBox && fiveQ) {
      el.separateDetBox.classList.remove('hidden');
      const cards5 = [
        ['What Physically Happened', fiveQ.whatHappened],
        ['Act / Attribution', fiveQ.act || fiveQ.actorAttribution],
        ['Intent / Motive', fiveQ.intent || fiveQ.intentAndMotive],
        ['Cause of Death', fiveQ.causeOfDeath],
        ['Manner of Death', fiveQ.mannerOfDeath]
      ];
      el.separateDetBox.innerHTML = `
        <div class="v7-panel-head"><h3 class="v7-panel-title">Separate Determinations (Independent Confidences)</h3></div>
        <div class="v7-grid-5">
          ${cards5.map(([lbl, obj]) => `
            <div class="v7-subcard">
              <div class="v7-subcard-lbl">${esc(lbl)}</div>
              <div class="mono-sm" style="margin-bottom:4px;"><span class="clock-pill clock-drift">Conf: ${esc(safeStr(obj?.confidence, 'Pending'))}</span></div>
              <div>${esc(safeStr(obj?.answer))}</div>
            </div>`).join('')}
        </div>`;
    }

    const rebs = asArr(s5.alternativeRebuttals?.length ? s5.alternativeRebuttals : (v.alternativeRebuttals?.length ? v.alternativeRebuttals : state.parsed?.alternativeRebuttals));
    if (el.altRebuttalsBox && rebs.length) {
      el.altRebuttalsBox.classList.remove('hidden');
      el.altRebuttalsBox.innerHTML = `
        <div class="v7-panel-head"><h3 class="v7-panel-title">Alternative Explanations &amp; Evidence-Backed Rebuttals</h3></div>
        <div class="v7-grid-2">
          ${rebs.map((r) => `
            <div class="v7-subcard">
              <div class="v7-subcard-lbl">${esc(safeStr(r.alternative))}</div>
              <div class="mono-sm" style="margin-bottom:4px;"><strong>${esc(safeStr(r.stance))}</strong> ${citeChipsHtml(asArr(r.evidenceIds), asArr(r.spanIds))}</div>
              <div>${esc(safeStr(r.rationale))}</div>
            </div>`).join('')}
        </div>`;
    }

    const missEv = asArr(s5.missingEvidence?.length ? s5.missingEvidence : (v.missingEvidence?.length ? v.missingEvidence : state.parsed?.missingEvidence));
    if (el.missingEvidenceBox && missEv.length) {
      el.missingEvidenceBox.classList.remove('hidden');
      el.missingEvidenceBox.innerHTML = `
        <div class="v7-panel-head"><h3 class="v7-panel-title">Missing Evidence &amp; Rung-Impact Register</h3></div>
        <div class="table-wrap"><table class="data-table"><thead><tr><th>Category</th><th>Missing Item</th><th>What It Would Resolve</th><th>Could Change Rung</th></tr></thead><tbody>
          ${missEv.map((m) => `
            <tr>
              <td class="mono">${esc(safeStr(m.category))}</td>
              <td>${esc(safeStr(m.item))} ${citeChipsHtml(asArr(m.evidenceIds), [])}</td>
              <td>${esc(safeStr(m.whatItResolves))}</td>
              <td><span class="clock-pill ${m.couldChangeRung ? 'clock-untested' : 'clock-missing'}">${m.couldChangeRung ? 'YES' : 'NO'}</span><div class="mono-sm">${esc(safeStr(m.rungImpactNote, ''))}</div></td>
            </tr>`).join('')}
        </tbody></table></div>`;
    }

    const injList = asArr(s5.injectionFindings?.length ? s5.injectionFindings : (v.injectionFindings?.length ? v.injectionFindings : state.parsed?.injectionFindings));
    if (el.injectionFindingsBox) {
      el.injectionFindingsBox.classList.remove('hidden');
      el.injectionFindingsBox.innerHTML = `
        <div class="v7-panel-head"><h3 class="v7-panel-title">Prompt-Injection Detection, Exclusion &amp; Non-Omission Check</h3></div>
        ${injList.length
          ? injList.map((inf) => `<div class="v7-worked-line">${esc(safeStr(inf.factualStatement))}</div>`).join('')
          : '<div class="mono-sm">No instruction-like injection text detected inside submitted case documents.</div>'}`;
    }

    // Refresh Suspect cards with Stage 5 positive elimination dispositions
    if (state.dossier.extract?.suspectProfiles) {
      renderSuspectCards(state.dossier.extract.suspectProfiles, s5.eliminations || state.parsed?.eliminations || [], v.suspectDispositions || []);
    }

    const count = (v.structuredReport && v.structuredReport.length) || (v.classifiedClaims || []).length;
    setBinderCount('cnt-dossier', count);

    renderDossierEntries();
  }

  function renderDossierEntries() {
    const v = state.dossier.verdict;
    if (!v) return;
    const q = el.globalSearch.value.trim().toLowerCase();
    const epF = el.epistemicFilter.value;
    const entF = el.entityFilter.value.toLowerCase();

    const rep = Array.isArray(v.structuredReport) && v.structuredReport.length ? v.structuredReport : null;
    const items = rep
      ? rep.map((s, idx) => ({
          key: `sec_${idx}`,
          title: s.heading,
          epLabel: s.status.includes('Cannot Fill') ? 'Unknown' : (s.status.includes('Partial') ? 'Inference' : 'Verified fact'),
          statusBadge: s.status,
          stated: s.statedInSource,
          inferred: s.inferredByVeritas,
          missing: s.missingReason,
          autoRelabeled: s.autoRelabeled,
          evidenceIds: s.evidenceIds || [],
          spanIds: s.spanIds || []
        }))
      : (v.classifiedClaims || []).map((c, idx) => ({
          key: `claim_${idx}`,
          title: c.statement,
          epLabel: c.label,
          statusBadge: c.label,
          stated: c.statedInSource,
          inferred: c.inferredByVeritas,
          missing: c.supportNote || '',
          deps: c.dependencyClaimIds || [],
          autoRelabeled: c.autoRelabeled,
          evidenceIds: c.evidenceIds || [],
          spanIds: c.spanIds || []
        }));

    const filtered = items.filter((it) => {
      const blob = `${it.title} ${it.stated} ${it.inferred} ${it.evidenceIds.join(' ')}`.toLowerCase();
      if (q && !blob.includes(q)) return false;
      if (epF !== 'all' && !it.epLabel.toLowerCase().includes(epF)) return false;
      if (entF !== 'all' && !blob.includes(entF)) return false;
      return true;
    });

    el.dossierSectionsHost.innerHTML = filtered.length
      ? filtered.map((it) => {
        const ann = state.annotations[it.key];
        return `
          <article class="report-entry" id="entry-${esc(it.key)}">
            <div class="report-entry-head">
              <h3 class="report-entry-title">${esc(it.title)}</h3>
              <div>
                ${epTagHtml(it.epLabel)}
                ${it.statusBadge && it.statusBadge !== 'Filled' ? `<span class="mono-sm" style="margin-left:6px;">[${esc(it.statusBadge)}]</span>` : ''}
              </div>
            </div>
            <div class="dual-treatment">
              <div class="stated-quote">
                <span class="block-cap">Stated in source</span>
                ${esc(it.stated)}
              </div>
              <div class="inferred-margin">
                <span class="block-cap">Inferred by Veritas</span>
                ${esc(safeStr(it.inferred, 'None'))}
              </div>
            </div>
            ${it.missing ? `<div class="missing-reason">Limitation / Missing: ${esc(it.missing)}</div>` : ''}
            <div style="margin-top:8px;">${citeChipsHtml(it.evidenceIds, it.spanIds)}${(Array.isArray(it.deps) && it.deps.length) ? `<span class="mono-sm" style="margin-left:8px;">depends on: ${esc(it.deps.join(', '))}</span>` : ''}</div>
            <div class="annotation-bar">
              <button type="button" class="btn btn-sm ann-btn ${ann?.status === 'Accepted' ? 'btn-active' : ''}" data-key="${esc(it.key)}" data-mark="Accepted">Accept</button>
              <button type="button" class="btn btn-sm ann-btn ${ann?.status === 'Disputed' ? 'btn-active' : ''}" data-key="${esc(it.key)}" data-mark="Disputed">Dispute</button>
              <button type="button" class="btn btn-sm ann-note-btn" data-key="${esc(it.key)}">Analyst note</button>
              <button type="button" class="btn btn-sm ann-undo-btn" ${state.undoStack.length ? '' : 'disabled'}>Undo</button>
            </div>
            ${ann ? `<div class="analyst-note-box"><strong>Analyst annotation [${esc(ann.status || 'Note')}]:</strong> ${esc(ann.note || '')}</div>` : ''}
          </article>`;
      }).join('')
      : '<div class="empty-note">No dossier entries match the current search and filter criteria.</div>';

    el.dossierSectionsHost.querySelectorAll('.ann-btn').forEach((b) => {
      b.addEventListener('click', () => saveAnnotation(b.dataset.key, b.dataset.mark, state.annotations[b.dataset.key]?.note || ''));
    });
    el.dossierSectionsHost.querySelectorAll('.ann-note-btn').forEach((b) => {
      b.addEventListener('click', () => {
        const txt = prompt('Enter analyst note (stored separately from Veritas output):', state.annotations[b.dataset.key]?.note || '');
        if (txt !== null) saveAnnotation(b.dataset.key, state.annotations[b.dataset.key]?.status || 'Annotated', txt);
      });
    });
    el.dossierSectionsHost.querySelectorAll('.ann-undo-btn').forEach((b) => {
      b.addEventListener('click', undoAnnotation);
    });
  }

  function saveAnnotation(key, status, note) {
    state.undoStack.push(JSON.stringify(state.annotations));
    state.annotations[key] = { status, note };
    localStorage.setItem(ANNOTATION_KEY, JSON.stringify(state.annotations));
    renderDossierEntries();
  }

  function undoAnnotation() {
    if (!state.undoStack.length) return;
    state.annotations = JSON.parse(state.undoStack.pop());
    localStorage.setItem(ANNOTATION_KEY, JSON.stringify(state.annotations));
    renderDossierEntries();
  }

  function renderValidationReport(s5) {
    const au = state.dossier.audit || {};
    el.validationEmpty.classList.add('hidden'); el.validationContent.classList.remove('hidden');
    el.certStatusLabel.textContent = `${s5.validationStatus} · HASH ${s5.hashMatched ? 'MATCHED' : 'MISMATCH'}`;

    const totalToks = STAGES.reduce((acc, st) => acc + (state.stageResults[st]?.estimatedTokens || 0), 0);
    const totalCost = STAGES.reduce((acc, st) => acc + (state.stageResults[st]?.estimatedCostUsd || 0), 0);

    el.validationSummaryBody.innerHTML = `
      <tr><td>Gated validation status</td><td class="mono-strong">${esc(safeStr(s5.validationStatus))}</td></tr>
      <tr><td>Prompt version, Seed &amp; Domain</td><td class="mono">${esc(safeStr(s5.promptVersion, 'v7.0-typed'))} · Seed: ${esc(safeStr(s5.seed, 42))} · Domain: ${esc(safeStr(s5.domainAdapter?.label, 'Generic'))} · Subject: ${esc(safeStr(s5.subjectType, 'fictional'))}</td></tr>
      <tr><td>Per-Role Pipeline Models</td><td class="mono">Extract: ${esc(safeStr(state.stageResults.extract?.model))} | CrossExam: ${esc(safeStr(state.stageResults.crossexamine?.model))} | LinkMap: ${esc(safeStr(state.stageResults.linkmap?.model))} | Audit: ${esc(safeStr(state.stageResults.audit?.model))} (distinct=${Boolean(state.stageResults.audit?.distinctAdversarialModel)})</td></tr>
      <tr><td>Verdict &amp; Re-audit models (Stage 5)</td><td class="mono">${esc(safeStr(s5.model))} / Re-audit: ${esc(safeStr(s5.reAuditModel))} (Repair rounds: ${s5.repairRounds || 0} · Corrections: ${s5.correctionCount || 0})</td></tr>
      <tr><td>Pipeline usage telemetry</td><td class="mono">Est. tokens: ${totalToks.toLocaleString()} · Est. cost: ${'$' + totalCost.toFixed(5)} · Injections detected &amp; excluded: ${(state.parsed?.injectionWarnings || []).length}</td></tr>
      <tr><td>Audited artifact SHA-256</td><td class="mono">${esc(safeStr(s5.auditedArtifactHash))}</td></tr>
      <tr><td>Shipped artifact SHA-256</td><td class="mono">${esc(safeStr(s5.shippedArtifactHash))} (Match: ${Boolean(s5.hashMatched)})</td></tr>
    `;

    if (el.redTeamCaseBox) {
      if (au.redTeamAlternativeCase) {
        el.redTeamCaseBox.innerHTML = `<strong>Red-Team Alternative Case (Stage 4 Adversary):</strong> ${esc(safeStr(au.redTeamAlternativeCase))}`;
        el.redTeamCaseBox.classList.remove('hidden');
      } else {
        el.redTeamCaseBox.classList.add('hidden');
      }
    }

    const flags = [];
    asArr(s5.openAuditFlags).forEach((f) => flags.push({ kind: 'OPEN RE-AUDIT FLAG', text: safeStr(f, 'Unspecified flag') }));
    asArr(s5.validation?.violations).forEach((v) => flags.push({ kind: 'VALIDATOR VIOLATION', text: safeStr(v, 'Unspecified violation') }));
    asArr(au.upgradedWordingFlags).forEach((u) => {
      const dp = safeStr(u.draftPhrase || u.phrase || u.claim, 'draft wording');
      const sw = safeStr(u.sourceWording || u.source || u.evidence, 'source phrasing');
      const corr = safeStr(u.correction || u.fix, 'use cautious source phrasing');
      flags.push({ kind: 'UPGRADED WORDING', text: `"${dp}" vs source "${sw}" -> ${corr}`, ids: asArr(u.evidenceIds) });
    });
    asArr(au.unsupportedOrderingFlags).forEach((o) => flags.push({ kind: 'UNSUPPORTED ORDERING', text: `${safeStr(o.assertedOrder, 'Order claim')}: ${safeStr(o.whyUnsupported, 'Clock caveat')}`, ids: asArr(o.evidenceIds) }));
    asArr(au.safeguardFlags).forEach((sf) => flags.push({ kind: `SAFEGUARD: ${safeStr(sf.rule, 'Safeguard')}`, text: `${safeStr(sf.flaggedReasoning)} — ${safeStr(sf.whyUnsupported)}` }));

    setBinderCount('cnt-validation', flags.length);

    el.openFlagsHost.innerHTML = flags.length
      ? flags.map((fl, i) => `
        <div class="conflict-row flag-item" data-flag-idx="${i}">
          <span class="ep-tag ep-inference">${esc(fl.kind)}</span>
          <p class="prose-block" style="margin:6px 0 0;font-size:13.5px;">${esc(fl.text)}</p>
          ${fl.ids ? `<div style="margin-top:4px;">${citeChipsHtml(fl.ids, [])}</div>` : ''}
        </div>`).join('')
      : '<div class="empty-note">Zero open re-audit flags or safeguard violations.</div>';

    const corr = [];
    STAGES.forEach((st) => {
      const r = state.stageResults[st];
      if (!r) return;
      (r.validation?.autoRelabeled || []).forEach((ar) => corr.push(`[${st} auto-relabeled ${ar.context} (match ${ar.matchRatio})]: "${ar.original}" -> replaced with verbatim span.`));
      (r.validation?.droppedContradictions || []).forEach((dc) => corr.push(`[${st} dropped restatement/non-contradiction ${dc.id}]: ${dc.reason}`));
      (r.repairTrail || []).forEach((rt) => corr.push(`[${st} repair round ${rt.round}]: Rewrote ${(rt.issues || rt.rejectedViolations || []).length} flagged item(s).`));
    });
    el.correctionsHost.innerHTML = corr.length
      ? `<ul class="citing-list">${corr.map((c) => `<li class="mono-sm" style="color:var(--ink);">${esc(c)}</li>`).join('')}</ul>`
      : '<div class="empty-note">No deterministic rewrites or dropped contradictions required on this run.</div>';

    const alt = au.alternativeReadings || [];
    el.alternativeReadingsHost.innerHTML = alt.length
      ? `<div class="table-wrap"><table class="data-table"><thead><tr><th>Topic</th><th>Reading A</th><th>Alternative Reading B</th><th>Evidence</th></tr></thead><tbody>` +
        alt.map((a) => `<tr><td><strong>${esc(a.topic)}</strong></td><td>${esc(a.readingA)}</td><td>${esc(a.readingB)}</td><td>${citeChipsHtml(a.evidenceIds, [])}</td></tr>`).join('') + `</tbody></table></div>`
      : '<div class="empty-note">No alternative readings logged.</div>';

    const uq = au.unresolvedQuestions || {};
    el.unresolvedHost.innerHTML = [
      ['Unknown facts', uq.unknownFacts], ['Missing evidence', uq.missingEvidence],
      ['Unreliable records', uq.unreliableRecords], ['Unreachable conclusions', uq.cannotConclude]
    ].map(([lbl, list]) => `
      <div style="margin-bottom:8px;">
        <strong>${esc(lbl)}:</strong> ${(list && list.length) ? esc(list.join(' · ')) : 'None noted.'}
      </div>`).join('');
  }

  function recordRunHistory(caseTitle, s5) {
    el.runStagesBody.innerHTML = STAGES.map((st) => {
      const r = state.stageResults[st];
      if (!r) return '';
      return `<tr><td class="mono">${esc(st)}</td><td class="mono">${esc(r.model)}</td><td class="mono">${esc(r.latencyMs)} ms</td><td class="mono">${esc(r.repairRounds ?? 0)}</td><td class="mono">${esc(r.validationStatus)}</td></tr>`;
    }).join('');

    const entry = {
      at: new Date().toISOString(),
      caseTitle,
      sourceHash: state.parsed?.sourceHash || '',
      artifactHash: s5.shippedArtifactHash || '',
      status: s5.validationStatus,
      disposition: s5.data?.classification || ''
    };
    const prev = state.runHistory[0];
    if (prev) {
      const sameSource = prev.sourceHash === entry.sourceHash;
      el.runDiffBox.classList.remove('hidden');
      el.runDiffBox.textContent = `Diff vs. prior run (${prev.at.slice(0, 19)}): Source ${sameSource ? 'unchanged' : 'modified'} | Prior disposition: ${prev.disposition} -> Current: ${entry.disposition} | Prior status: ${prev.status} -> Current: ${entry.status}`;
    }
    state.runHistory.unshift(entry);
    state.runHistory = state.runHistory.slice(0, 10);
    localStorage.setItem(HISTORY_KEY, JSON.stringify(state.runHistory));
  }

  function openSourcePanel(spanId, evId, extraReasoning) {
    el.instrumentGrid.classList.remove('source-collapsed');
    el.sourcePanelToggle.setAttribute('aria-expanded', 'true');
    el.sourcePanelEmpty.classList.add('hidden');
    el.sourcePanelBody.classList.remove('hidden');

    const ev = evId ? state.evidenceMap[evId] : null;
    if (ev) {
      el.sourceEvidenceSummary.classList.remove('hidden');
      el.sourceEvidenceSummary.innerHTML = `<strong>${esc(ev.id)} · ${esc(ev.description || ev.title)}</strong><br/>Reliability: <code>${esc(ev.reliability || ev.statedReliabilityNote || 'See verbatim text')}</code>${extraReasoning ? `<br/>Matrix note: ${esc(extraReasoning)}` : ''}`;
    } else if (extraReasoning) {
      el.sourceEvidenceSummary.classList.remove('hidden');
      el.sourceEvidenceSummary.textContent = extraReasoning;
    } else {
      el.sourceEvidenceSummary.classList.add('hidden');
    }

    const allSpans = Object.values(state.spansMap);
    const targetSpan = spanId ? state.spansMap[spanId] : allSpans.find((s) => s.relatedEvidenceId === evId);
    el.sourcePanelSub.textContent = `${spanId || ''} ${evId ? '· ' + evId : ''}`.trim() || 'Source context';

    const ctxSpans = targetSpan
      ? allSpans.filter((s) => s.recordTitle === targetSpan.recordTitle)
      : allSpans.filter((s) => evId && (s.relatedEvidenceId === evId || s.text.includes(evId)));
    const finalCtx = ctxSpans.length ? ctxSpans : allSpans.slice(0, 14);

    el.sourceContextList.innerHTML = finalCtx.map((sp) => {
      const hit = (targetSpan && sp.id === targetSpan.id) || (evId && sp.relatedEvidenceId === evId);
      return `<div class="ctx-span ${hit ? 'span-hit' : ''}"><strong>${esc(sp.id)}</strong> ${esc(sp.text)}</div>`;
    }).join('');

    const firstHit = el.sourceContextList.querySelector('.span-hit');
    if (firstHit) firstHit.scrollIntoView({ behavior: 'smooth', block: 'nearest' });

    const citing = [];
    const v = state.dossier.verdict;
    (v?.structuredReport || []).forEach((s) => {
      if ((spanId && (s.spanIds || []).includes(spanId)) || (evId && (s.evidenceIds || []).includes(evId))) {
        citing.push(`${s.heading}: ${s.statedInSource}`);
      }
    });
    (v?.classifiedClaims || []).forEach((c) => {
      if ((spanId && (c.spanIds || []).includes(spanId)) || (evId && (c.evidenceIds || []).includes(evId))) {
        citing.push(`[${c.label}] ${c.statement}`);
      }
    });
    el.citingClaimsList.innerHTML = citing.length
      ? citing.map((c) => `<li>${esc(c)}</li>`).join('')
      : '<li class="muted-cell">No verdict claims directly cite this reference yet.</li>';
  }

  async function runQuery(qText) {
    const q = qText.trim();
    if (!q) return;
    switchTab('tab-query');
    el.querySubmitBtn.disabled = true;
    state.queryCount += 1;
    setBinderCount('cnt-query', state.queryCount);

    const entry = document.createElement('div');
    entry.className = 'query-entry';
    entry.innerHTML = `<div class="query-q">QUERY #${state.queryCount}: ${esc(q)}</div><div class="query-a">Querying validated records...</div>`;
    if (el.queryLog.querySelector('.empty-note')) el.queryLog.innerHTML = '';
    el.queryLog.appendChild(entry);
    el.queryInput.value = '';

    try {
      const res = await fetch('/api/agent/interrogate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          caseTitle: el.caseTitleInput.value.trim(),
          question: q,
          evidence: state.evidence.filter((e) => e.content.trim()),
          caseMeta: state.activeCaseMeta,
          dossier: state.dossier,
          history: []
        })
      });
      const json = await res.json();
      entry.querySelector('.query-a').textContent = json.ok ? `[${json.model}]\n${json.answer}` : `Error: ${json.error}`;
    } catch (err) {
      entry.querySelector('.query-a').textContent = `Error: ${err.message}`;
    } finally {
      el.querySubmitBtn.disabled = false;
    }
  }

  function exportFile(kind) {
    const s5 = state.stageResults.verdict;
    if (!s5) return;
    const title = el.caseTitleInput.value.trim() || 'veritas-dossier';
    const slug = title.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
    let content = '', mime = 'text/plain;charset=utf-8', ext = 'txt';
    if (kind === 'json') {
      content = JSON.stringify(s5.renderedDossier || { meta: { title, sourceHash: state.parsed?.sourceHash, validationStatus: s5.validationStatus, shippedArtifactHash: s5.shippedArtifactHash }, stageResults: state.stageResults }, null, 2);
      mime = 'application/json;charset=utf-8'; ext = 'json';
    } else if (s5.renderedMarkdown) {
      content = s5.renderedMarkdown;
      mime = 'text/markdown;charset=utf-8'; ext = 'md';
    } else {
      const v = s5.data;
      const lines = [
        `# ${title}`,
        `- **Status:** ${s5.validationStatus}`,
        `- **Disposition:** ${v.classification}`,
        `- **Source SHA-256:** ${state.parsed?.sourceHash || ''}`,
        `- **Shipped Artifact SHA-256:** ${s5.shippedArtifactHash}`,
        `- **Calibration:** Strength=${s5.calibration.evidenceStrength}, Fit=${s5.calibration.hypothesisFit}, Completeness=${s5.calibration.evidenceCompleteness}, Attribution=${s5.calibration.attributionCertainty}`,
        `- **Calibration Criteria:** ${s5.calibration.calibrationCriteria}`,
        ``, `## Executive Summary`, v.executiveReport, ``
      ];
      (v.structuredReport || []).forEach((s) => {
        lines.push(`### ${s.heading} [${s.status}]`, `- Stated in source: ${s.statedInSource}`, `- Inferred by Veritas: ${s.inferredByVeritas}`, s.missingReason ? `- Missing: ${s.missingReason}` : '', `- Citations: ${(s.evidenceIds || []).join(', ')} ${(s.spanIds || []).join(', ')}`, ``);
      });
      content = lines.filter((x) => x !== undefined).join('\n');
      mime = 'text/markdown;charset=utf-8'; ext = 'md';
    }
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url; a.download = `${slug}.${ext}`; a.click();
    URL.revokeObjectURL(url);
  }

  function bindEvents() {
    document.querySelectorAll('.folder-tab, .toc-link').forEach((btn) => {
      btn.addEventListener('click', () => switchTab(btn.dataset.tab));
    });

    el.caseSelect.addEventListener('change', (e) => selectCase(e.target.value));
    if (el.domainAdapterSelect) el.domainAdapterSelect.addEventListener('change', runParsePreview);
    el.parsePreviewBtn.addEventListener('click', runParsePreview);
    el.runAnalysisBtn.addEventListener('click', runAnalysis);
    el.stopAnalysisBtn.addEventListener('click', () => { state.abortRequested = true; });
    el.addRecordBtn.addEventListener('click', () => {
      const nextIdx = state.evidence.length;
      state.evidence.push({ title: `Record #${nextIdx + 1}`, type: 'document', content: '' });
      state.expandedRecords.add(nextIdx);
      renderRecords();
    });
    el.clearCaseBtn.addEventListener('click', () => {
      if (confirm('Clear all records in the current workspace?')) {
        state.evidence = [{ title: 'Record #1', type: 'document', content: '' }];
        state.expandedRecords = new Set([0]);
        renderRecords(); resetOutputs(); runParsePreview();
      }
    });
    async function ingestFiles(files) {
      for (const f of Array.from(files || [])) {
        const lower = f.name.toLowerCase();
        if (lower.endsWith('.docx') || lower.endsWith('.pdf')) {
          const buf = await f.arrayBuffer();
          let bin = '';
          const bytes = new Uint8Array(buf);
          for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
          const contentBase64 = btoa(bin);
          const res = await fetch('/api/ingest', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ filename: f.name, contentBase64 })
          });
          const data = await res.json();
          if (data.ok) {
            if (state.evidence.length === 1 && !String(state.evidence[0].content || '').trim()) {
              state.evidence = [{ title: f.name, type: 'document', content: data.text }];
            } else {
              state.evidence.push({ title: f.name, type: 'document', content: data.text });
            }
            const curTitle = String(el.caseTitleInput.value || '').trim();
            if (!curTitle || curTitle === 'Untitled Investigation') {
              const lines = String(data.text || '').split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
              let derivedTitle = lines[0] || f.name.replace(/\.[^.]+$/, '');
              if (lines[1] && derivedTitle.length < 48 && !/^Advanced\s+Forensic|^STATUS:|^\d+\./i.test(lines[1])) {
                derivedTitle = `${derivedTitle} ${lines[1]}`.replace(/\s+/g, ' ').trim();
              }
              el.caseTitleInput.value = derivedTitle.slice(0, 120);
              const cm = derivedTitle.match(/\bCASE\s*FILE\s*(\d+)\b/i);
              if (cm) {
                el.caseStamp.textContent = `CASE-${cm[1]}`;
                state.activeCaseMeta = { ...(state.activeCaseMeta || {}), caseNumber: `CASE-${cm[1]}` };
              }
            }
            if (data.parseCompleteness !== 'complete') {
              el.pipelineStatusMsg.textContent = `Ingest notice (${f.name}): ${(data.warnings || []).join(' ')}`;
            }
          } else {
            setError(data.error || `Failed to ingest ${f.name}`);
          }
        } else {
          const rawTxt = await f.text();
          if (state.evidence.length === 1 && !String(state.evidence[0].content || '').trim()) {
            state.evidence = [{ title: f.name, type: 'document', content: rawTxt }];
          } else {
            state.evidence.push({ title: f.name, type: 'document', content: rawTxt });
          }
        }
      }
      renderRecords(); runParsePreview();
    }

    el.fileUploadInput.addEventListener('change', async (e) => {
      await ingestFiles(e.target.files);
      e.target.value = '';
    });
    el.dropZone.addEventListener('dragover', (e) => { e.preventDefault(); el.dropZone.classList.add('dragover'); });
    el.dropZone.addEventListener('dragleave', () => el.dropZone.classList.remove('dragover'));
    el.dropZone.addEventListener('drop', async (e) => {
      e.preventDefault(); el.dropZone.classList.remove('dragover');
      await ingestFiles(e.dataTransfer.files);
    });

    el.stabilityBtn.addEventListener('click', async () => {
      if (!state.dossier.verdict) return;
      el.stabilityBtn.disabled = true;
      el.stabilityResultBox.classList.remove('hidden');
      el.stabilityResultBox.textContent = 'Running repeat Stage 5 verdict synthesis to measure claim stability...';
      try {
        const res = await fetch('/api/stability', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            runA: state.dossier.verdict,
            caseTitle: el.caseTitleInput.value.trim(),
            mode: el.modeSelect.value,
            subjectType: el.subjectTypeSelect ? el.subjectTypeSelect.value : 'fictional',
            evidence: state.evidence.filter((e) => e.content.trim()),
            caseMeta: state.activeCaseMeta,
            previous: {
              extract: state.dossier.extract,
              crossexamine: state.dossier.crossexamine,
              linkmap: state.dossier.linkmap,
              audit: state.dossier.audit
            }
          })
        });
        const data = await res.json();
        if (data.ok) {
          el.stabilityResultBox.textContent = `Run-to-run stability: ${data.stabilityScore}% (${data.unchangedCount} unchanged claims, ${data.changedClaims.length} delta) | Disposition A: ${data.dispositionA} vs B: ${data.dispositionB}`;
        } else {
          el.stabilityResultBox.textContent = `Stability check error: ${data.error}`;
        }
      } catch (err) {
        el.stabilityResultBox.textContent = `Stability check failed: ${err.message}`;
      } finally {
        el.stabilityBtn.disabled = false;
      }
    });

    el.themeToggle.addEventListener('click', () => {
      const root = document.documentElement;
      const vivid = root.getAttribute('data-theme') !== 'sky-vivid';
      root.setAttribute('data-theme', vivid ? 'sky-vivid' : 'sky');
      el.themeToggle.setAttribute('aria-pressed', String(vivid));
      el.themeToggle.textContent = vivid ? 'Crisp white mode' : 'Sky vivid mode';
    });

    const toggleSource = () => {
      const collapsed = el.instrumentGrid.classList.toggle('source-collapsed');
      el.sourcePanelToggle.setAttribute('aria-expanded', String(!collapsed));
    };
    el.sourcePanelToggle.addEventListener('click', toggleSource);
    el.closeSourcePanelBtn.addEventListener('click', toggleSource);

    el.printBtn.addEventListener('click', () => window.print());
    el.exportMdBtn.addEventListener('click', () => exportFile('md'));
    el.exportJsonBtn.addEventListener('click', () => exportFile('json'));

    el.globalSearch.addEventListener('input', renderDossierEntries);
    el.epistemicFilter.addEventListener('change', renderDossierEntries);
    el.entityFilter.addEventListener('change', renderDossierEntries);

    document.querySelectorAll('#ledgerTable th[data-sort]').forEach((th) => {
      th.addEventListener('click', () => {
        const k = th.dataset.sort;
        if (state.ledgerSort.key === k) state.ledgerSort.asc = !state.ledgerSort.asc;
        else { state.ledgerSort.key = k; state.ledgerSort.asc = true; }
        renderLedgerTable();
      });
    });

    el.clockDriftToggle.addEventListener('click', () => {
      state.clockDriftMode = !state.clockDriftMode;
      el.clockDriftToggle.setAttribute('aria-pressed', String(state.clockDriftMode));
      el.clockDriftToggle.textContent = state.clockDriftMode ? 'Hide clock-drift order sensitivity' : 'Highlight clock-drift order sensitivity';
      renderTimelineRail();
    });

    document.addEventListener('click', (e) => {
      const chip = e.target.closest('.cite-chip');
      if (chip) {
        openSourcePanel(chip.dataset.span || '', chip.dataset.ev || '');
      }
    });

    document.addEventListener('mouseover', (e) => {
      const chip = e.target.closest('.ev-chip');
      if (chip && chip.dataset.ev && state.evidenceMap[chip.dataset.ev]) {
        const ev = state.evidenceMap[chip.dataset.ev];
        el.hoverTooltip.textContent = `${ev.id}: ${ev.description || ev.title} — Reliability: ${ev.reliability || ev.statedReliabilityNote || 'See ledger'}`;
        el.hoverTooltip.style.left = `${Math.min(window.innerWidth - 320, e.clientX + 10)}px`;
        el.hoverTooltip.style.top = `${e.clientY + 14}px`;
        el.hoverTooltip.classList.remove('hidden');
      }
    });
    document.addEventListener('mouseout', (e) => {
      if (e.target.closest('.ev-chip')) el.hoverTooltip.classList.add('hidden');
    });

    const stepFlag = (dir) => {
      switchTab('tab-validation');
      const items = Array.from(document.querySelectorAll('.flag-item'));
      if (!items.length) return;
      state.flagCursor = (state.flagCursor + dir + items.length) % items.length;
      items[state.flagCursor].scrollIntoView({ behavior: 'smooth', block: 'center' });
    };
    el.prevFlagBtn.addEventListener('click', () => stepFlag(-1));
    el.nextFlagBtn.addEventListener('click', () => stepFlag(1));

    el.queryForm.addEventListener('submit', (e) => { e.preventDefault(); runQuery(el.queryInput.value); });
    document.querySelectorAll('.query-chip').forEach((b) => b.addEventListener('click', () => runQuery(b.dataset.q)));

    document.addEventListener('keydown', (e) => {
      if (['INPUT', 'TEXTAREA', 'SELECT'].includes(document.activeElement.tagName)) return;
      if (e.key === '/') { e.preventDefault(); switchTab('tab-dossier'); el.globalSearch.focus(); }
      else if (e.key === 's') toggleSource();
      else if (e.key === '[') stepFlag(-1);
      else if (e.key === ']') stepFlag(1);
      else if (/^[1-9]$/.test(e.key)) {
        const idx = Number(e.key) - 1;
        if (TAB_ORDER[idx]) switchTab(TAB_ORDER[idx]);
      }
    });
  }

  init();
})();
