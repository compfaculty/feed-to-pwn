(function () {
  const app = document.getElementById('app');
  const LIMIT = 50;

  const listState = { q: '', offset: 0 };

  function esc(s) {
    if (s == null) return '';
    return String(s)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function parseHash() {
    let raw = (location.hash || '#/').replace(/^#/, '');
    if (!raw || raw === '') raw = '/';
    if (!raw.startsWith('/')) raw = '/' + raw;
    const segs = raw.split('/').filter(Boolean);
    if (segs.length === 0) return { name: 'home' };
    if (segs[0] === 'cves') return { name: 'cves' };
    if (segs[0] === 'cve' && segs[1]) {
      return { name: 'cve', id: decodeURIComponent(segs.slice(1).join('/')) };
    }
    if (segs[0] === 'ip') return { name: 'ip' };
    return { name: 'home' };
  }

  function setNavActive(route) {
    document.querySelectorAll('.nav a').forEach((a) => {
      const r = a.getAttribute('data-route') || '';
      let on = false;
      if (route.name === 'home' && r === '/') on = true;
      if ((route.name === 'cves' || route.name === 'cve') && r === '/cves') on = true;
      if (route.name === 'ip' && r === '/ip') on = true;
      a.classList.toggle('active', on);
    });
  }

  async function fetchJSON(path) {
    const res = await fetch(path);
    const text = await res.text();
    if (!res.ok) {
      const err = new Error(text || res.statusText);
      err.status = res.status;
      throw err;
    }
    if (!text) return null;
    try {
      return JSON.parse(text);
    } catch (e) {
      throw new Error('invalid JSON: ' + text.slice(0, 200));
    }
  }

  const IP_HOST_LIMIT = 25;

  function shortId(id) {
    if (!id) return '';
    return id.length > 14 ? id.slice(0, 10) + '…' : id;
  }

  function fmtTs(t) {
    if (t == null || t === '') return '';
    const s = typeof t === 'string' ? t : JSON.stringify(t);
    return s.replace('T', ' ').slice(0, 19);
  }

  async function renderHome() {
    app.innerHTML = '<h1>dashboard</h1><p class="muted">loading…</p>';
    let healthEl = '';
    try {
      const h = await fetchJSON('/health');
      const ok = h && h.ok === true;
      healthEl =
        '<div class="panel"><span class="badge ' +
        (ok ? 'ok' : 'err') +
        '">' +
        (ok ? 'ok' : 'degraded') +
        '</span> <span class="muted">/health</span></div>';
    } catch (e) {
      healthEl = '<div class="err-box">' + esc(e.message) + '</div>';
    }
    let statsEl = '';
    try {
      const [st, jobs] = await Promise.all([
        fetchJSON('/api/v1/stats'),
        fetchJSON('/api/v1/scan-jobs?limit=50'),
      ]);
      const jm = st.scan_jobs_by_status || {};
      const jobBadges =
        '<div class="job-badges">' +
        (Object.keys(jm)
          .sort()
          .map(function (k) {
            return '<span class="badge">' + esc(k) + ': ' + jm[k] + '</span>';
          })
          .join('') || '<span class="muted">no jobs in db</span>') +
        '</div>';
      const jitems = jobs.items || [];
      const jrows = jitems
        .map(function (j) {
          const full = esc(j.id || '');
          return (
            '<tr title="' +
            full +
            '"><td class="mono">' +
            esc(shortId(j.id)) +
            '</td><td><span class="badge">' +
            esc(j.status) +
            '</span></td><td class="muted">' +
            esc(fmtTs(j.created_at)) +
            '</td><td class="muted">' +
            esc(fmtTs(j.started_at)) +
            '</td><td class="muted">' +
            esc(fmtTs(j.finished_at)) +
            '</td><td class="mono">' +
            esc((j.error || '').slice(0, 96)) +
            '</td></tr>'
          );
        })
        .join('');
      const jobTable =
        '<div class="table-wrap"><table><thead><tr><th>job</th><th>status</th><th>created</th><th>started</th><th>finished</th><th>error</th></tr></thead><tbody>' +
        (jrows || '<tr><td colspan="6" class="empty">none</td></tr>') +
        '</tbody></table></div>';
      statsEl =
        '<div class="grid-stats">' +
        '<div class="stat"><strong>' +
        (st.cve_count ?? 0) +
        '</strong><span class="muted">cves</span></div>' +
        '<div class="stat"><strong>' +
        (st.plan_count ?? 0) +
        '</strong><span class="muted">plans</span></div>' +
        '<div class="stat"><strong>' +
        (st.staged_plan_count ?? 0) +
        '</strong><span class="muted">staged</span></div>' +
        '<div class="stat"><strong>' +
        (st.host_service_count ?? 0) +
        '</strong><span class="muted">host_services</span></div>' +
        '</div>' +
        '<h2>scan jobs</h2>' +
        '<div class="panel">' +
        jobBadges +
        '</div>' +
        jobTable;
    } catch (e) {
      statsEl = '<div class="err-box">stats / jobs: ' + esc(e.message) + '</div>';
    }
    const cveJump =
      '<h2>open CVE</h2>' +
      '<div class="row-tools">' +
      '<input type="text" id="cve-goto" placeholder="CVE-2024-0001" aria-label="CVE id" />' +
      '<button type="button" class="primary" id="cve-goto-btn">go</button>' +
      '</div>';
    app.innerHTML =
      '<h1>dashboard</h1>' + healthEl + cveJump + '<div class="panel">' + statsEl + '</div>';
    const cveInp = document.getElementById('cve-goto');
    const cveBtn = document.getElementById('cve-goto-btn');
    function cveGoto() {
      const id = cveInp.value.trim();
      if (!id) return;
      location.hash = '#/cve/' + encodeURIComponent(id);
    }
    cveBtn.onclick = cveGoto;
    cveInp.onkeydown = function (ev) {
      if (ev.key === 'Enter') cveGoto();
    };
  }

  async function renderCVEs() {
    app.innerHTML = '<h1>cves</h1><p class="muted">loading…</p>';
    const params = new URLSearchParams({
      limit: String(LIMIT),
      offset: String(listState.offset),
    });
    if (listState.q) params.set('q', listState.q);
    let data;
    try {
      data = await fetchJSON('/api/v1/cves?' + params.toString());
    } catch (e) {
      app.innerHTML = '<h1>cves</h1><div class="err-box">' + esc(e.message) + '</div>';
      return;
    }
    const items = data.items || [];
    const total = data.total ?? 0;
    const start = items.length ? listState.offset + 1 : 0;
    const end = listState.offset + items.length;
    const rows = items
      .map(function (it) {
        return (
          '<tr class="clickable" data-cve="' +
          esc(it.cve_id) +
          '"><td>' +
          esc(it.cve_id) +
          '</td><td class="muted">' +
          esc(it.updated_at) +
          '</td></tr>'
        );
      })
      .join('');
    app.innerHTML =
      '<h1>cves</h1>' +
      '<div class="row-tools">' +
      '<input type="search" id="cve-q" placeholder="filter…" value="' +
      esc(listState.q) +
      '" aria-label="filter cves" />' +
      '<button type="button" class="primary" id="cve-search">search</button>' +
      '</div>' +
      '<p class="muted">' +
      (total ? start + '–' + end + ' of ' + total : 'no rows') +
      '</p>' +
      '<div class="table-wrap"><table><thead><tr><th>cve_id</th><th>updated_at</th></tr></thead><tbody>' +
      (rows || '<tr><td colspan="2" class="empty">empty</td></tr>') +
      '</tbody></table></div>' +
      '<div class="pager">' +
      '<button type="button" id="cve-prev" ' +
      (listState.offset <= 0 ? 'disabled' : '') +
      '>prev</button>' +
      '<button type="button" id="cve-next" ' +
      (listState.offset + LIMIT >= total ? 'disabled' : '') +
      '>next</button>' +
      '</div>';
    document.getElementById('cve-search').onclick = function () {
      listState.q = document.getElementById('cve-q').value.trim();
      listState.offset = 0;
      renderCVEs();
    };
    document.getElementById('cve-q').onkeydown = function (ev) {
      if (ev.key === 'Enter') document.getElementById('cve-search').click();
    };
    document.getElementById('cve-prev').onclick = function () {
      listState.offset = Math.max(0, listState.offset - LIMIT);
      renderCVEs();
    };
    document.getElementById('cve-next').onclick = function () {
      listState.offset = listState.offset + LIMIT;
      renderCVEs();
    };
    app.querySelectorAll('tr.clickable').forEach(function (tr) {
      tr.onclick = function () {
        location.hash = '#/cve/' + encodeURIComponent(tr.getAttribute('data-cve'));
      };
    });
  }

  function pickSummary(intel) {
    if (!intel) return null;
    if (Array.isArray(intel)) return intel[0] || null;
    return intel;
  }

  function renderIntelSummary(s) {
    if (!s) return '<p class="empty">no parsed fields</p>';
    const ports = Array.isArray(s.ports) ? s.ports.join(', ') : '';
    const protos = Array.isArray(s.protocols) ? s.protocols.join(', ') : '';
    const vers = Array.isArray(s.affected_versions) ? s.affected_versions.join(', ') : '';
    const fps = Array.isArray(s.service_fingerprints) ? s.service_fingerprints.join(' · ') : '';
    let refs = '';
    if (Array.isArray(s.references)) {
      refs = s.references
        .slice(0, 12)
        .map(function (u) {
          return (
            '<a href="' + esc(u) + '" target="_blank" rel="noopener">' + esc(u) + '</a>'
          );
        })
        .join('<br/>');
    }
    const pairs = [
      ['cve_id', s.cve_id],
      ['title', s.title],
      ['published_at', s.published_at],
      ['vendor', s.vendor],
      ['product', s.product],
      ['affected_versions', vers],
      ['protocols', protos],
      ['ports', ports],
      ['service_fingerprints', fps],
      ['vuln_type', s.vuln_type],
      ['attack_vector', s.attack_vector],
      [
        'detail_url',
        s.detail_url
          ? '<a href="' +
            esc(s.detail_url) +
            '" target="_blank" rel="noopener">' +
            esc(s.detail_url) +
            '</a>'
          : '',
      ],
    ];
    const dl = pairs
      .filter(function (x) {
        return x[1];
      })
      .map(function (kv) {
        const k = kv[0];
        const v = kv[1];
        const inner = typeof v === 'string' && v.indexOf('<a ') === 0 ? v : esc(v);
        return '<dt>' + esc(k) + '</dt><dd>' + inner + '</dd>';
      })
      .join('');
    const refBlock = refs
      ? '<h2>references</h2><div class="panel" style="word-break:break-all">' + refs + '</div>'
      : '';
    return '<dl class="intel-dl">' + dl + '</dl>' + refBlock;
  }

  function fmtTime(t) {
    if (t == null) return '';
    if (typeof t === 'string') return t;
    try {
      return JSON.stringify(t);
    } catch (e) {
      return String(t);
    }
  }

  function severityCell(it) {
    const sev = (it.severity || '').toLowerCase();
    const hi = sev === 'high' || sev === 'critical';
    return hi
      ? ' <span class="badge ' + esc(sev) + '">' + esc(it.severity) + '</span>'
      : esc(it.severity || '');
  }

  function evidenceBlock(it) {
    let ev = '';
    try {
      ev =
        typeof it.evidence === 'object' && it.evidence !== null
          ? JSON.stringify(it.evidence, null, 2)
          : String(it.evidence || '');
    } catch (e) {
      ev = String(it.evidence);
    }
    return (
      '<tr class="evidence-row"><td colspan="5"><details><summary class="muted">evidence</summary><pre class="json">' +
      esc(ev) +
      '</pre></details></td></tr>'
    );
  }

  function confidenceMeta(it) {
    const ev = it && it.evidence && typeof it.evidence === "object" ? it.evidence : null;
    if (!ev || ev.source !== "confidence_promoter") return "";
    const score = typeof ev.score === "number" ? ev.score.toFixed(2) : "";
    const threshold = typeof ev.threshold === "number" ? ev.threshold.toFixed(2) : "";
    const reasons = Array.isArray(ev.reasons) ? ev.reasons.join(", ") : "";
    const parts = [];
    if (score) parts.push("score " + score);
    if (threshold) parts.push("thr " + threshold);
    if (reasons) parts.push(reasons);
    if (parts.length === 0) return "";
    return '<div class="muted">confidence: ' + esc(parts.join(" | ")) + "</div>";
  }

  function ipGroupedFindingRows(it) {
    return (
      '<tr><td>' +
      severityCell(it) +
      '</td><td>' +
      esc(it.target || '') +
      '</td><td>' +
      esc(it.template_id || '') +
      '</td><td>' +
      esc(it.matcher_name || '') + confidenceMeta(it) +
      '</td><td class="muted">' +
      esc(fmtTime(it.created_at)) +
      '</td></tr>' +
      evidenceBlock(it)
    );
  }

  function isFindingsGroupedEmpty(fg) {
    if (fg == null || typeof fg !== 'object' || Array.isArray(fg)) return true;
    const tools = Object.keys(fg);
    for (let ti = 0; ti < tools.length; ti++) {
      const byCve = fg[tools[ti]];
      if (byCve == null || typeof byCve !== 'object' || Array.isArray(byCve)) continue;
      const cves = Object.keys(byCve);
      for (let ci = 0; ci < cves.length; ci++) {
        const list = byCve[cves[ci]];
        if (Array.isArray(list) && list.length > 0) return false;
      }
    }
    return true;
  }

  function renderFindingsGroupedHTML(fg) {
    const tools = Object.keys(fg).sort();
    const parts = [];
    for (let ti = 0; ti < tools.length; ti++) {
      const tool = tools[ti];
      const byCve = fg[tool];
      if (byCve == null || typeof byCve !== 'object' || Array.isArray(byCve)) continue;
      const cves = Object.keys(byCve).sort();
      const inner = [];
      let toolCount = 0;
      for (let ci = 0; ci < cves.length; ci++) {
        const cve = cves[ci];
        const list = byCve[cve];
        if (!Array.isArray(list) || list.length === 0) continue;
        toolCount += list.length;
        const rows = list.map(ipGroupedFindingRows).join('');
        inner.push(
          '<details class="group-cve"><summary>' +
            esc(cve) +
            ' <span class="muted">(' +
            list.length +
            ')</span></summary><div class="table-wrap"><table><thead><tr><th>sev</th><th>target</th><th>template</th><th>matcher</th><th>created</th></tr></thead><tbody>' +
            rows +
            '</tbody></table></div></details>'
        );
      }
      if (inner.length === 0) continue;
      parts.push(
        '<details class="group-tool" open><summary>' +
          esc(tool) +
          ' <span class="muted">(' +
          toolCount +
          ')</span></summary><div class="group-cve-stack">' +
          inner.join('') +
          '</div></details>'
      );
    }
    if (parts.length === 0) return '';
    return '<div class="findings-grouped">' + parts.join('') + '</div>';
  }

  async function renderCVE(id) {
    app.innerHTML =
      '<a href="#/cves" class="back">← cves</a><h1>' +
      esc(id) +
      '</h1><p class="muted">loading…</p>';
    let intelRaw = null;
    let intelParsed = null;
    try {
      const res = await fetch('/api/v1/cves/' + encodeURIComponent(id));
      const text = await res.text();
      if (!res.ok) throw new Error(text || res.statusText);
      try {
        intelParsed = JSON.parse(text);
      } catch (e) {
        intelParsed = null;
      }
      intelRaw = intelParsed;
    } catch (e) {
      app.innerHTML =
        '<a href="#/cves" class="back">← cves</a><h1>' +
        esc(id) +
        '</h1><div class="err-box">' +
        esc(e.message) +
        '</div>';
      return;
    }
    const summary = pickSummary(intelParsed);

    let planBlock = '<p class="muted">loading plan…</p>';
    let planFetched = null;
    try {
      const pres = await fetch('/api/v1/plans/' + encodeURIComponent(id));
      if (pres.status === 404) planFetched = null;
      else if (!pres.ok) planFetched = { error: await pres.text() };
      else {
        const t = await pres.text();
        try {
          planFetched = JSON.parse(t);
        } catch (e2) {
          planFetched = t;
        }
      }
    } catch (e) {
      planFetched = { error: e.message };
    }
    if (planFetched == null) planBlock = '<p class="empty">no plan yet</p>';
    else if (planFetched.error)
      planBlock = '<div class="err-box">' + esc(planFetched.error) + '</div>';
    else {
      const pretty =
        typeof planFetched === 'string'
          ? planFetched
          : JSON.stringify(planFetched, null, 2);
      planBlock = '<pre class="json">' + esc(pretty) + '</pre>';
    }

    let findingsRows = '';
    try {
      const f = await fetchJSON(
        '/api/v1/cves/' + encodeURIComponent(id) + '/findings?limit=100'
      );
      const items = f.items || [];
      findingsRows = items
        .map(function (it) {
          const sev = (it.severity || '').toLowerCase();
          const hi = sev === 'high' || sev === 'critical';
          const badge = hi
            ? ' <span class="badge ' + esc(sev) + '">' + esc(it.severity) + '</span>'
            : esc(it.severity || '');
          let ev = '';
          try {
            ev =
              typeof it.evidence === 'object' && it.evidence !== null
                ? JSON.stringify(it.evidence, null, 2)
                : String(it.evidence || '');
          } catch (e3) {
            ev = String(it.evidence);
          }
          return (
            '<tr><td>' +
            esc(it.tool) +
            '</td><td>' +
            badge +
            '</td><td>' +
            esc(it.target || '') +
            '</td><td>' +
            esc(it.template_id || '') + confidenceMeta(it) +
            '</td><td class="muted">' +
            esc(fmtTime(it.created_at)) +
            '</td></tr>' +
            '<tr class="evidence-row"><td colspan="5"><details><summary class="muted">evidence</summary><pre class="json">' +
            esc(ev) +
            '</pre></details></td></tr>'
          );
        })
        .join('');
    } catch (e) {
      findingsRows =
        '<tr><td colspan="5" class="err-box">' + esc(e.message) + '</td></tr>';
    }

    const rawStr = intelRaw != null ? JSON.stringify(intelRaw, null, 2) : '';

    app.innerHTML =
      '<a href="#/cves" class="back">← cves</a>' +
      '<h1>' +
      esc(id) +
      '</h1>' +
      '<h2>intel</h2>' +
      '<div class="panel">' +
      renderIntelSummary(summary) +
      '</div>' +
      '<details class="raw-json"><summary>raw intel JSON</summary><pre class="json">' +
      esc(rawStr) +
      '</pre></details>' +
      '<h2>plan</h2>' +
      '<div class="panel">' +
      planBlock +
      '</div>' +
      '<h2>findings</h2>' +
      '<div class="table-wrap"><table><thead><tr><th>tool</th><th>severity</th><th>target</th><th>template</th><th>created</th></tr></thead><tbody>' +
      (findingsRows || '<tr><td colspan="5" class="empty">none</td></tr>') +
      '</tbody></table></div>';
  }

  async function renderIP() {
    if (typeof window._ipHostOffset !== "number") window._ipHostOffset = 0;
    app.innerHTML =
      '<h1>ip</h1>' +
      '<h2>processed hosts</h2>' +
      '<p class="muted" id="ip-host-range"></p>' +
      '<div class="table-wrap" id="ip-hosts-wrap"><p class="muted">loading…</p></div>' +
      '<div class="pager" id="ip-host-pager"></div>' +
      '<h2>lookup</h2>' +
      '<div class="row-tools">' +
      '<input type="text" id="ip-val" placeholder="192.0.2.1 or host:port" aria-label="ip or host" />' +
      '<button type="button" class="primary" id="ip-go">lookup</button>' +
      '</div>' +
      '<div id="ip-out"></div>';

    const run = async function () {
      const v = document.getElementById("ip-val").value.trim();
      const out = document.getElementById("ip-out");
      if (!v) {
        out.innerHTML = '<p class="empty">enter a value</p>';
        return;
      }
      out.innerHTML = '<p class="muted">loading…</p>';
      try {
        const data = await fetchJSON(
          "/api/v1/search/ip?" + new URLSearchParams({ value: v }).toString()
        );
        const svcs = data.services || [];
        const findings = data.findings || [];
        const contextSignals = data.context_signals || [];
        const fg = data.findings_grouped;
        const cg = data.context_grouped;
        const cvesConfirmed = Array.isArray(data.cves_confirmed)
          ? data.cves_confirmed
          : [];
        const groupedEmpty = isFindingsGroupedEmpty(fg);
        const contextGroupedEmpty = isFindingsGroupedEmpty(cg);
        const svcRows = svcs
          .map(function (r) {
            return (
              "<tr><td>" +
              esc(r.ip) +
              "</td><td>" +
              esc(String(r.port)) +
              "</td><td>" +
              esc(r.proto || "") +
              "</td><td>" +
              esc(r.title || r.server || "") +
              "</td><td class=\"muted\">" +
              (r.fresh != null ? (r.fresh ? "fresh" : "stale") : "") +
              "</td></tr>"
            );
          })
          .join("");
        const fRows = findings
          .map(function (it) {
            return (
              "<tr><td>" +
              esc(it.cve_id) +
              "</td><td>" +
              esc(it.tool) +
              "</td><td>" +
              severityCell(it) +
              "</td><td>" +
              esc(it.target || "") +
              "</td></tr>"
            );
          })
          .join("");
        const flatTable =
          '<div class="table-wrap"><table><thead><tr><th>cve</th><th>tool</th><th>sev</th><th>target</th></tr></thead><tbody>' +
          (fRows || '<tr><td colspan="4" class="empty">none</td></tr>') +
          "</tbody></table></div>";
        let findingsSection = "";
        if (!groupedEmpty) {
          findingsSection +=
            '<h2>confirmed findings (by tool / CVE)</h2>' +
            '<div class="panel findings-grouped-panel">' +
            renderFindingsGroupedHTML(fg) +
            "</div>";
        }
        if (findings.length > 0) {
          if (groupedEmpty) {
            findingsSection += '<h2>confirmed findings</h2>' + flatTable;
          } else {
            findingsSection +=
              '<details class="flat-findings-wrap">' +
              '<summary class="muted">flat confirmed list (' +
              findings.length +
              ")</summary>" +
              flatTable +
              "</details>";
          }
        } else if (groupedEmpty) {
          findingsSection +=
            '<h2>confirmed findings</h2>' +
            '<div class="table-wrap"><table><thead><tr><th>cve</th><th>tool</th><th>sev</th><th>target</th></tr></thead><tbody>' +
            '<tr><td colspan="4" class="empty">none</td></tr>' +
            "</tbody></table></div>";
        }
        let contextSection = "";
        if (!contextGroupedEmpty) {
          contextSection +=
            '<h2>context signals (not confirmed)</h2>' +
            '<div class="panel findings-grouped-panel">' +
            renderFindingsGroupedHTML(cg) +
            "</div>";
        } else if (contextSignals.length === 0) {
          contextSection += '<h2>context signals (not confirmed)</h2><p class="muted">none</p>';
        }
        const confirmedBlock =
          '<h2>confirmed CVEs</h2>' +
          '<div class="panel">' +
          (cvesConfirmed.length
            ? '<ul class="cve-confirmed-list">' +
              cvesConfirmed
                .map(function (id) {
                  return (
                    '<li><a href="#/cve/' +
                    encodeURIComponent(id) +
                    '" class="mono">' +
                    esc(id) +
                    "</a></li>"
                  );
                })
                .join("") +
              "</ul>"
            : '<p class="muted">none</p>') +
          "</div>";
        out.innerHTML =
          '<p class="muted">host ' +
          esc(data.ip || v) +
          "</p>" +
          '<h2>services</h2>' +
          '<div class="table-wrap"><table><thead><tr><th>ip</th><th>port</th><th>proto</th><th>title/server</th><th>cache</th></tr></thead><tbody>' +
          (svcRows || '<tr><td colspan="5" class="empty">none</td></tr>') +
          "</tbody></table></div>" +
          confirmedBlock +
          findingsSection +
          contextSection;
      } catch (e) {
        out.innerHTML = '<div class="err-box">' + esc(e.message) + "</div>";
      }
    };

    async function loadIpTab() {
      try {
        const hosts = await fetchJSON(
          "/api/v1/hosts?limit=" +
            IP_HOST_LIMIT +
            "&offset=" +
            window._ipHostOffset
        );
        const hitems = hosts.items || [];
        const htotal = hosts.total || 0;
        const start = hitems.length ? window._ipHostOffset + 1 : 0;
        const end = window._ipHostOffset + hitems.length;
        document.getElementById("ip-host-range").textContent = htotal
          ? start + "–" + end + " of " + htotal + " hosts"
          : "no hosts in host_services cache";

        const hrows = hitems
          .map(function (h) {
            return (
              '<tr class="clickable ip-row" data-ip="' +
              esc(h.ip) +
              '"><td class="mono">' +
              esc(h.ip) +
              "</td><td>" +
              esc(h.ports || "") +
              "</td><td class=\"mono\">" +
              esc(h.cve_ids || "") +
              "</td><td>" +
              esc((h.title || "").slice(0, 72)) +
              "</td><td class=\"mono\">" +
              esc((h.banner || "").slice(0, 96)) +
              "</td><td class=\"muted\">" +
              esc((h.services || "").slice(0, 160)) +
              "</td><td class=\"muted\">" +
              esc(h.last_scan_at || "") +
              "</td></tr>"
            );
          })
          .join("");
        document.getElementById("ip-hosts-wrap").innerHTML =
          "<table><thead><tr><th>ip</th><th>ports</th><th title=\"fingerprint-gated Nuclei only\">CVEs (confirmed)</th><th>title</th><th>banner</th><th>services</th><th>last_scan</th></tr></thead><tbody>" +
          (hrows || '<tr><td colspan="7" class="empty">none</td></tr>') +
          "</tbody></table>";

        app.querySelectorAll("tr.ip-row").forEach(function (tr) {
          tr.onclick = function () {
            document.getElementById("ip-val").value = tr.getAttribute("data-ip");
            run();
          };
        });

        const prevOff = Math.max(0, window._ipHostOffset - IP_HOST_LIMIT);
        const nextOff = window._ipHostOffset + IP_HOST_LIMIT;
        document.getElementById("ip-host-pager").innerHTML =
          '<button type="button" id="ip-host-prev" ' +
          (window._ipHostOffset <= 0 ? "disabled" : "") +
          '>prev</button>' +
          '<button type="button" id="ip-host-next" ' +
          (nextOff >= htotal ? "disabled" : "") +
          ">next</button>";
        document.getElementById("ip-host-prev").onclick = function () {
          window._ipHostOffset = prevOff;
          loadIpTab();
        };
        document.getElementById("ip-host-next").onclick = function () {
          window._ipHostOffset = nextOff;
          loadIpTab();
        };
      } catch (e) {
        document.getElementById("ip-host-range").textContent = "";
        document.getElementById("ip-hosts-wrap").innerHTML =
          '<div class="err-box">' + esc(e.message) + "</div>";
      }
    }

    document.getElementById("ip-go").onclick = run;
    document.getElementById("ip-val").onkeydown = function (ev) {
      if (ev.key === "Enter") run();
    };
    loadIpTab();
  }

  async function route() {
    const r = parseHash();
    setNavActive(r);
    if (r.name === 'home') await renderHome();
    else if (r.name === 'cves') await renderCVEs();
    else if (r.name === 'cve') await renderCVE(r.id);
    else if (r.name === 'ip') await renderIP();
    else await renderHome();
  }

  window.addEventListener('hashchange', route);
  route();
})();

