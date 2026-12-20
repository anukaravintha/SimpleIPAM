const DEFAULT_SUBNET = document.body.dataset.defaultSubnet || '192.168.1.0/24';
const THEME_KEY = 'simpleipam_theme_mode';
    let themeMode = localStorage.getItem(THEME_KEY) || 'dark';
    let activeTab = 'inventory';
    let devices = [];
    let scheduledTasks = [];
    let ignoredHosts = [];
    let expandedNetworks = new Set();
    let customPinnedPrefixes = new Set();
    let revealedCredentialIds = new Set();
    let mapHighlightFilter = 'all';
    let svcModalProtoFilter = 'ALL';
    let inventoryAccordions = { approved: true, unapproved: true };
    let wasScanning = false;
    let _pollStatusBusy = false;
    let _pollHbBusy = false;
    let lastApiErrorToastAt = 0;

    const SCAN_METHOD_PROFILES = {
      light: { label: 'Light', tier: 'Fast Reachability', badgeClass: 'bg-emerald-500/15 text-emerald-400 border-emerald-500/35', chips: ['Layer-2 ARP', 'ICMP + TCP reachability', 'MAC OUI & rDNS'] },
      normal: { label: 'Normal', tier: 'Balanced', badgeClass: 'bg-blue-500/15 text-blue-400 border-blue-500/35', chips: ['ARP + ICMP', 'Top TCP & UDP Ports', 'Service Banners'] },
      heavy: { label: 'Heavy', tier: 'Deep Audit', badgeClass: 'bg-fuchsia-500/15 text-fuchsia-400 border-fuchsia-500/35', chips: ['ARP + ICMP + TCP probes', 'All TCP 1–65535', 'Selected UDP ports (privileged)', 'Deep Version Audit'] }
    };

    function esc(s) {
      return String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
    }

    function ipToNumber(ip) {
      const p = String(ip || '0.0.0.0').split('.').map(Number);
      if (p.length !== 4 || p.some(isNaN)) return 0;
      return (((p[0] << 24) >>> 0) + ((p[1] << 16) >>> 0) + ((p[2] << 8) >>> 0) + (p[3] >>> 0)) >>> 0;
    }

    function getSlash24Prefix(input) {
      const raw = String(input || '').trim();
      const m = raw.match(/^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?:\/(\d{1,2})|-(\d{1,3}))?$/);
      if (!m) return null;
      const octets = m[1].split('.').map(Number);
      if (octets.length !== 4 || octets.some(x => !Number.isInteger(x) || x < 0 || x > 255)) return null;
      if (m[2] !== undefined && (Number(m[2]) < 0 || Number(m[2]) > 32)) return null;
      if (m[3] !== undefined && Number(m[3]) > 255) return null;
      return `${octets[0]}.${octets[1]}.${octets[2]}`;
    }

    function formatDurationShort(sec) {
      const s = Math.max(0, Math.floor(Number(sec) || 0));
      const m = Math.floor(s / 60);
      const rem = s % 60;
      if (m >= 60) return `${Math.floor(m / 60)}h ${m % 60}m`;
      if (m > 0) return `${m}m ${String(rem).padStart(2, '0')}s`;
      return `${rem}s`;
    }

    function showToast(msg, tone = 'info') {
      const box = document.getElementById('toast-container');
      if (!box) return;
      const styles = {
        success: 'bg-emerald-950/95 border-emerald-500/50 text-emerald-200',
        error: 'bg-red-950/95 border-red-500/50 text-red-200',
        warning: 'bg-amber-950/95 border-amber-500/50 text-amber-200',
        info: 'theme-panel border'
      };
      const el = document.createElement('div');
      el.className = `pointer-events-auto border rounded-xl px-4 py-3 text-xs font-medium shadow-xl transition-opacity duration-300 ${styles[tone] || styles.info}`;
      el.textContent = msg;
      box.appendChild(el);
      setTimeout(() => { el.style.opacity = '0'; setTimeout(() => el.remove(), 300); }, 3200);
    }

    async function apiFetch(url, opts = {}) {
      const controller = new AbortController();
      const t = setTimeout(() => controller.abort(), 12000);
      try {
        const res = await fetch(url, {
          headers: { 'Content-Type': 'application/json', ...(opts.headers || {}) },
          signal: controller.signal,
          ...opts
        });
        if (res.status === 401) {
          window.location.href = '/login';
          return null;
        }
        return res;
      } catch (err) {
        const now = Date.now();
        if (now - lastApiErrorToastAt > 10000) {
          if (err && err.name === 'AbortError') {
            showToast('The server request timed out. Please try again.', 'warning');
          } else {
            showToast('Unable to reach the SimpleIPAM server.', 'error');
          }
          lastApiErrorToastAt = now;
        }
        return null;
      } finally {
        clearTimeout(t);
      }
    }

    function applyThemeMode(m) {
      themeMode = ['dark', 'light', 'auto'].includes(m) ? m : 'dark';
      localStorage.setItem(THEME_KEY, themeMode);
      const eff = themeMode === 'auto'
        ? (window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark')
        : themeMode;
      document.documentElement.setAttribute('data-theme', eff);
      const lbl = document.getElementById('theme-toggle-label');
      if (lbl) lbl.textContent = themeMode === 'light' ? '☀️ Light' : (themeMode === 'auto' ? '🖥️ Auto' : '🌙 Dark');
      refreshAllScrollIndicators();
    }

    function cycleThemeMode(e) {
      if (e) e.stopPropagation();
      const order = ['dark', 'light', 'auto'];
      applyThemeMode(order[(order.indexOf(themeMode) + 1) % order.length]);
    }

    function toggleUserMenu(e) {
      if (e) e.stopPropagation();
      const dd = document.getElementById('user-menu-dropdown');
      if (dd) dd.classList.toggle('hidden');
    }

    function closeUserMenu() {
      const dd = document.getElementById('user-menu-dropdown');
      if (dd) dd.classList.add('hidden');
    }

    document.addEventListener('click', e => {
      const w = document.getElementById('user-menu-wrapper');
      if (w && !w.contains(e.target)) closeUserMenu();
    });

    function switchTab(name) {
      activeTab = name;
      ['inventory', 'map', 'scanner', 'logs'].forEach(t => {
        const btn = document.getElementById(`tab-btn-${t}`);
        const pan = document.getElementById(`tab-panel-${t}`);
        const act = t === name;
        if (btn) {
          btn.className = act
            ? 'tab-btn shrink-0 inline-flex items-center gap-2 px-4 py-2.5 rounded-lg text-xs sm:text-sm font-semibold bg-blue-600 text-white shadow-sm transition cursor-pointer'
            : 'tab-btn shrink-0 inline-flex items-center gap-2 px-4 py-2.5 rounded-lg text-xs sm:text-sm font-semibold theme-panel theme-muted border transition cursor-pointer';
        }
        if (pan) pan.classList.toggle('hidden', !act);
      });
      if (name === 'inventory') refreshAllScrollIndicators();
      if (name === 'map') renderMap();
      if (name === 'scanner') { loadTasks(); renderPendingQueue(); updateTargetPreview(); }
      if (name === 'logs') loadLogs();
    }

    function toggleInventoryAccordion(k) {
      inventoryAccordions[k] = !inventoryAccordions[k];
      document.getElementById(`body-${k}`)?.classList.toggle('hidden', !inventoryAccordions[k]);
      const c = document.getElementById(`chev-${k}`);
      if (c) c.textContent = inventoryAccordions[k] ? '▼' : '▶';
      if (inventoryAccordions[k]) refreshAllScrollIndicators();
    }

    function focusInventorySection(k) {
      switchTab('inventory');
      if (!inventoryAccordions[k]) toggleInventoryAccordion(k);
    }

    function applyTableHeightMode() {
      const mode = document.getElementById('table-height-mode')?.value || 'bounded';
      const appWrap = document.getElementById('scroll-wrap-approved');
      const unappWrap = document.getElementById('scroll-wrap-unapproved');
      if (appWrap) {
        appWrap.classList.toggle('max-h-[58vh]', mode === 'bounded');
        appWrap.classList.toggle('max-h-none', mode === 'expanded');
      }
      if (unappWrap) {
        unappWrap.classList.toggle('max-h-[45vh]', mode === 'bounded');
        unappWrap.classList.toggle('max-h-none', mode === 'expanded');
      }
      refreshAllScrollIndicators();
    }

    function updateTableScrollIndicator(sectionKey) {
      const wrap = document.getElementById(`scroll-wrap-${sectionKey}`);
      const posEl = document.getElementById(`scroll-pos-${sectionKey}`);
      const barEl = document.getElementById(`scroll-bar-${sectionKey}`);
      const leftBtn = document.getElementById(`scroll-left-${sectionKey}`);
      const rightBtn = document.getElementById(`scroll-right-${sectionKey}`);
      const startBtn = document.getElementById(`scroll-start-${sectionKey}`);
      const endBtn = document.getElementById(`scroll-end-${sectionKey}`);
      if (!wrap || !posEl || !barEl || !leftBtn || !rightBtn) return;

      const maxScroll = Math.max(0, wrap.scrollWidth - wrap.clientWidth);
      if (maxScroll <= 2) {
        posEl.textContent = 'All visible';
        barEl.style.width = '100%';
        barEl.style.marginLeft = '0%';
        leftBtn.disabled = true;
        rightBtn.disabled = true;
        if (startBtn) startBtn.disabled = true;
        if (endBtn) endBtn.disabled = true;
        return;
      }

      const ratio = Math.min(1, Math.max(0, wrap.scrollLeft / maxScroll));
      const pct = Math.round(ratio * 100);
      const thumbWidthPct = Math.max(18, Math.min(100, Math.round((wrap.clientWidth / wrap.scrollWidth) * 100)));
      posEl.textContent = `${pct}%`;
      barEl.style.width = `${thumbWidthPct}%`;
      barEl.style.marginLeft = `${ratio * Math.max(0, 100 - thumbWidthPct)}%`;
      leftBtn.disabled = wrap.scrollLeft <= 2;
      rightBtn.disabled = wrap.scrollLeft >= maxScroll - 2;
      if (startBtn) startBtn.disabled = wrap.scrollLeft <= 2;
      if (endBtn) endBtn.disabled = wrap.scrollLeft >= maxScroll - 2;
    }

    function scrollInventoryTable(sectionKey, deltaX) {
      const wrap = document.getElementById(`scroll-wrap-${sectionKey}`);
      if (wrap) {
        wrap.scrollBy({ left: deltaX, behavior: 'smooth' });
        setTimeout(() => updateTableScrollIndicator(sectionKey), 180);
      }
    }

    function scrollInventoryTableEdge(sectionKey, edge) {
      const wrap = document.getElementById(`scroll-wrap-${sectionKey}`);
      if (wrap) {
        wrap.scrollTo({ left: edge === 'end' ? wrap.scrollWidth : 0, behavior: 'smooth' });
        setTimeout(() => updateTableScrollIndicator(sectionKey), 220);
      }
    }

    function refreshAllScrollIndicators() {
      requestAnimationFrame(() => {
        updateTableScrollIndicator('approved');
        updateTableScrollIndicator('unapproved');
      });
    }

    function enablePracticalScrollInteractions() {
      document.querySelectorAll('.ipam-scroll-wrap').forEach(wrap => {
        if (wrap._practicalScrollAttached) return;
        wrap._practicalScrollAttached = true;

        wrap.addEventListener('wheel', e => {
          if (e.shiftKey && wrap.scrollWidth > wrap.clientWidth) {
            e.preventDefault();
            wrap.scrollLeft += e.deltaY || e.deltaX;
          }
        }, { passive: false });

        let isDown = false;
        let startX = 0;
        let startScrollLeft = 0;

        wrap.addEventListener('mousedown', e => {
          if (e.button !== 0) return;
          if (e.target.closest('button, a, input, select, textarea, label')) return;
          if (wrap.scrollWidth <= wrap.clientWidth) return;
          isDown = true;
          startX = e.pageX - wrap.offsetLeft;
          startScrollLeft = wrap.scrollLeft;
        });

        wrap.addEventListener('mousemove', e => {
          if (!isDown) return;
          const x = e.pageX - wrap.offsetLeft;
          const walk = x - startX;
          if (Math.abs(walk) > 4) {
            wrap.classList.add('is-dragging');
            wrap.scrollLeft = startScrollLeft - walk;
          }
        });

        const stopDrag = () => {
          if (!isDown) return;
          isDown = false;
          wrap.classList.remove('is-dragging');
        };
        wrap.addEventListener('mouseup', stopDrag);
        wrap.addEventListener('mouseleave', stopDrag);
      });
    }

    async function loadAllData() {
      const [devRes, ignRes, taskRes] = await Promise.all([
        apiFetch('/api/devices'),
        apiFetch('/api/ignored'),
        apiFetch('/api/tasks')
      ]);
      if (devRes && devRes.ok) devices = await devRes.json();
      if (ignRes && ignRes.ok) ignoredHosts = await ignRes.json();
      if (taskRes && taskRes.ok) scheduledTasks = await taskRes.json();

      if (expandedNetworks.size === 0 && devices.length > 0) {
        const p = getSlash24Prefix(devices[0].ip_address);
        if (p) expandedNetworks.add(p);
      }
      renderAll();
      renderScheduledTasks();
    }

    function getDetectedNetworks() {
      const byPrefix = {};
      devices.forEach(d => {
        const p = getSlash24Prefix(d.ip_address);
        if (!p) return;
        if (!byPrefix[p]) byPrefix[p] = { prefix: p, cidr: `${p}.0/24`, byIp: {}, usedCount: 0, deviceCount: 0, specialCount: 0, onlineCount: 0, pendingCount: 0 };
        byPrefix[p].byIp[d.ip_address] = d;
        byPrefix[p].deviceCount += 1;
        const lastOctet = Number(String(d.ip_address).split('.').pop());
        if (lastOctet === 0 || lastOctet === 255) byPrefix[p].specialCount += 1;
        else byPrefix[p].usedCount += 1;
        if (d.is_online) byPrefix[p].onlineCount += 1;
        if (!d.approved) byPrefix[p].pendingCount += 1;
      });
      customPinnedPrefixes.forEach(p => {
        if (!byPrefix[p]) byPrefix[p] = { prefix: p, cidr: `${p}.0/24`, byIp: {}, usedCount: 0, deviceCount: 0, specialCount: 0, onlineCount: 0, pendingCount: 0 };
      });
      if (Object.keys(byPrefix).length === 0) {
        const defP = getSlash24Prefix(document.getElementById('map-subnet-input')?.value) || '192.168.1';
        byPrefix[defP] = { prefix: defP, cidr: `${defP}.0/24`, byIp: {}, usedCount: 0, deviceCount: 0, specialCount: 0, onlineCount: 0, pendingCount: 0 };
      }
      return Object.values(byPrefix)
        .sort((a, b) => ipToNumber(`${a.prefix}.0`) - ipToNumber(`${b.prefix}.0`))
        .map(n => ({ ...n, pct: Math.min(100, (n.usedCount / 254) * 100).toFixed(1) }));
    }

    function renderAll() {
      const approved = devices.filter(d => Boolean(d.approved));
      const pending = devices.filter(d => !d.approved);
      const online = devices.filter(d => d.is_online).length;

      document.getElementById('stat-total').textContent = devices.length;
      document.getElementById('stat-online').textContent = online;
      document.getElementById('stat-approved').textContent = approved.length;
      document.getElementById('stat-discovered').textContent = pending.length;
      document.getElementById('badge-inventory').textContent = devices.length;
      document.getElementById('badge-scanner').textContent = pending.length;
      document.getElementById('badge-ignored').textContent = ignoredHosts.length;

      const nets = getDetectedNetworks();
      document.getElementById('badge-map').textContent = `${nets.length} /24`;
      const netSel = document.getElementById('inv-filter-net');
      if (netSel) {
        const prev = netSel.value;
        netSel.innerHTML = '<option value="">All /24 Networks</option>' +
          nets.map(n => `<option value="${esc(n.prefix)}">${esc(n.cidr)} (${n.deviceCount} devices)</option>`).join('');
        if (nets.some(n => n.prefix === prev)) netSel.value = prev;
      }

      renderInventory();
      renderMap();
      renderPendingQueue();
    }

    function toggleCredentialReveal(id) {
      if (revealedCredentialIds.has(id)) revealedCredentialIds.delete(id);
      else revealedCredentialIds.add(id);
      renderInventory();
    }

    function copyHostPassword(id) {
      const dev = devices.find(d => d.id === id);
      if (!dev || !dev.host_password) return;
      const ta = document.createElement('textarea');
      ta.value = dev.host_password;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      try {
        document.execCommand('copy');
        showToast(`Copied password for ${dev.ip_address}`, 'success');
      } finally {
        document.body.removeChild(ta);
      }
    }

    function getProtocolBadgeStyle(proto) {
      const p = String(proto || '').toUpperCase();
      if (p === 'ICMP') return 'bg-emerald-500/15 text-emerald-500 border-emerald-500/35';
      if (p === 'ARP') return 'bg-purple-500/15 text-purple-400 border-purple-500/35';
      if (p === 'UDP') return 'bg-amber-500/15 text-amber-500 border-amber-500/35';
      if (p === 'CUSTOM') return 'bg-fuchsia-500/15 text-fuchsia-400 border-fuchsia-500/35';
      return 'bg-sky-500/15 text-sky-400 border-sky-500/35';
    }

    function renderServiceBadgesCell(dev) {
      const svcs = Array.isArray(dev.services) ? dev.services : [];
      if (svcs.length === 0) {
        return `<button type="button" onclick="openServicesModal(${dev.id})" class="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md text-xs font-mono theme-subtle theme-muted hover:border-blue-500 border transition cursor-pointer">0 Protocols ↗</button>`;
      }
      const tip = svcs.map(s => (s.proto === 'ICMP' || s.proto === 'ARP') ? s.proto : `${s.port}/${s.proto} ${s.name}`).join(', ');
      return `<button type="button" onclick="openServicesModal(${dev.id})" title="${esc(tip)}" class="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md text-xs font-mono font-semibold bg-sky-500/15 hover:bg-sky-500/25 text-sky-400 border border-sky-500/35 transition cursor-pointer">${svcs.length} ${svcs.length === 1 ? 'Protocol' : 'Protocols'} ↗</button>`;
    }

    function buildInventoryRow(dev) {
      const hasCred = Boolean(dev.host_username || dev.host_password);
      const isShown = revealedCredentialIds.has(dev.id);
      const credHtml = !hasCred
        ? '<span class="theme-muted">—</span>'
        : isShown
          ? `<div class="inline-flex items-center gap-1.5 font-mono text-xs whitespace-nowrap">
               <span>${esc(dev.host_username || '—')}</span><span class="theme-muted">/</span><span class="text-amber-500 font-semibold">${esc(dev.host_password || '—')}</span>
               <button type="button" onclick="toggleCredentialReveal(${dev.id})" class="px-1.5 py-0.5 rounded theme-subtle border text-[11px] cursor-pointer">Hide</button>
               <button type="button" onclick="copyHostPassword(${dev.id})" class="px-1.5 py-0.5 rounded bg-blue-500/15 text-blue-400 border border-blue-500/35 text-[11px] cursor-pointer">Copy</button>
             </div>`
          : `<div class="inline-flex items-center gap-1.5 font-mono text-xs whitespace-nowrap">
               <span class="theme-muted">•••• / ••••••••</span>
               <button type="button" onclick="toggleCredentialReveal(${dev.id})" class="px-1.5 py-0.5 rounded theme-subtle border text-[11px] cursor-pointer">Show</button>
             </div>`;

      const allocBadge = dev.approved
        ? `<span class="px-2.5 py-0.5 rounded-full text-xs font-semibold bg-blue-500/15 text-blue-400 border border-blue-500/30">${esc(dev.allocation_type)}</span>`
        : `<span class="px-2.5 py-0.5 rounded-full text-xs font-semibold bg-fuchsia-500/20 text-fuchsia-400 border border-fuchsia-500/40">Not Approved</span>`;

      const statusBadge = dev.is_online
        ? `<span class="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-semibold bg-emerald-500/15 text-emerald-500 border border-emerald-500/35"><span class="w-1.5 h-1.5 rounded-full bg-emerald-500"></span>Online</span>`
        : `<span class="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-semibold theme-subtle theme-muted border"><span class="w-1.5 h-1.5 rounded-full bg-slate-400"></span>Offline</span>`;

      const noteBtn = dev.notes
        ? `<button type="button" onclick="openNotesModal(${dev.id})" title="${esc(dev.notes)}" class="px-2.5 py-1 rounded-md text-xs font-semibold bg-indigo-500/15 text-indigo-400 border border-indigo-500/35 cursor-pointer">View Note</button>`
        : `<button type="button" onclick="openNotesModal(${dev.id})" class="px-2.5 py-1 rounded-md text-xs font-medium theme-subtle theme-muted border cursor-pointer">+ Note</button>`;

      const actions = !dev.approved
        ? `<div class="inline-flex items-center gap-1.5 whitespace-nowrap">
             <button type="button" onclick="approveOnePending(${dev.id}, this)" class="px-2.5 py-1 rounded-md text-xs font-semibold bg-emerald-500 hover:bg-emerald-400 disabled:opacity-50 text-slate-950 cursor-pointer">Approve</button>
             <button type="button" onclick="openApproveModal(${dev.id})" class="px-2.5 py-1 rounded-md text-xs font-medium theme-subtle border cursor-pointer">Review</button>
             <button type="button" onclick="openDeleteModal(${dev.id}, true)" class="px-2.5 py-1 rounded-md text-xs font-semibold bg-red-500/15 text-red-500 border border-red-500/40 cursor-pointer">Reject</button>
           </div>`
        : `<div class="inline-flex items-center gap-1.5 whitespace-nowrap">
             <button type="button" onclick="openModalById(${dev.id})" class="px-2.5 py-1 rounded-md text-xs font-medium theme-subtle border cursor-pointer">Edit</button>
             <button type="button" onclick="openDeleteModal(${dev.id}, false)" class="px-2.5 py-1 rounded-md text-xs font-semibold bg-red-500/15 text-red-500 border border-red-500/40 cursor-pointer">Del</button>
           </div>`;

      return `
        <tr class="theme-row transition">
          <td class="py-3 px-4 font-mono font-bold sticky-col-left whitespace-nowrap ${!dev.approved ? 'text-fuchsia-400' : ''}">${esc(dev.ip_address)}</td>
          <td class="py-3 px-4 font-medium whitespace-nowrap">${esc(dev.hostname) || '<span class="theme-muted">—</span>'}</td>
          <td class="py-3 px-4 whitespace-nowrap"><span class="px-2.5 py-0.5 rounded-md text-xs font-medium theme-subtle border">${esc(dev.device_type)}</span></td>
          <td class="py-3 px-4 whitespace-nowrap">${allocBadge}</td>
          <td class="py-3 px-4 whitespace-nowrap"><span class="font-mono text-xs">${esc(dev.mac_address) || '—'}</span>${dev.vendor ? ` <span class="text-xs theme-muted">&middot; ${esc(dev.vendor)}</span>` : ''}</td>
          <td class="py-3 px-4 whitespace-nowrap">${renderServiceBadgesCell(dev)}</td>
          <td class="py-3 px-4 whitespace-nowrap">${credHtml}</td>
          <td class="py-3 px-4 whitespace-nowrap">${statusBadge}</td>
          <td class="py-3 px-4 font-mono text-xs theme-muted whitespace-nowrap">${esc(dev.last_seen) || 'Never'}</td>
          <td class="py-3 px-4 whitespace-nowrap">${noteBtn}</td>
          <td class="py-3 px-4 text-right sticky-col-right whitespace-nowrap">${actions}</td>
        </tr>
      `;
    }

    function renderInventory() {
      const q = (document.getElementById('inv-search')?.value || '').trim().toLowerCase();
      const netF = document.getElementById('inv-filter-net')?.value || '';
      const typeF = document.getElementById('inv-filter-type')?.value || '';
      const statusF = document.getElementById('inv-filter-status')?.value || '';

      const filtered = devices.filter(d => {
        if (netF && getSlash24Prefix(d.ip_address) !== netF) return false;
        if (typeF && d.device_type !== typeF) return false;
        if (statusF !== '' && String(d.is_online) !== statusF) return false;
        if (q) {
          const svcs = (d.services || []).map(s => `${s.port} ${s.proto} ${s.name} ${s.banner}`).join(' ');
          const hay = `${d.ip_address} ${d.hostname} ${d.mac_address} ${d.vendor} ${svcs} ${d.notes || ''}`.toLowerCase();
          if (!hay.includes(q)) return false;
        }
        return true;
      });

      const appList = filtered.filter(d => Boolean(d.approved));
      const unappList = filtered.filter(d => !d.approved);

      document.getElementById('approved-section-count').textContent = appList.length;
      document.getElementById('approved-online-pill').textContent = `${appList.filter(d => d.is_online).length} Online`;
      document.getElementById('approved-offline-pill').textContent = `${appList.filter(d => !d.is_online).length} Offline`;
      document.getElementById('approved-tbody').innerHTML = appList.length === 0
        ? '<tr><td colspan="11" class="py-8 text-center theme-muted">No approved devices match your current filter.</td></tr>'
        : appList.map(buildInventoryRow).join('');

      document.getElementById('unapproved-section-count').textContent = unappList.length;
      document.getElementById('unapproved-online-pill').textContent = `${unappList.filter(d => d.is_online).length} Online`;
      const appAllBtn = document.getElementById('inv-approve-all-btn');
      if (appAllBtn) appAllBtn.classList.toggle('hidden', unappList.length === 0);
      document.getElementById('unapproved-tbody').innerHTML = unappList.length === 0
        ? '<tr><td colspan="11" class="py-8 text-center theme-muted">No unapproved hosts pending review.</td></tr>'
        : unappList.map(buildInventoryRow).join('');

      refreshAllScrollIndicators();
    }

    // SUBNET MAP
    function toggleNetworkExpand(p) {
      if (expandedNetworks.has(p)) expandedNetworks.delete(p);
      else expandedNetworks.add(p);
      renderMap();
    }
    function expandAllNetworks() { getDetectedNetworks().forEach(n => expandedNetworks.add(n.prefix)); renderMap(); }
    function collapseAllNetworks() { expandedNetworks.clear(); renderMap(); }

    function setMapHighlight(mode) {
      mapHighlightFilter = mode;
      document.querySelectorAll('.map-filter-btn').forEach(btn => {
        const act = btn.getAttribute('data-map-filter') === mode;
        btn.className = act
          ? 'map-filter-btn px-2.5 py-1 rounded-md font-semibold bg-blue-600 text-white cursor-pointer'
          : 'map-filter-btn px-2.5 py-1 rounded-md font-medium theme-subtle theme-muted border cursor-pointer';
      });
      renderMap();
    }

    function openCustomSlash24() {
      const raw = (document.getElementById('map-subnet-input')?.value || '').trim();
      const mask = raw.includes('/') ? raw.split('/').pop() : '24';
      const p = getSlash24Prefix(raw);
      if (!p || raw.includes('-') || mask !== '24') {
        showToast('Enter a valid IPv4 /24 network (e.g. 10.20.30.0/24)', 'error');
        return;
      }
      customPinnedPrefixes.add(p);
      expandedNetworks.add(p);
      renderMap();
    }

    function renderMap() {
      const nets = getDetectedNetworks();
      document.getElementById('detected-nets-count').textContent = `${nets.length} ${nets.length === 1 ? 'network' : 'networks'}`;
      const list = document.getElementById('network-accordion-list');
      if (!list) return;
      list.innerHTML = '';

      nets.forEach(net => {
        const exp = expandedNetworks.has(net.prefix);
        const card = document.createElement('section');
        card.className = `theme-panel border ${exp ? 'border-blue-500/60' : ''} rounded-xl overflow-hidden shadow-sm`;

        const hdr = document.createElement('div');
        hdr.className = 'w-full px-4 py-3.5 flex flex-col md:flex-row md:items-center justify-between gap-3 theme-header cursor-pointer select-none';
        hdr.onclick = () => toggleNetworkExpand(net.prefix);
        hdr.innerHTML = `
          <div class="flex flex-wrap items-center gap-2.5">
            <span class="inline-flex items-center justify-center w-6 h-6 rounded-md theme-subtle border text-xs text-blue-500 transition-transform ${exp ? 'rotate-90' : ''}">▶</span>
            <span class="font-mono text-sm sm:text-base font-bold">${esc(net.cidr)}</span>
            <span class="text-xs font-mono theme-muted">(${esc(net.prefix)}.1 – .254; .0/.255 reserved unless assigned)</span>
            ${net.pendingCount > 0 ? `<span class="px-2 py-0.5 rounded-full text-xs font-semibold bg-fuchsia-500/20 text-fuchsia-400 border border-fuchsia-500/40">${net.pendingCount} Not Approved</span>` : ''}
          </div>
          <div class="flex items-center gap-3 text-xs">
            <span class="px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-500 font-semibold">${net.onlineCount} online</span>
            <div class="hidden sm:block w-24 h-1.5 theme-subtle rounded-full overflow-hidden border">
              <div class="h-full bg-blue-500" style="width:${Math.min(100, Number(net.pct))}%"></div>
            </div>
            <span class="font-mono font-semibold">${net.usedCount}/254 (${net.pct}%)</span>
            ${net.specialCount > 0 ? `<span class="px-2 py-0.5 rounded theme-subtle border theme-muted">${net.specialCount} reserved assigned</span>` : ''}
          </div>
        `;
        card.appendChild(hdr);

        if (exp) {
          const body = document.createElement('div');
          body.className = 'p-3.5 sm:p-5 border-t theme-border theme-panel max-h-[55vh] overflow-y-auto ipam-scroll-wrap';
          const grid = document.createElement('div');
          grid.className = 'grid grid-cols-5 sm:grid-cols-10 md:grid-cols-16 xl:grid-cols-20 gap-1.5';
          for (let i = 0; i <= 255; i++) {
            const ip = `${net.prefix}.${i}`;
            const dev = net.byIp[ip];
            const reserved = i === 0 || i === 255;
            const cell = document.createElement('button');
            cell.type = 'button';
            const kind = !dev ? (reserved ? 'reserved' : 'free') : (!dev.approved ? 'unapproved' : (dev.is_online ? 'online' : 'offline'));
            const dim = mapHighlightFilter !== 'all' && mapHighlightFilter !== kind ? ' opacity-25' : '';
            if (!dev && reserved) {
              cell.disabled = true;
              cell.className = `theme-subtle theme-muted border border-dashed rounded-md py-2 sm:py-1.5 text-xs font-mono opacity-50 cursor-not-allowed${dim}`;
              cell.textContent = `.${i}`;
              cell.title = `${ip} — Reserved network/broadcast address in a /24`;
            } else if (!dev) {
              cell.className = `theme-subtle theme-muted hover:border-blue-500 border rounded-md py-2 sm:py-1.5 text-xs font-mono cursor-pointer transition${dim}`;
              cell.textContent = `.${i}`;
              cell.title = `${ip} — Free (Click to assign)`;
              cell.onclick = () => openModal(null, ip);
            } else if (!dev.approved) {
              cell.className = `relative cell-pending-approval bg-fuchsia-500/20 text-fuchsia-400 border-2 border-dashed border-fuchsia-400 rounded-md py-2 sm:py-1.5 text-xs font-mono font-bold cursor-pointer transition${dim}`;
              cell.innerHTML = `.${i}<span class="absolute -top-1 -right-1 w-2 h-2 rounded-full bg-fuchsia-400 animate-ping"></span>`;
              cell.title = `${ip} — NOT APPROVED`;
              cell.onclick = () => openApproveModal(dev.id);
            } else if (dev.is_online) {
              cell.className = `bg-emerald-500/20 text-emerald-500 border border-emerald-500 rounded-md py-2 sm:py-1.5 text-xs font-mono font-semibold cursor-pointer transition${dim}`;
              cell.textContent = `.${i}`;
              cell.title = `${ip} | ${dev.hostname || 'No hostname'}`;
              cell.onclick = () => openServicesModal(dev.id);
            } else {
              cell.className = `bg-amber-500/20 text-amber-500 border border-amber-500 rounded-md py-2 sm:py-1.5 text-xs font-mono font-semibold cursor-pointer transition${dim}`;
              cell.textContent = `.${i}`;
              cell.title = `${ip} | ${dev.hostname || 'No hostname'} (Offline)`;
              cell.onclick = () => openServicesModal(dev.id);
            }
            grid.appendChild(cell);
          }
          body.appendChild(grid);
          card.appendChild(body);
        }
        list.appendChild(card);
      });
    }

    // SERVICES MODAL
    function openServicesModal(id) {
      const dev = devices.find(d => d.id === id);
      if (!dev) return;
      document.getElementById('svc-device-id').value = dev.id;
      document.getElementById('svc-modal-subtitle').textContent = `${dev.ip_address}${dev.hostname ? ' — ' + dev.hostname : ''}`;
      document.getElementById('svc-last-probed').textContent = dev.last_probed || dev.last_seen || 'Not probed yet';
      document.getElementById('svc-status-badge').textContent = dev.is_online ? 'Online' : 'Offline';
      svcModalProtoFilter = 'ALL';
      document.querySelectorAll('.svc-proto-btn').forEach(b => {
        const active = b.getAttribute('data-svc-proto') === 'ALL';
        b.className = active
          ? 'svc-proto-btn px-2.5 py-1 rounded-md font-semibold bg-blue-600 text-white cursor-pointer'
          : 'svc-proto-btn px-2.5 py-1 rounded-md font-medium theme-subtle theme-muted border cursor-pointer';
      });
      document.getElementById('svc-filter-input').value = '';
      filterServicesModalTable();
      const m = document.getElementById('services-backdrop');
      m.classList.remove('hidden');
      m.classList.add('flex');
    }
    function closeServicesModal() {
      const m = document.getElementById('services-backdrop');
      m.classList.add('hidden');
      m.classList.remove('flex');
    }
    function toggleCustomPortsInput() {
      const mode = document.getElementById('svc-probe-mode')?.value || 'normal';
      document.getElementById('svc-custom-ports')?.classList.toggle('hidden', mode !== 'custom');
    }
    function setSvcProtoFilter(proto) {
      svcModalProtoFilter = proto;
      document.querySelectorAll('.svc-proto-btn').forEach(b => {
        const active = b.getAttribute('data-svc-proto') === proto;
        b.className = active
          ? 'svc-proto-btn px-2.5 py-1 rounded-md font-semibold bg-blue-600 text-white cursor-pointer'
          : 'svc-proto-btn px-2.5 py-1 rounded-md font-medium theme-subtle theme-muted border cursor-pointer';
      });
      filterServicesModalTable();
    }
    function filterServicesModalTable() {
      const id = Number(document.getElementById('svc-device-id')?.value);
      const dev = devices.find(d => d.id === id);
      const tbody = document.getElementById('svc-tbody');
      if (!dev || !tbody) return;
      const q = (document.getElementById('svc-filter-input')?.value || '').trim().toLowerCase();
      const svcs = (dev.services || []).map((s, idx) => ({ ...s, _idx: idx })).filter(s => {
        const p = String(s.proto || '').toUpperCase();
        if (svcModalProtoFilter === 'L2L3' && p !== 'ICMP' && p !== 'ARP') return false;
        if (svcModalProtoFilter === 'TCP' && p !== 'TCP') return false;
        if (svcModalProtoFilter === 'UDP' && p !== 'UDP') return false;
        if (svcModalProtoFilter === 'CUSTOM' && !s.custom && p !== 'CUSTOM') return false;
        if (!q) return true;
        return `${s.port} ${s.proto} ${s.name} ${s.banner}`.toLowerCase().includes(q);
      });
      if (svcs.length === 0) {
        tbody.innerHTML = '<tr><td colspan="5" class="py-8 text-center theme-muted">No detected protocols yet. Click "Probe Now" above.</td></tr>';
        return;
      }
      tbody.innerHTML = svcs.map(s => {
        const badgeCls = getProtocolBadgeStyle(s.proto);
        const portLabel = Number(s.port) === 0 ? esc(s.proto) : `${esc(s.port)} / ${esc(s.proto)}`;
        return `
          <tr class="theme-row">
            <td class="py-2.5 px-3.5 font-mono font-bold whitespace-nowrap"><span class="px-2 py-0.5 rounded border ${badgeCls}">${portLabel}</span></td>
            <td class="py-2.5 px-3.5 font-semibold whitespace-nowrap">${esc(s.name)}</td>
            <td class="py-2.5 px-3.5 font-mono theme-muted">${esc(s.banner || '—')}</td>
            <td class="py-2.5 px-3.5 whitespace-nowrap"><span class="px-2 py-0.5 rounded-full text-[11px] font-semibold ${s.state === 'open' ? 'bg-emerald-500/15 text-emerald-500' : 'theme-subtle theme-muted border'}">${esc(s.state || 'open')}</span></td>
            <td class="py-2.5 px-3.5 text-right whitespace-nowrap"><button type="button" onclick="removeServiceFromDevice(${dev.id}, ${s._idx})" class="text-red-500 hover:underline text-[11px] cursor-pointer">Remove</button></td>
          </tr>
        `;
      }).join('');
    }
    async function probeSingleIpServices() {
      const id = Number(document.getElementById('svc-device-id')?.value);
      const mode = document.getElementById('svc-probe-mode')?.value || 'normal';
      const custom_ports = (document.getElementById('svc-custom-ports')?.value || '').trim();
      const btn = document.getElementById('svc-probe-now-btn');
      if (btn) { btn.disabled = true; btn.textContent = 'Probing...'; }
      try {
        const res = await apiFetch(`/api/devices/${id}/probe`, { method: 'POST', body: JSON.stringify({ mode, custom_ports }) });
        if (res && res.ok) {
          const result = await res.json();
          await loadAllData();
          filterServicesModalTable();
          showToast(result.online ? `Probe completed: ${result.count} service/protocol entries found` : 'No response detected; host marked offline', result.online ? 'success' : 'warning');
        } else if (res) {
          const err = await res.json();
          showToast(err.error || 'Probe failed', 'error');
        }
      } finally {
        if (btn) { btn.disabled = false; btn.textContent = 'Probe Now'; }
      }
    }
    async function saveManualCustomService() {
      const id = Number(document.getElementById('svc-device-id')?.value);
      const payload = {
        action: 'add',
        proto: document.getElementById('man-svc-proto').value,
        port: Number(document.getElementById('man-svc-port').value || 0),
        name: document.getElementById('man-svc-name').value,
        banner: document.getElementById('man-svc-banner').value
      };
      const res = await apiFetch(`/api/devices/${id}/services`, { method: 'POST', body: JSON.stringify(payload) });
      if (res && res.ok) {
        document.getElementById('manual-svc-builder').classList.add('hidden');
        await loadAllData();
        filterServicesModalTable();
        showToast('Custom protocol added', 'success');
      }
    }
    async function removeServiceFromDevice(id, index) {
      const res = await apiFetch(`/api/devices/${id}/services`, { method: 'POST', body: JSON.stringify({ action: 'delete', index }) });
      if (res && res.ok) {
        await loadAllData();
        filterServicesModalTable();
      }
    }

    // SCANNER & SCHEDULED TASKS
    function updateTargetPreview() {
      const val = (document.getElementById('subnet-input')?.value || '').trim();
      const badge = document.getElementById('quick-target-badge');
      if (!badge) return;
      if (!val) { badge.textContent = 'Enter Target'; return; }
      if (val.includes('/')) badge.textContent = `Subnet · ${val}`;
      else if (val.includes('-')) badge.textContent = `Range · ${val}`;
      else badge.textContent = `Host · ${val}`;
    }

    function updateMethodPreview() {
      const method = document.getElementById('quick-scan-method')?.value || 'normal';
      const profile = SCAN_METHOD_PROFILES[method] || SCAN_METHOD_PROFILES.normal;
      const summaryEl = document.getElementById('quick-method-summary');
      if (!summaryEl) return;
      const chipsHtml = profile.chips.map(c => `<span class="px-2 py-0.5 rounded-md text-[11px] font-mono theme-subtle border">${esc(c)}</span>`).join('');
      summaryEl.innerHTML = `<span class="px-2 py-0.5 rounded-md text-[11px] font-semibold border ${profile.badgeClass}">${esc(profile.label)} &middot; ${esc(profile.tier)}</span>${chipsHtml}`;
    }

    function applyQuickTargetPreset(val, mode) {
      const inp = document.getElementById('subnet-input');
      const sel = document.getElementById('quick-target-type');
      if (inp) inp.value = val;
      if (sel && mode) sel.value = mode;
      updateTargetPreview();
    }

    function onTargetTypePresetChange() {
      const mode = document.getElementById('quick-target-type')?.value || 'auto';
      const inp = document.getElementById('subnet-input');
      if (!inp) return;
      if (mode === 'subnet' && !inp.value.includes('/')) inp.value = DEFAULT_SUBNET;
      else if (mode === 'range' && !inp.value.includes('-')) inp.value = '192.168.1.10-50';
      else if (mode === 'single' && (inp.value.includes('/') || inp.value.includes('-'))) inp.value = '192.168.1.20';
      updateTargetPreview();
    }

    function clearScanTerminal() {
      const term = document.getElementById('scan-terminal');
      if (term) term.innerHTML = '<div class="text-slate-400">Console cleared — ready for scan output.</div>';
    }

    async function triggerQuickScan() {
      const cidr = (document.getElementById('subnet-input')?.value || '').trim();
      const method = document.getElementById('quick-scan-method')?.value || 'normal';
      const res = await apiFetch('/api/scan/start', { method: 'POST', body: JSON.stringify({ cidr, method }) });
      if (!res) return;
      const body = await res.json();
      if (!res.ok) {
        showToast(body.error || 'Unable to start scan', 'error');
        return;
      }
      showToast(`Started ${method.toUpperCase()} scan on ${body.target}`, 'info');
      pollScanStatus();
    }

    async function stopCurrentScan() {
      const res = await apiFetch('/api/scan/stop', { method: 'POST' });
      if (res && res.ok) showToast('Stop signal sent to scanner', 'warning');
    }

    async function pollScanStatus() {
      if (_pollStatusBusy) return;
      _pollStatusBusy = true;
      try {
        const res = await apiFetch('/api/scan/status');
        if (!res || !res.ok) return;
        const st = await res.json();
        document.getElementById('scan-status').textContent = st.message || 'Idle';
        document.getElementById('scan-protocol-stage').textContent = st.stage || 'Protocols: Idle';
        document.getElementById('scan-progress-bar').style.width = `${st.progress || 0}%`;
        document.getElementById('scan-progress-pct').textContent = `${st.progress || 0}%`;
        document.getElementById('tele-scope').textContent = st.scope_label || '—';
        document.getElementById('tele-found').textContent = st.found_label || '0 / 0';
        document.getElementById('tele-elapsed').textContent = `${st.elapsed_sec || 0}s`;

        const scanBtn = document.getElementById('scan-btn');
        const stopBtn = document.getElementById('stop-scan-btn');
        const ring = document.getElementById('scanner-radar-ring');
        const lbl = document.getElementById('active-scan-label');
        if (scanBtn) scanBtn.disabled = Boolean(st.running);
        if (stopBtn) stopBtn.disabled = !st.running;
        if (ring) ring.classList.toggle('hidden', !st.running);
        if (lbl) lbl.textContent = st.running ? 'Scanning' : 'Idle';

        const term = document.getElementById('scan-terminal');
        if (term && Array.isArray(st.logs)) {
          term.innerHTML = st.logs.map(l => `<div>${esc(l)}</div>`).join('');
          term.scrollTop = term.scrollHeight;
        }

        if (wasScanning && !st.running) {
          await loadAllData();
        }
        wasScanning = Boolean(st.running);
      } finally {
        _pollStatusBusy = false;
      }
    }

    async function loadTasks() {
      const res = await apiFetch('/api/tasks');
      if (res && res.ok) {
        scheduledTasks = await res.json();
        renderScheduledTasks();
      }
    }

    async function addScheduledTask() {
      const cidr = (document.getElementById('subnet-input')?.value || '').trim();
      const method = document.getElementById('quick-scan-method')?.value || 'normal';
      const name = (document.getElementById('sched-name')?.value || '').trim();
      const interval_sec = Math.max(5, Number(document.getElementById('sched-interval-val')?.value || 300)) * Number(document.getElementById('sched-interval-unit')?.value || 1);
      const res = await apiFetch('/api/tasks', { method: 'POST', body: JSON.stringify({ name, cidr, method, interval_sec }) });
      if (!res) return;
      const body = await res.json();
      if (!res.ok) {
        showToast(body.error || 'Failed to schedule task', 'error');
        return;
      }
      document.getElementById('sched-name').value = '';
      await loadTasks();
      showToast('Scheduled discovery task added', 'success');
    }

    async function toggleScheduledTask(id) {
      const res = await apiFetch(`/api/tasks/${id}/toggle`, { method: 'POST' });
      if (res && res.ok) await loadTasks();
    }

    async function restartScheduledTask(id) {
      const res = await apiFetch(`/api/tasks/${id}/restart`, { method: 'POST' });
      if (!res) return;
      const body = await res.json();
      if (!res.ok) {
        showToast(body.error || 'Unable to run task', 'error');
        return;
      }
      await loadTasks();
      pollScanStatus();
    }

    async function deleteScheduledTask(id) {
      const res = await apiFetch(`/api/tasks/${id}`, { method: 'DELETE' });
      if (res && res.ok) await loadTasks();
    }

    function renderScheduledTasks() {
      const act = scheduledTasks.filter(t => t.enabled).length;
      const pill = document.getElementById('sched-active-pill');
      const hdr = document.getElementById('header-autoscan-text');
      if (pill) pill.textContent = `${act} active`;
      if (hdr) hdr.textContent = `Discovery Scheduler: ${act} Active`;

      const tbody = document.getElementById('scheduled-tasks-tbody');
      if (!tbody) return;
      if (scheduledTasks.length === 0) {
        tbody.innerHTML = '<tr><td colspan="7" class="py-6 text-center text-xs theme-muted">No scheduled discovery tasks configured.</td></tr>';
        return;
      }
      tbody.innerHTML = scheduledTasks.map(t => `
        <tr class="theme-row">
          <td class="py-2.5 px-4 font-semibold whitespace-nowrap">${esc(t.name)}</td>
          <td class="py-2.5 px-4 font-mono text-xs whitespace-nowrap">${esc(t.cidr)}</td>
          <td class="py-2.5 px-4 uppercase font-mono text-xs whitespace-nowrap">${esc(t.method)}</td>
          <td class="py-2.5 px-4 font-mono text-xs whitespace-nowrap">${formatDurationShort(t.interval_sec)}</td>
          <td class="py-2.5 px-4 text-xs whitespace-nowrap">${t.enabled ? `<span class="text-emerald-500 font-semibold font-mono">Next in ${formatDurationShort(t.remaining_sec)}</span>` : '<span class="theme-muted">Stopped</span>'}</td>
          <td class="py-2.5 px-4 font-mono text-xs theme-muted whitespace-nowrap">${esc(t.last_run)}</td>
          <td class="py-2.5 px-4 text-right whitespace-nowrap">
            <div class="inline-flex items-center gap-1.5">
              <button type="button" onclick="toggleScheduledTask(${t.id})" class="px-2.5 py-1 rounded text-xs font-medium theme-subtle border cursor-pointer">${t.enabled ? 'Stop' : 'Start'}</button>
              <button type="button" onclick="restartScheduledTask(${t.id})" class="px-2.5 py-1 rounded text-xs font-medium theme-subtle border cursor-pointer">Run Now</button>
              <button type="button" onclick="deleteScheduledTask(${t.id})" class="px-2.5 py-1 rounded text-xs font-semibold bg-red-500/15 text-red-500 border border-red-500/40 cursor-pointer">Del</button>
            </div>
          </td>
        </tr>
      `).join('');
    }

    function renderPendingQueue() {
      const pending = devices.filter(d => !d.approved);
      const pill = document.getElementById('discovered-count-pill');
      const btn = document.getElementById('approve-all-btn');
      if (pill) pill.textContent = `${pending.length} pending`;
      if (btn) btn.classList.toggle('hidden', pending.length === 0);
      const tbody = document.getElementById('discovered-tbody');
      if (!tbody) return;
      if (pending.length === 0) {
        tbody.innerHTML = '<tr><td colspan="6" class="py-8 text-center text-xs theme-muted">All discovered hosts have been reviewed and approved.</td></tr>';
        return;
      }
      tbody.innerHTML = pending.map(d => `
        <tr class="theme-row">
          <td class="py-3 px-4 font-mono font-bold text-fuchsia-400 whitespace-nowrap">${esc(d.ip_address)}</td>
          <td class="py-3 px-4 whitespace-nowrap">${esc(d.hostname) || '<span class="theme-muted">—</span>'}</td>
          <td class="py-3 px-4 whitespace-nowrap"><span class="font-mono text-xs">${esc(d.mac_address) || '—'}</span>${d.vendor ? ` <span class="text-xs theme-muted">&middot; ${esc(d.vendor)}</span>` : ''}</td>
          <td class="py-3 px-4 whitespace-nowrap">${renderServiceBadgesCell(d)}</td>
          <td class="py-3 px-4 font-mono text-xs theme-muted whitespace-nowrap">${esc(d.last_seen) || 'Just now'}</td>
          <td class="py-3 px-4 text-right whitespace-nowrap">
            <div class="inline-flex items-center gap-1.5">
              <button type="button" onclick="approveOnePending(${d.id}, this)" class="px-2.5 py-1 rounded-md text-xs font-semibold bg-emerald-500 hover:bg-emerald-400 disabled:opacity-50 text-slate-950 cursor-pointer">Approve</button>
              <button type="button" onclick="openApproveModal(${d.id})" class="px-2.5 py-1 rounded-md text-xs font-medium theme-subtle border cursor-pointer">Edit &amp; Approve</button>
              <button type="button" onclick="openDeleteModal(${d.id}, true)" class="px-2.5 py-1 rounded-md text-xs font-semibold bg-red-500/15 text-red-500 border border-red-500/40 cursor-pointer">Reject</button>
            </div>
          </td>
        </tr>
      `).join('');
    }

    // HEARTBEAT
    async function pollHeartbeatStatus() {
      if (_pollHbBusy) return;
      _pollHbBusy = true;
      try {
        const res = await apiFetch('/api/heartbeat/status');
        if (!res || !res.ok) return;
        const hb = await res.json();
        const ivLabel = formatDurationShort(hb.interval_sec);
        const remLabel = hb.probing ? 'Probing...' : (hb.enabled ? formatDurationShort(hb.remaining_sec) : 'Paused');
        document.getElementById('header-heartbeat-text').textContent = `Heartbeat (${ivLabel}): ${remLabel}`;
        document.getElementById('heartbeat-countdown').textContent = remLabel;
        document.getElementById('heartbeat-last-run').textContent = hb.last_run || 'Never';
        document.getElementById('stat-heartbeat-ago').textContent = hb.probing ? 'Probing' : `Last: ${hb.last_run || 'Never'}`;
        document.getElementById('heartbeat-state-badge').textContent = hb.enabled ? `Auto: Every ${ivLabel}` : 'Auto: Paused';
        document.getElementById('heartbeat-enabled').checked = Boolean(hb.enabled);
      } finally {
        _pollHbBusy = false;
      }
    }

    async function saveHeartbeatConfig() {
      const enabled = document.getElementById('heartbeat-enabled').checked;
      const interval_sec = Number(document.getElementById('heartbeat-interval-select').value || 900);
      await apiFetch('/api/heartbeat/config', { method: 'POST', body: JSON.stringify({ enabled, interval_sec }) });
      pollHeartbeatStatus();
    }

    async function runHostHeartbeatCheck() {
      const btn = document.getElementById('heartbeat-now-btn');
      if (btn) { btn.disabled = true; btn.textContent = 'Probing...'; }
      try {
        await apiFetch('/api/heartbeat/run', { method: 'POST' });
        showToast('Heartbeat reachability probe triggered', 'info');
        setTimeout(() => { loadAllData(); pollHeartbeatStatus(); }, 1500);
      } finally {
        if (btn) { btn.disabled = false; btn.textContent = 'Check Online Now'; }
      }
    }

    // APPROVALS, CRUD, NOTES, DELETE, IGNORED, LOGS
    async function approveOnePending(id, btn) {
      if (btn) { btn.disabled = true; btn.textContent = 'Approving...'; }
      const dev = devices.find(d => d.id === id);
      const res = await apiFetch(`/api/devices/${id}`, {
        method: 'PUT',
        body: JSON.stringify({
          approved: 1,
          device_type: dev && dev.device_type === 'Unknown' ? 'VM' : (dev ? dev.device_type : 'VM'),
          allocation_type: dev && dev.allocation_type === 'Discovered' ? 'Static' : (dev ? dev.allocation_type : 'Static')
        })
      });
      if (res && res.ok) {
        await loadAllData();
        showToast('Host approved', 'success');
      } else if (btn) {
        btn.disabled = false;
        btn.textContent = 'Approve';
      }
    }

    async function approveAllPending(btn) {
      if (btn) { btn.disabled = true; btn.textContent = 'Approving...'; }
      try {
        const res = await apiFetch('/api/devices/approve-all', { method: 'POST' });
        if (res && res.ok) {
          const data = await res.json();
          await loadAllData();
          showToast(`Approved ${data.count || 0} host(s)`, 'success');
        }
      } finally {
        if (btn) { btn.disabled = false; btn.textContent = 'Approve All'; }
      }
    }

    function openModalById(id) {
      const dev = devices.find(d => d.id === id);
      if (dev) openModal(dev);
    }

    function openModal(dev = null, presetIp = '') {
      document.getElementById('modal-error')?.classList.add('hidden');
      document.getElementById('modal-title').textContent = dev ? 'Edit VM / Device' : 'Add VM / Device';
      document.getElementById('edit-id').value = dev ? dev.id : '';
      document.getElementById('f-ip').value = dev ? dev.ip_address : presetIp;
      document.getElementById('f-hostname').value = dev ? dev.hostname : '';
      document.getElementById('f-type').value = dev ? (dev.device_type === 'Unknown' ? 'VM' : dev.device_type) : 'VM';
      document.getElementById('f-alloc').value = dev ? (dev.allocation_type === 'Discovered' ? 'Static' : dev.allocation_type) : 'Static';
      document.getElementById('f-mac').value = dev ? dev.mac_address : '';
      document.getElementById('f-vendor').value = dev ? dev.vendor : '';
      document.getElementById('f-user').value = dev ? (dev.host_username || '') : '';
      document.getElementById('f-pass').value = dev ? (dev.host_password || '') : '';
      document.getElementById('f-pass').type = 'password';
      document.getElementById('f-pass-toggle').textContent = 'Show';
      const m = document.getElementById('modal-backdrop');
      m.classList.remove('hidden');
      m.classList.add('flex');
    }

    function closeModal() {
      const m = document.getElementById('modal-backdrop');
      m.classList.add('hidden');
      m.classList.remove('flex');
    }

    function toggleModalPassword() {
      const inp = document.getElementById('f-pass');
      const btn = document.getElementById('f-pass-toggle');
      const show = inp.type === 'password';
      inp.type = show ? 'text' : 'password';
      btn.textContent = show ? 'Hide' : 'Show';
    }

    async function saveDevice() {
      const errBox = document.getElementById('modal-error');
      const btn = document.getElementById('save-device-btn');
      const id = document.getElementById('edit-id').value;
      const payload = {
        ip_address: document.getElementById('f-ip').value,
        hostname: document.getElementById('f-hostname').value,
        device_type: document.getElementById('f-type').value,
        allocation_type: document.getElementById('f-alloc').value,
        mac_address: document.getElementById('f-mac').value,
        vendor: document.getElementById('f-vendor').value,
        host_username: document.getElementById('f-user').value,
        host_password: document.getElementById('f-pass').value
      };
      if (btn) { btn.disabled = true; btn.textContent = 'Saving...'; }
      try {
        const res = await apiFetch(id ? `/api/devices/${id}` : '/api/devices', {
          method: id ? 'PUT' : 'POST',
          body: JSON.stringify(payload)
        });
        if (!res) return;
        const body = await res.json();
        if (!res.ok) {
          errBox.textContent = body.error || 'Failed to save device.';
          errBox.classList.remove('hidden');
          return;
        }
        const p = getSlash24Prefix(payload.ip_address);
        if (p) expandedNetworks.add(p);
        closeModal();
        await loadAllData();
        showToast(id ? 'Device updated' : 'Device added', 'success');
      } finally {
        if (btn) { btn.disabled = false; btn.textContent = 'Save Device'; }
      }
    }

    function openNotesModal(id) {
      const dev = devices.find(d => d.id === id);
      if (!dev) return;
      document.getElementById('notes-device-id').value = dev.id;
      document.getElementById('notes-modal-subtitle').textContent = `${dev.ip_address}${dev.hostname ? ' — ' + dev.hostname : ''}`;
      document.getElementById('notes-textarea').value = dev.notes || '';
      const m = document.getElementById('notes-backdrop');
      m.classList.remove('hidden');
      m.classList.add('flex');
    }

    function closeNotesModal() {
      const m = document.getElementById('notes-backdrop');
      m.classList.add('hidden');
      m.classList.remove('flex');
    }

    async function saveHostNotes() {
      const id = document.getElementById('notes-device-id').value;
      const notes = document.getElementById('notes-textarea').value;
      const btn = document.getElementById('save-notes-btn');
      if (btn) { btn.disabled = true; btn.textContent = 'Saving...'; }
      try {
        const res = await apiFetch(`/api/devices/${id}`, { method: 'PUT', body: JSON.stringify({ notes }) });
        if (res && res.ok) {
          closeNotesModal();
          await loadAllData();
          showToast('Notes saved', 'success');
        }
      } finally {
        if (btn) { btn.disabled = false; btn.textContent = 'Save Notes'; }
      }
    }

    function openApproveModal(id) {
      const dev = devices.find(d => d.id === id);
      if (!dev) return;
      document.getElementById('approve-id').value = dev.id;
      document.getElementById('approve-ip').textContent = dev.ip_address;
      document.getElementById('approve-mac').textContent = dev.mac_address || '—';
      document.getElementById('approve-vendor').textContent = dev.vendor || '—';
      document.getElementById('approve-hostname').value = dev.hostname || '';
      document.getElementById('approve-type').value = dev.device_type === 'Unknown' ? 'VM' : dev.device_type;
      document.getElementById('approve-alloc').value = 'Static';
      document.getElementById('approve-user').value = dev.host_username || '';
      document.getElementById('approve-pass').value = dev.host_password || '';
      document.getElementById('approve-reject-btn').onclick = () => { closeApproveModal(); openDeleteModal(dev.id, true); };
      const m = document.getElementById('approve-backdrop');
      m.classList.remove('hidden');
      m.classList.add('flex');
    }

    function closeApproveModal() {
      const m = document.getElementById('approve-backdrop');
      m.classList.add('hidden');
      m.classList.remove('flex');
    }

    async function confirmApproveModal() {
      const id = document.getElementById('approve-id').value;
      const btn = document.getElementById('confirm-approve-btn');
      const payload = {
        approved: 1,
        hostname: document.getElementById('approve-hostname').value,
        device_type: document.getElementById('approve-type').value,
        allocation_type: document.getElementById('approve-alloc').value,
        host_username: document.getElementById('approve-user').value,
        host_password: document.getElementById('approve-pass').value
      };
      if (btn) { btn.disabled = true; btn.textContent = 'Approving...'; }
      try {
        const res = await apiFetch(`/api/devices/${id}`, { method: 'PUT', body: JSON.stringify(payload) });
        if (res && res.ok) {
          closeApproveModal();
          await loadAllData();
          showToast('Host approved', 'success');
        }
      } finally {
        if (btn) { btn.disabled = false; btn.textContent = 'Approve Host'; }
      }
    }

    function openDeleteModal(id, defaultIgnore = false) {
      const dev = devices.find(d => d.id === id);
      if (!dev) return;
      document.getElementById('delete-msg').textContent = `Remove ${dev.ip_address}${dev.hostname ? ' (' + dev.hostname + ')' : ''} from IPAM?`;
      document.getElementById('delete-ignore-cb').checked = Boolean(defaultIgnore);
      document.getElementById('confirm-delete-btn').onclick = async () => {
        const btn = document.getElementById('confirm-delete-btn');
        const ign = document.getElementById('delete-ignore-cb').checked ? '1' : '0';
        btn.disabled = true;
        btn.textContent = 'Removing...';
        try {
          const res = await apiFetch(`/api/devices/${id}?ignore=${ign}`, { method: 'DELETE' });
          if (res && res.ok) {
            closeDeleteModal();
            await loadAllData();
            showToast(ign === '1' ? 'Removed & added to Ignored IPs' : 'Device removed', 'info');
          }
        } finally {
          btn.disabled = false;
          btn.textContent = 'Remove';
        }
      };
      const m = document.getElementById('delete-backdrop');
      m.classList.remove('hidden');
      m.classList.add('flex');
    }

    function closeDeleteModal() {
      const m = document.getElementById('delete-backdrop');
      m.classList.add('hidden');
      m.classList.remove('flex');
    }

    async function openIgnoredModal() {
      const res = await apiFetch('/api/ignored');
      if (res && res.ok) ignoredHosts = await res.json();
      const tbody = document.getElementById('ignored-tbody');
      if (tbody) {
        tbody.innerHTML = ignoredHosts.length === 0
          ? '<tr><td colspan="4" class="py-8 text-center theme-muted">No ignored IPv4 addresses.</td></tr>'
          : ignoredHosts.map(h => `
            <tr class="theme-row">
              <td class="py-2.5 px-3.5 font-mono font-bold">${esc(h.ip_address)}</td>
              <td class="py-2.5 px-3.5">${esc(h.hostname) || '—'}</td>
              <td class="py-2.5 px-3.5 font-mono theme-muted">${esc(h.mac_address) || '—'}</td>
              <td class="py-2.5 px-3.5 text-right"><button type="button" onclick="restoreIgnoredHost('${esc(h.ip_address)}')" class="px-2.5 py-1 rounded text-xs font-semibold bg-blue-500/15 text-blue-400 border border-blue-500/35 cursor-pointer">Allow Again</button></td>
            </tr>
          `).join('');
      }
      const m = document.getElementById('ignored-backdrop');
      m.classList.remove('hidden');
      m.classList.add('flex');
    }

    function closeIgnoredModal() {
      const m = document.getElementById('ignored-backdrop');
      m.classList.add('hidden');
      m.classList.remove('flex');
    }

    async function restoreIgnoredHost(ip) {
      const res = await apiFetch(`/api/ignored/${encodeURIComponent(ip)}`, { method: 'DELETE' });
      if (res && res.ok) {
        await loadAllData();
        openIgnoredModal();
        showToast(`${ip} restored`, 'success');
      }
    }

    async function loadLogs() {
      const lvl = document.getElementById('logs-level-filter')?.value || 'ALL';
      const res = await apiFetch(`/api/logs?level=${encodeURIComponent(lvl)}`);
      if (!res || !res.ok) return;
      const logs = await res.json();
      document.getElementById('badge-logs').textContent = logs.length;
      const tbody = document.getElementById('system-logs-tbody');
      if (!tbody) return;
      if (logs.length === 0) {
        tbody.innerHTML = '<tr><td colspan="4" class="py-8 text-center theme-muted">No diagnostic log entries match the selected filter.</td></tr>';
        return;
      }
      tbody.innerHTML = logs.map(l => {
        const cls = l.level === 'ERROR'
          ? 'bg-red-500/15 text-red-500 border-red-500/40'
          : l.level === 'WARNING'
            ? 'bg-amber-500/15 text-amber-500 border-amber-500/40'
            : 'bg-blue-500/15 text-blue-400 border-blue-500/35';
        return `
          <tr class="theme-row">
            <td class="py-2.5 px-4 font-mono theme-muted whitespace-nowrap">${esc(l.created_at)}</td>
            <td class="py-2.5 px-4 whitespace-nowrap"><span class="px-2 py-0.5 rounded-full text-[11px] font-semibold border ${cls}">${esc(l.level)}</span></td>
            <td class="py-2.5 px-4 font-mono theme-muted whitespace-nowrap">${esc(l.component)}</td>
            <td class="py-2.5 px-4">${esc(l.message)}</td>
          </tr>
        `;
      }).join('');
    }

    async function clearSystemLogs() {
      const res = await apiFetch('/api/logs/clear', { method: 'POST' });
      if (res && res.ok) {
        await loadLogs();
        showToast('System logs cleared', 'info');
      }
    }

    function exportCSV() {
      const headers = ['IPv4 Address', 'Hostname', 'Type', 'Allocation', 'Approval', 'MAC', 'Vendor', 'Online', 'Last Seen', 'Notes'];
      const rows = devices.map(d => [
        d.ip_address, d.hostname, d.device_type, d.allocation_type,
        d.approved ? 'Approved' : 'Not Approved', d.mac_address, d.vendor,
        d.is_online ? 'Yes' : 'No', d.last_seen, d.notes
      ].map(v => `"${String(v || '').replace(/"/g, '""')}"`).join(','));
      const blob = new Blob([[headers.join(','), ...rows].join('\n')], { type: 'text/csv' });
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = 'simpleipam-inventory.csv';
      a.click();
    }

    window.addEventListener('scroll', () => {
      const btn = document.getElementById('back-to-top-btn');
      if (btn) btn.classList.toggle('hidden', window.scrollY < 320);
    }, { passive: true });
    window.addEventListener('resize', refreshAllScrollIndicators);

    window.onload = async function () {
      applyThemeMode(themeMode);
      updateMethodPreview();
      updateTargetPreview();
      enablePracticalScrollInteractions();
      await loadAllData();
      pollScanStatus();
      pollHeartbeatStatus();
      loadLogs();
      setInterval(pollScanStatus, 2000);
      setInterval(pollHeartbeatStatus, 2000);
      setInterval(() => { if (activeTab === 'scanner') loadTasks(); }, 3000);
    };
