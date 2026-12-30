/* Observium Alerta — Full Excitel-style Incidents SPA & /alerts Integration
 * Bundled into custom candor-alerta-obs-ui image and served at /assets/incidents.js
 */
(function () {
  var INCIDENT_ICON_SVG =
    '<svg class="obs-incident-svg" viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="square" stroke-linejoin="miter" aria-hidden="true">' +
    '<rect x="3" y="3" width="18" height="18" rx="0.8"/>' +
    '<line x1="12" y1="1.1" x2="12" y2="3"/>' +
    '<line x1="12" y1="21" x2="12" y2="22.9"/>' +
    '<line x1="1.1" y1="12" x2="3" y2="12"/>' +
    '<line x1="21" y1="12" x2="22.9" y2="12"/>' +
    '<line x1="3" y1="3" x2="1.6" y2="1.6"/>' +
    '<line x1="21" y1="3" x2="22.4" y2="1.6"/>' +
    '<line x1="3" y1="21" x2="1.6" y2="22.4"/>' +
    '<line x1="21" y1="21" x2="22.4" y2="22.4"/>' +
    '<rect x="6.5" y="6.5" width="7.2" height="7.2" rx="0.4"/>' +
    '<rect x="10.3" y="10.3" width="7.2" height="7.2" rx="0.4"/>' +
    '</svg>';

  var state = {
    authHeader: '',
    alertsById: Object.create(null),
    alertsList: [],
    incidentsById: Object.create(null),
    lastIncidentsFetch: 0,
    incidentsFetchInFlight: false,
    rafPending: false,
    listPollTimer: null,
    // /incidents list page filters
    listStatus: 'active',
    listOwner: '',
    listQuery: '',
    listData: [],
    listOwners: [],
    // /incidents/<uuid> detail page state
    detailId: null,
    detailData: null,
    detailTab: 'details',
    detailTimeRange: 'all',
    detailCustomFrom: '',
    detailCustomTo: '',
    detailSelectedAlertIds: Object.create(null),
    detailTimer: null
  };

  /* ---------- Utilities ---------- */

  function escapeHtml(raw) {
    return String(raw == null ? '' : raw)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function shortId(id) {
    return String(id || '').replace(/-/g, '').slice(0, 8).toLowerCase();
  }

  function parseTagsInput(raw) {
    var parts = String(raw || '').split(',');
    var out = [];
    var seen = Object.create(null);
    for (var i = 0; i < parts.length; i++) {
      var t = parts[i].trim();
      var k = t.toLowerCase();
      if (t && !seen[k]) {
        seen[k] = true;
        out.push(t);
      }
    }
    return out;
  }

  function formatDateTime(iso) {
    if (!iso) return '—';
    var d = new Date(iso);
    if (isNaN(d.getTime())) return String(iso);
    return d.toLocaleString(undefined, {
      year: 'numeric',
      month: 'short',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit'
    });
  }

  function shortTimeAgo(iso) {
    if (!iso) return '';
    var d = new Date(iso);
    if (isNaN(d.getTime())) return '';
    var sec = Math.max(0, Math.floor((Date.now() - d.getTime()) / 1000));
    if (sec < 60) return sec + ' sec. ago';
    if (sec < 3600) return Math.floor(sec / 60) + ' min. ago';
    if (sec < 86400) return Math.floor(sec / 3600) + ' hr. ago';
    var days = Math.floor(sec / 86400);
    return days === 1 ? '1 day ago' : days + ' days ago';
  }

  function timeAgo(iso) {
    if (!iso) return '—';
    var d = new Date(iso);
    if (isNaN(d.getTime())) return '';
    var sec = Math.max(0, Math.floor((Date.now() - d.getTime()) / 1000));
    if (sec < 60) return sec + ' seconds ago';
    if (sec < 120) return '1 minute ago';
    if (sec < 3600) return Math.floor(sec / 60) + ' minutes ago';
    if (sec < 7200) return '1 hour ago';
    if (sec < 86400) return Math.floor(sec / 3600) + ' hours ago';
    var days = Math.floor(sec / 86400);
    return days === 1 ? '1 day ago' : days + ' days ago';
  }

  function formatDuration(startIso, endIso) {
    if (!startIso) return '00:00:00';
    var s = new Date(startIso).getTime();
    var e = endIso ? new Date(endIso).getTime() : Date.now();
    if (isNaN(s) || isNaN(e) || e < s) return '00:00:00';
    var totalSec = Math.floor((e - s) / 1000);
    var hrs = Math.floor(totalSec / 3600);
    var mins = Math.floor((totalSec % 3600) / 60);
    var secs = totalSec % 60;
    return (
      (hrs < 10 ? '0' + hrs : String(hrs)) +
      ':' +
      (mins < 10 ? '0' + mins : String(mins)) +
      ':' +
      (secs < 10 ? '0' + secs : String(secs))
    );
  }

  function getVueRoot() {
    var el = document.getElementById('app');
    return el && el.__vue__ ? el.__vue__ : null;
  }

  function getVueStore() {
    var vue = getVueRoot();
    return vue && vue.$store ? vue.$store : null;
  }

  function resolveAuthHeader() {
    if (state.authHeader) return state.authHeader;
    var store = getVueStore();
    if (store && store.state && store.state.auth && store.state.auth.token) {
      var t = store.state.auth.token;
      return t.indexOf(' ') >= 0 ? t : 'Bearer ' + t;
    }
    try {
      var keys = Object.keys(window.localStorage || {});
      for (var i = 0; i < keys.length; i++) {
        if (!/token|auth|jwt/i.test(keys[i])) continue;
        var v = window.localStorage.getItem(keys[i]);
        if (v && v.length > 20 && v.split('.').length === 3) {
          return 'Bearer ' + v.replace(/^"|"$/g, '');
        }
      }
    } catch (_e) { /* ignore */ }
    return '';
  }

  function getCurrentUserLabel() {
    var store = getVueStore();
    if (store && store.state && store.state.auth && store.state.auth.payload) {
      var p = store.state.auth.payload;
      if (p.email) return p.email;
      if (p.preferred_username) return p.preferred_username;
      if (p.name) return p.name;
    }
    var auth = resolveAuthHeader();
    if (auth && auth.toLowerCase().indexOf('bearer ') === 0) {
      try {
        var parts = auth.slice(7).split('.');
        if (parts.length === 3) {
          var j = JSON.parse(atob(parts[1].replace(/-/g, '+').replace(/_/g, '/')));
          return j.email || j.preferred_username || j.name || '';
        }
      } catch (_e) { /* ignore */ }
    }
    return '';
  }

  /* ---------- Network Interceptors (Preserve existing HeartbeatOK guard & cache alerts) ---------- */

  var origFetch =
    typeof window.fetch === 'function'
      ? window.fetch.bind(window)
      : function () { return Promise.reject(new Error('fetch unavailable')); };

  function apiFetch(path, options) {
    var opts = options ? Object.assign({}, options) : {};
    var headers = Object.assign({ Accept: 'application/json' }, opts.headers || {});
    var auth = resolveAuthHeader();
    if (auth && !headers.Authorization) headers.Authorization = auth;
    if (opts.body && typeof opts.body === 'object' && !(opts.body instanceof FormData)) {
      headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(opts.body);
    }
    opts.headers = headers;
    return origFetch(path, opts).then(function (resp) {
      return resp.json().catch(function () { return {}; }).then(function (data) {
        if (!resp.ok) {
          var msg = (data && (data.detail || data.message || data.error)) || 'HTTP ' + resp.status;
          var err = new Error(msg);
          err.status = resp.status;
          throw err;
        }
        return data;
      });
    });
  }

  function isSuppressedHeartbeatAlert(alert) {
    if (!alert || typeof alert !== 'object') return false;
    var ev = String(alert.event || '').trim();
    var res = String(alert.resource || '').trim();
    var svc = Array.isArray(alert.service) ? alert.service : [];
    if (ev === 'HeartbeatOK') return true;
    return res === 'obs-alerta-bridge' && svc.length === 1 && svc[0] === 'Alerta' && ev !== 'HeartbeatFail';
  }

  function filterAlertsPayload(payload) {
    if (!payload || !Array.isArray(payload.alerts)) return payload;
    var before = payload.alerts.length;
    var filtered = payload.alerts.filter(function (a) { return !isSuppressedHeartbeatAlert(a); });
    if (filtered.length !== before) {
      payload.alerts = filtered;
      if (typeof payload.total === 'number') payload.total = Math.max(0, payload.total - (before - filtered.length));
    }
    return payload;
  }

  function cacheAlertsList(alerts) {
    if (!Array.isArray(alerts)) return;
    state.alertsList = alerts.slice();
    for (var i = 0; i < alerts.length; i++) {
      if (alerts[i] && alerts[i].id) state.alertsById[String(alerts[i].id)] = alerts[i];
    }
  }

  function isAlertsListApiUrl(url) {
    return !!url && /\/api\/alerts(?:\?|$)/i.test(String(url)) && !/\/api\/heartbeats/i.test(String(url));
  }

  function isSingleAlertApiUrl(url) {
    return !!url && /\/api\/alert\/[^/?#]+(?:\?|$)/i.test(String(url));
  }

  if (typeof XMLHttpRequest !== 'undefined' && XMLHttpRequest.prototype) {
    var origOpen = XMLHttpRequest.prototype.open;
    var origSend = XMLHttpRequest.prototype.send;
    var origSetHeader = XMLHttpRequest.prototype.setRequestHeader;
    XMLHttpRequest.prototype.open = function (method, url) {
      this._obsMethod = String(method || '').toUpperCase();
      this._obsUrl = url;
      return origOpen.apply(this, arguments);
    };
    XMLHttpRequest.prototype.setRequestHeader = function (name, value) {
      if (name && String(name).toLowerCase() === 'authorization' && value) state.authHeader = String(value);
      return origSetHeader.apply(this, arguments);
    };
    XMLHttpRequest.prototype.send = function () {
      var xhr = this;
      if (xhr._obsMethod === 'GET' && isAlertsListApiUrl(xhr._obsUrl)) {
        xhr.addEventListener('readystatechange', function () {
          if (xhr.readyState !== 4 || xhr.status !== 200 || xhr._obsFiltered) return;
          xhr._obsFiltered = true;
          try {
            var parsed = JSON.parse(xhr.responseText || '{}');
            var before = Array.isArray(parsed.alerts) ? parsed.alerts.length : 0;
            filterAlertsPayload(parsed);
            if (Array.isArray(parsed.alerts)) {
              cacheAlertsList(parsed.alerts);
              scheduleEnhance();
            }
            if (Array.isArray(parsed.alerts) && parsed.alerts.length !== before) {
              var newText = JSON.stringify(parsed);
              Object.defineProperty(xhr, 'responseText', { configurable: true, get: function () { return newText; } });
              Object.defineProperty(xhr, 'response', { configurable: true, get: function () { return xhr.responseType === 'json' ? parsed : newText; } });
            }
          } catch (_e) { /* ignore */ }
        });
      } else if (xhr._obsMethod === 'GET' && isSingleAlertApiUrl(xhr._obsUrl)) {
        xhr.addEventListener('readystatechange', function () {
          if (xhr.readyState !== 4 || xhr.status !== 200) return;
          try {
            var d = JSON.parse(xhr.responseText || '{}');
            if (d && d.alert && d.alert.id) {
              state.alertsById[String(d.alert.id)] = d.alert;
              scheduleEnhance();
            }
          } catch (_e) { /* ignore */ }
        });
      }
      return origSend.apply(this, arguments);
    };
  }

  if (typeof window.fetch === 'function') {
    window.fetch = function (input, init) {
      var url = typeof input === 'string' ? input : (input && input.url) || '';
      var method = ((init && init.method) || (input && input.method) || 'GET').toUpperCase();
      try {
        var hdrs = (init && init.headers) || (input && input.headers);
        if (hdrs) {
          var av = typeof hdrs.get === 'function' ? hdrs.get('Authorization') || hdrs.get('authorization') : hdrs.Authorization || hdrs.authorization;
          if (av) state.authHeader = String(av);
        }
      } catch (_e) { /* ignore */ }
      if (method !== 'GET' || (!isAlertsListApiUrl(url) && !isSingleAlertApiUrl(url))) {
        return origFetch(input, init);
      }
      return origFetch(input, init).then(function (resp) {
        if (!resp || !resp.ok) return resp;
        return resp.clone().json().then(function (data) {
          if (isSingleAlertApiUrl(url)) {
            if (data && data.alert && data.alert.id) {
              state.alertsById[String(data.alert.id)] = data.alert;
              scheduleEnhance();
            }
            return resp;
          }
          var before = Array.isArray(data.alerts) ? data.alerts.length : 0;
          filterAlertsPayload(data);
          if (Array.isArray(data.alerts)) {
            cacheAlertsList(data.alerts);
            scheduleEnhance();
          }
          if (!Array.isArray(data.alerts) || data.alerts.length === before) return resp;
          return new Response(JSON.stringify(data), { status: resp.status, statusText: resp.statusText, headers: resp.headers });
        }).catch(function () { return resp; });
      });
    };
  }

  /* ---------- Routing Helpers (/incidents & /incidents/<uuid>) ---------- */

  function parseIncidentsRoute() {
    var path = window.location.pathname || '/';
    var m = path.match(/^\/incidents\/([^/?#]+)\/?$/i);
    if (m) return { view: 'detail', id: decodeURIComponent(m[1]) };
    if (/^\/incidents\/?$/i.test(path)) return { view: 'list', id: null };
    return { view: 'native', id: null };
  }

  function isHeartbeatsView() {
    return /^\/heartbeats/i.test(window.location.pathname || '') || /^#\/heartbeats/i.test(window.location.hash || '');
  }

  function isAlertsView() {
    var p = window.location.pathname || '/';
    return p === '/' || /^\/alerts/i.test(p);
  }

  function getDetailAlertId() {
    var m = (window.location.pathname || '').match(/^\/alert\/([^/?#]+)/i);
    return m ? decodeURIComponent(m[1]) : null;
  }

  function navigateTo(path) {
    window._obsLockedIncidentPath = /^\/incidents(?:\/|$)/i.test(path) ? path : '';
    if (window.location.pathname === path) {
      syncRouteView();
      return;
    }
    window.history.pushState({ obsIncNav: true }, '', path);
    syncRouteView();
  }

  function navigateToNative(path, query) {
    window._obsLockedIncidentPath = '';
    unmountIncidentsRoot();
    var vue = getVueRoot();
    if (vue && vue.$router) {
      vue.$router.push(query ? { path: path, query: query } : { path: path }).catch(function () {});
      setTimeout(syncRouteView, 30);
      return;
    }
    window.location.href = query ? path + '?q=' + encodeURIComponent(query.q || '') : path;
  }

  function patchHistoryForSPA() {
    if (window._obsHistoryPatched) return;
    window._obsHistoryPatched = true;
    if (parseIncidentsRoute().view !== 'native') {
      window._obsLockedIncidentPath = window.location.pathname;
    }
    var origPush = window.history.pushState;
    var origReplace = window.history.replaceState;
    window.history.pushState = function (_s, _t, url) {
      var res = origPush.apply(this, arguments);
      if (url && !/^\/incidents(?:\/|$)/i.test(String(url))) {
        if (window._obsLockedIncidentPath && !_s) {
          /* Ignore passive router bounce */
        } else {
          window._obsLockedIncidentPath = '';
        }
      }
      setTimeout(syncRouteView, 0);
      return res;
    };
    window.history.replaceState = function (_s, _t, url) {
      var targetPath = url ? String(url).split(/[?#]/)[0] : '';
      // Prevent stock Alerta Vue Router catch-all from redirecting direct /incidents loads back to /alerts
      if (window._obsLockedIncidentPath && targetPath && !/^\/incidents(?:\/|$)/i.test(targetPath)) {
        return;
      }
      var res = origReplace.apply(this, arguments);
      setTimeout(syncRouteView, 0);
      return res;
    };
    window.addEventListener('popstate', function () {
      window._obsLockedIncidentPath = parseIncidentsRoute().view !== 'native' ? window.location.pathname : '';
      setTimeout(syncRouteView, 0);
    });
  }

  function ensureIncidentsRoot() {
    var wrap = document.querySelector('.v-content__wrap') || document.querySelector('main') || document.body;
    var root = document.getElementById('obs-incidents-root');
    if (!root) {
      root = document.createElement('div');
      root.id = 'obs-incidents-root';
      wrap.appendChild(root);
    } else if (root.parentElement !== wrap) {
      wrap.appendChild(root);
    }
    return root;
  }

  function unmountIncidentsRoot() {
    document.body.classList.remove('obs-inc-route-active');
    var root = document.getElementById('obs-incidents-root');
    if (root) root.remove();
    if (state.listPollTimer) { clearInterval(state.listPollTimer); state.listPollTimer = null; }
    if (state.detailTimer) { clearInterval(state.detailTimer); state.detailTimer = null; }
    state.detailId = null;
  }

  function syncRouteView() {
    var route = parseIncidentsRoute();
    injectSidebarLink();
    if (route.view === 'native') {
      unmountIncidentsRoot();
      scheduleEnhance();
      return;
    }
    document.body.classList.add('obs-inc-route-active');
    if (route.view === 'list') {
      if (state.detailTimer) { clearInterval(state.detailTimer); state.detailTimer = null; }
      state.detailId = null;
      renderIncidentsListPage();
      if (!state.listPollTimer) {
        state.listPollTimer = setInterval(function () {
          if (parseIncidentsRoute().view === 'list') fetchAndRenderIncidentsList();
        }, 30000);
      }
    } else if (route.view === 'detail') {
      if (state.listPollTimer) { clearInterval(state.listPollTimer); state.listPollTimer = null; }
      if (state.detailId !== route.id) {
        state.detailId = route.id;
        state.detailTab = 'details';
        state.detailSelectedAlertIds = Object.create(null);
        renderIncidentDetailLoading(route.id);
        fetchAndRenderIncidentDetail(route.id);
      }
      if (!state.detailTimer) {
        state.detailTimer = setInterval(function () {
          var r = parseIncidentsRoute();
          if (r.view === 'detail' && r.id) fetchAndRenderIncidentDetail(r.id);
        }, 30000);
      }
    }
  }

  /* ---------- Toast ---------- */

  var toastTimer = null;
  function showToast(message, type, incidentId) {
    var old = document.getElementById('obs-incident-toast');
    if (old) old.remove();
    if (toastTimer) clearTimeout(toastTimer);
    var el = document.createElement('div');
    el.id = 'obs-incident-toast';
    el.className = 'obs-toast obs-toast-' + (type || 'info');
    el.innerHTML =
      '<span>' + escapeHtml(message) + '</span>' +
      (incidentId ? '<button type="button" class="obs-toast-link" data-open-inc="' + escapeHtml(incidentId) + '">Open Incident</button>' : '') +
      '<button type="button" class="obs-toast-close" aria-label="Dismiss">&times;</button>';
    document.body.appendChild(el);
    el.querySelector('.obs-toast-close').addEventListener('click', function () { el.remove(); });
    var lb = el.querySelector('.obs-toast-link');
    if (lb) {
      lb.addEventListener('click', function () {
        el.remove();
        navigateTo('/incidents/' + encodeURIComponent(incidentId));
      });
    }
    toastTimer = setTimeout(function () { if (el.parentNode) el.remove(); }, 6000);
  }

  /* ---------- Left Navigation Sidebar ---------- */

  function findNavChild(list, slug) {
    var re = new RegExp('\\b' + slug + '\\b', 'i');
    var children = list.children;
    for (var i = 0; i < children.length; i++) {
      var el = children[i];
      if (el.classList && el.classList.contains('obs-nav-incidents-item')) continue;
      var anchor = el.matches && el.matches('a[href]') ? el : (el.querySelector && el.querySelector('a[href]'));
      var href = anchor ? String(anchor.getAttribute('href') || '').toLowerCase() : '';
      if (href === '/' + slug || href.indexOf('/' + slug + '?') === 0 || href.indexOf('#/' + slug) >= 0) {
        return el;
      }
      var titleEl = el.querySelector ? el.querySelector('.v-list__tile__title') : null;
      var titleText = titleEl ? (titleEl.textContent || '').trim() : '';
      if (titleText && re.test(titleText)) return el;
    }
    return null;
  }

  function injectSidebarLink() {
    var drawer = document.querySelector('aside.v-navigation-drawer, .v-navigation-drawer');
    if (!drawer) return;
    var list = drawer.querySelector('.v-list');
    if (!list) return;

    var isActive = parseIncidentsRoute().view !== 'native';
    var item = list.querySelector('.obs-nav-incidents-item');
    if (!item) {
      item = document.createElement('div');
      item.setAttribute('role', 'listitem');
      item.className = 'obs-nav-incidents-item' + (isActive ? ' obs-active' : '');
      item.innerHTML =
        '<a class="v-list__tile v-list__tile--link" href="/incidents">' +
        '  <div class="v-list__tile__action">' + INCIDENT_ICON_SVG + '</div>' +
        '  <div class="v-list__tile__content"><div class="v-list__tile__title">Incidents</div></div>' +
        '</a>';
      item.addEventListener('click', function (ev) {
        ev.preventDefault();
        ev.stopPropagation();
        navigateTo('/incidents');
      });
    } else {
      item.classList.toggle('obs-active', isActive);
    }

    // Enforce exact order: Alerts -> Incidents -> Heartbeats -> Groups -> Blackouts -> Permissions -> API Keys -> Reports
    var alertsEl = findNavChild(list, 'alerts');
    var heartbeatsEl = findNavChild(list, 'heartbeats');
    if (alertsEl) {
      if (alertsEl.nextElementSibling !== item) {
        list.insertBefore(item, alertsEl.nextSibling);
      }
    } else if (heartbeatsEl) {
      if (heartbeatsEl.previousElementSibling !== item) {
        list.insertBefore(item, heartbeatsEl);
      }
    } else if (!item.parentNode) {
      list.appendChild(item);
    }
  }

  /* ---------- Shared Incident Helpers ---------- */

  function refreshIncidentSummaries(force) {
    if (!resolveAuthHeader()) return;
    var now = Date.now();
    if (!force && (state.incidentsFetchInFlight || now - state.lastIncidentsFetch < 20000)) return;
    state.incidentsFetchInFlight = true;
    state.lastIncidentsFetch = now;
    apiFetch('/api/incidents?status=all&limit=200')
      .then(function (data) {
        var list = Array.isArray(data.incidents) ? data.incidents : [];
        var map = Object.create(null);
        for (var i = 0; i < list.length; i++) {
          var inc = list[i];
          map[inc.id] = inc;
          map[shortId(inc.id)] = inc;
        }
        state.incidentsById = map;
        scheduleEnhance();
      })
      .catch(function () { /* ignore unauth */ })
      .finally(function () { state.incidentsFetchInFlight = false; });
  }

  function refreshAlertaTable() {
    var store = getVueStore();
    if (store && store._actions && store._actions['alerts/getAlerts']) store.dispatch('alerts/getAlerts');
  }

  function clearAlertaSelection() {
    var store = getVueStore();
    if (!store) return;
    try {
      if (store._actions && store._actions['alerts/updateSelected']) store.dispatch('alerts/updateSelected', []);
      else if (store._mutations && store._mutations['alerts/SET_SELECTED']) store.commit('alerts/SET_SELECTED', []);
      else if (store.state && store.state.alerts && Array.isArray(store.state.alerts.selected)) store.state.alerts.selected.splice(0);
    } catch (_e) { /* ignore */ }
  }

  /* ---------- /alerts Column, Tags, HeartbeatOK, Sort & Bulk Toolbar ---------- */

  function findColumnIndex(table, name) {
    var target = (name || '').toLowerCase();
    var headers = table.querySelectorAll('thead th');
    for (var i = 0; i < headers.length; i++) {
      var label = (headers[i].textContent || '').trim().toLowerCase();
      if (label === target || label.indexOf(target) === 0) return i;
    }
    return -1;
  }

  function hideHeartbeatOkRows() {
    if (isHeartbeatsView()) return;
    var tables = document.querySelectorAll('.alert-table table');
    for (var t = 0; t < tables.length; t++) {
      var evIdx = findColumnIndex(tables[t], 'event');
      if (evIdx < 0) continue;
      var resIdx = findColumnIndex(tables[t], 'resource');
      var svcIdx = findColumnIndex(tables[t], 'service');
      var rows = tables[t].querySelectorAll('tbody tr');
      for (var r = 0; r < rows.length; r++) {
        var c = rows[r].cells;
        if (!c || !c[evIdx]) continue;
        var evText = (c[evIdx].textContent || '').trim();
        var resText = resIdx >= 0 && c[resIdx] ? (c[resIdx].textContent || '').trim() : '';
        var svcText = svcIdx >= 0 && c[svcIdx] ? (c[svcIdx].textContent || '').trim() : '';
        var hide = evText === 'HeartbeatOK' || (resText === 'obs-alerta-bridge' && svcText === 'Alerta' && evText !== 'HeartbeatFail');
        rows[r].classList.toggle('obs-hidden-heartbeat-ok', hide);
      }
    }
  }

  function markClickableTags() {
    var tables = document.querySelectorAll('.alert-table table');
    for (var t = 0; t < tables.length; t++) {
      var idx = findColumnIndex(tables[t], 'tags');
      if (idx < 0) continue;
      var rows = tables[t].querySelectorAll('tbody tr');
      for (var r = 0; r < rows.length; r++) {
        var td = rows[r].cells && rows[r].cells[idx];
        if (!td) continue;
        var pills = td.querySelectorAll('span.label');
        for (var p = 0; p < pills.length; p++) {
          if (!pills[p].classList.contains('obs-tag-pill')) {
            pills[p].classList.add('obs-tag-pill');
            pills[p].setAttribute('title', 'Filter alerts by tags:"' + (pills[p].textContent || '').trim() + '"');
          }
        }
      }
    }
  }

  var userChoseSort = false;
  var defaultSortApplied = false;
  function enforceChronologicalDefaultSort() {
    if (userChoseSort || defaultSortApplied || !isAlertsView()) return;
    var full = (window.location.search || '') + '&' + (window.location.hash || '');
    if (/(?:^|[?&#;])(?:sb:(?!default\b)[^&#;]+|sort-by=[^&#;]+|sortby=[^&#;]+)/i.test(full)) return;
    var store = getVueStore();
    if (!store || !store.state || !store.state.alerts || !store.state.alerts.pagination) return;
    var pag = store.state.alerts.pagination;
    if (pag.sortBy === 'lastReceiveTime' && pag.descending === true) { defaultSortApplied = true; return; }
    var next = Object.assign({}, pag, { sortBy: 'lastReceiveTime', descending: true });
    if (store._actions && store._actions['alerts/setPagination']) {
      store.dispatch('alerts/setPagination', next);
      if (store._actions['alerts/getAlerts']) store.dispatch('alerts/getAlerts');
      defaultSortApplied = true;
    } else if (store._mutations && store._mutations['alerts/SET_PAGINATION']) {
      store.commit('alerts/SET_PAGINATION', next);
      if (store._actions && store._actions['alerts/getAlerts']) store.dispatch('alerts/getAlerts');
      defaultSortApplied = true;
    }
  }

  function getActiveAlertsList() {
    var store = getVueStore();
    if (store && store.state && store.state.alerts && Array.isArray(store.state.alerts.alerts)) {
      var list = store.state.alerts.alerts.filter(function (a) { return a && !isSuppressedHeartbeatAlert(a); });
      if (list.length > 0) { cacheAlertsList(list); return list; }
    }
    return state.alertsList;
  }

  function findAlertForRow(row, dataRowIndex, activeAlerts) {
    if (row.dataset && row.dataset.obsAlertId && state.alertsById[row.dataset.obsAlertId]) {
      return state.alertsById[row.dataset.obsAlertId];
    }
    var cands = [row, row.firstElementChild, row.querySelector && row.querySelector('.v-input--selection-controls')];
    for (var i = 0; i < cands.length; i++) {
      var v = cands[i] && cands[i].__vue__;
      for (var d = 0; v && d < 4; d++, v = v.$parent) {
        if (v.item && v.item.id) return v.item;
        if (v.alert && v.alert.id) return v.alert;
        if (v.$props && v.$props.item && v.$props.item.id) return v.$props.item;
      }
    }
    return activeAlerts && activeAlerts[dataRowIndex] ? activeAlerts[dataRowIndex] : null;
  }

  function getSelectedAlerts() {
    var out = [];
    var seen = Object.create(null);
    var active = getActiveAlertsList();
    function push(objOrId) {
      if (!objOrId) return;
      var id = typeof objOrId === 'string' ? objOrId : objOrId.id;
      if (!id || seen[id]) return;
      seen[id] = true;
      var full = typeof objOrId === 'object' ? objOrId : (state.alertsById[id] || { id: id });
      if (!full.resource && state.alertsById[id]) full = state.alertsById[id];
      out.push(full);
    }
    var store = getVueStore();
    if (store && store.state && store.state.alerts && Array.isArray(store.state.alerts.selected)) {
      store.state.alerts.selected.forEach(push);
    }
    if (out.length === 0) {
      var tables = document.querySelectorAll('.alert-table table');
      for (var t = 0; t < tables.length; t++) {
        var rows = tables[t].querySelectorAll('tbody tr');
        var idx = 0;
        for (var r = 0; r < rows.length; r++) {
          var row = rows[r];
          if (row.classList.contains('v-datatable__progress') || row.classList.contains('v-datatable__expand-row') || (row.querySelector('td[colspan]') && row.cells.length === 1)) continue;
          var cb = row.querySelector('td:first-child input[type="checkbox"]');
          if (cb && cb.checked) {
            var a = findAlertForRow(row, idx, active);
            if (a) push(a);
          }
          idx++;
        }
      }
    }
    return out;
  }

  function normalizeAlertRef(a) {
    return {
      id: String(a.id || ''),
      resource: String(a.resource || ''),
      event: String(a.event || ''),
      environment: String(a.environment || ''),
      service: Array.isArray(a.service) ? a.service : [],
      severity: String(a.severity || ''),
      status: String(a.status || ''),
      text: String(a.text || ''),
      value: String(a.value || ''),
      customer: String(a.customer || ''),
      location: String((a.attributes && a.attributes.location) || a.location || (Array.isArray(a.tags) && a.tags[0]) || ''),
      tags: Array.isArray(a.tags) ? a.tags : [],
      duplicateCount: Number(a.duplicateCount || 0),
      receiveTime: a.receiveTime || null,
      lastReceiveTime: a.lastReceiveTime || null
    };
  }

  function bumpColspan(cell) {
    if (!cell || cell.getAttribute('data-obs-colspan-bumped') === '1') return;
    var n = parseInt(cell.getAttribute('colspan'), 10);
    if (!isNaN(n) && n > 1) {
      cell.setAttribute('colspan', String(n + 1));
      cell.setAttribute('data-obs-colspan-bumped', '1');
    }
  }

  function injectIncidentColumn() {
    if (isHeartbeatsView() || parseIncidentsRoute().view !== 'native') return;
    var tables = document.querySelectorAll('.alert-table table');
    var active = getActiveAlertsList();

    for (var t = 0; t < tables.length; t++) {
      var table = tables[t];
      if (findColumnIndex(table, 'severity') < 0) continue;

      var hrows = table.querySelectorAll('thead tr');
      for (var hr = 0; hr < hrows.length; hr++) {
        var hrow = hrows[hr];
        if (hrow.classList.contains('v-datatable__progress')) {
          bumpColspan(hrow.querySelector('th[colspan]'));
          continue;
        }
        if (!hrow.querySelector('th.obs-incident-th')) {
          var firstTh = hrow.children[0];
          if (firstTh) {
            var th = document.createElement('th');
            th.className = 'obs-incident-th column text-xs-center';
            th.textContent = 'Incident';
            th.setAttribute('title', 'Linked Incident');
            firstTh.parentNode.insertBefore(th, firstTh.nextSibling);
          }
        }
      }

      var brows = table.querySelectorAll('tbody tr');
      var idx = 0;
      for (var r = 0; r < brows.length; r++) {
        var row = brows[r];
        if (row.classList.contains('v-datatable__progress') || row.classList.contains('v-datatable__expand-row')) {
          bumpColspan(row.querySelector('td[colspan]'));
          continue;
        }
        var cp = row.querySelector('td[colspan]');
        if (cp && row.cells.length === 1) { bumpColspan(cp); continue; }
        if (!row.cells || row.cells.length < 2) continue;

        var alertObj = findAlertForRow(row, idx, active);
        idx++;
        var alertId = alertObj && alertObj.id ? String(alertObj.id) : '';
        if (alertId) row.dataset.obsAlertId = alertId;

        var incTd = row.querySelector('td.obs-incident-td');
        if (!incTd) {
          incTd = document.createElement('td');
          incTd.className = 'obs-incident-td text-xs-center';
          row.insertBefore(incTd, row.cells[0].nextSibling);
        }

        var attrs = (alertObj && alertObj.attributes) || {};
        var incidentId = attrs.incident ? String(attrs.incident).trim() : '';
        var summary = incidentId ? state.incidentsById[incidentId] || state.incidentsById[shortId(incidentId)] : null;
        var title = (summary && summary.title) || attrs.incidentTitle || '';
        var count = summary && typeof summary.alertCount === 'number' ? summary.alertCount : '';
        var sig = alertId + '|' + incidentId + '|' + title + '|' + count;

        if (incTd.getAttribute('data-obs-inc-sig') !== sig) {
          incTd.setAttribute('data-obs-inc-sig', sig);
          if (incidentId) {
            var fullId = (summary && summary.id) || incidentId;
            var tip = ['Incident ' + shortId(fullId)];
            if (title) tip.push(title);
            if (count) tip.push(count + ' alert' + (count === 1 ? '' : 's'));
            tip.push('Click to open /incidents/' + fullId);
            incTd.innerHTML =
              '<a class="obs-incident-badge" href="/incidents/' + escapeHtml(fullId) + '" data-incident-id="' + escapeHtml(fullId) + '" title="' + escapeHtml(tip.join(' • ')) + '">' +
              INCIDENT_ICON_SVG +
              '<span class="obs-incident-id">' + escapeHtml(shortId(fullId)) + '</span>' +
              '</a>';
          } else if (alertId) {
            incTd.innerHTML =
              '<button type="button" class="obs-incident-add-mini" data-alert-id="' + escapeHtml(alertId) + '" title="Add to Incident">' +
              INCIDENT_ICON_SVG +
              '</button>';
          } else {
            incTd.innerHTML = '';
          }
        }

        var actionBox = row.querySelector('div.action-buttons');
        if (actionBox && alertId && !actionBox.querySelector('.obs-row-incident-btn')) {
          var rowBtn = document.createElement('button');
          rowBtn.type = 'button';
          rowBtn.className = 'v-btn v-btn--flat v-btn--icon theme--light obs-row-incident-btn';
          rowBtn.setAttribute('data-alert-id', alertId);
          rowBtn.setAttribute('title', incidentId ? 'Open Incident ' + shortId(incidentId) : 'Add to Incident');
          rowBtn.innerHTML = '<div class="v-btn__content">' + INCIDENT_ICON_SVG + '</div>';
          actionBox.insertBefore(rowBtn, actionBox.firstChild);
        }
      }
    }
  }

  /* Insert Add to Incident BETWEEN Shelve/Clock and Close/X in native bulk toolbar */
  function findNativeBulkToolbar() {
    var table = document.querySelector('.alert-table table');
    if (!table) return null;
    var buttons = document.querySelectorAll('button');
    var best = null;
    var bestScore = 0;

    for (var i = 0; i < buttons.length; i++) {
      var btn = buttons[i];
      if (btn.closest('table') || btn.closest('#obs-incident-modal') || btn.closest('#obs-incident-floating-bar') || btn.closest('#obs-incidents-root')) continue;
      if (table.compareDocumentPosition(btn) & Node.DOCUMENT_POSITION_FOLLOWING) continue;
      var parent = btn.parentElement;
      if (!parent || parent === document.body) continue;
      var sibs = parent.querySelectorAll('button');
      if (sibs.length < 2 || sibs.length > 12) continue;
      var combined = (parent.textContent || '').toLowerCase();
      for (var s = 0; s < sibs.length; s++) {
        combined += ' ' + (sibs[s].getAttribute('title') || '') + ' ' + (sibs[s].getAttribute('aria-label') || '');
      }
      combined = combined.toLowerCase();
      var score = 0;
      if (/watch|visibility|remove_red_eye/.test(combined)) score++;
      if (/\back\b|check|done/.test(combined)) score++;
      if (/shelve|schedule|access_time|pause|restore/.test(combined)) score++;
      if (/close|highlight_off|cancel|clear/.test(combined)) score++;
      if (score >= 3 && score > bestScore) {
        bestScore = score;
        best = parent;
      }
    }
    return best;
  }

  function updateBulkToolbar() {
    var selected = parseIncidentsRoute().view === 'native' && isAlertsView() && !isHeartbeatsView() ? getSelectedAlerts() : [];
    var existingBtn = document.querySelector('.obs-bulk-incident-btn');
    var floatingBar = document.getElementById('obs-incident-floating-bar');

    if (selected.length === 0) {
      if (existingBtn) existingBtn.remove();
      if (floatingBar) floatingBar.classList.remove('obs-visible');
      return;
    }

    var bar = findNativeBulkToolbar();
    if (bar) {
      if (!existingBtn || existingBtn.parentElement !== bar) {
        if (existingBtn) existingBtn.remove();
        var btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'v-btn v-btn--flat v-btn--icon theme--light obs-bulk-incident-btn';
        btn.setAttribute('title', 'Add to Incident');
        btn.setAttribute('aria-label', 'Add to Incident');
        btn.innerHTML = '<div class="v-btn__content">' + INCIDENT_ICON_SVG + '</div>';

        // Insert explicitly BETWEEN Shelve/Clock and Close/X
        var sibs = bar.querySelectorAll('button');
        var shelveEl = null;
        var closeEl = null;
        for (var i = 0; i < sibs.length; i++) {
          var meta = ((sibs[i].getAttribute('title') || '') + ' ' + (sibs[i].getAttribute('aria-label') || '') + ' ' + (sibs[i].textContent || '')).toLowerCase();
          if (!shelveEl && /shelve|schedule|access_time|pause|restore/.test(meta)) shelveEl = sibs[i];
          if (!closeEl && /close|highlight_off|cancel/.test(meta)) closeEl = sibs[i];
        }
        if (shelveEl && shelveEl.nextSibling) bar.insertBefore(btn, shelveEl.nextSibling);
        else if (closeEl) bar.insertBefore(btn, closeEl);
        else bar.appendChild(btn);
      }
      if (floatingBar) floatingBar.classList.remove('obs-visible');
      return;
    }

    if (!floatingBar) {
      floatingBar = document.createElement('div');
      floatingBar.id = 'obs-incident-floating-bar';
      floatingBar.innerHTML =
        '<span class="obs-floating-count"></span>' +
        '<button type="button" class="obs-btn obs-btn-blue obs-floating-add-btn" title="Add to Incident">' + INCIDENT_ICON_SVG + '<span>Add to Incident</span></button>' +
        '<button type="button" class="obs-btn obs-btn-ghost obs-floating-clear-btn">Clear</button>';
      document.body.appendChild(floatingBar);
    }
    floatingBar.querySelector('.obs-floating-count').textContent = selected.length + ' alert' + (selected.length === 1 ? '' : 's') + ' selected';
    floatingBar.classList.add('obs-visible');
  }

  function injectSingleAlertDetailUI() {
    var alertId = getDetailAlertId();
    if (!alertId || parseIncidentsRoute().view !== 'native') {
      var sb = document.getElementById('obs-detail-incident-banner');
      if (sb) sb.remove();
      return;
    }
    var alertObj = state.alertsById[alertId];
    var attrs = (alertObj && alertObj.attributes) || {};
    var incId = attrs.incident ? String(attrs.incident).trim() : '';
    var summary = incId ? state.incidentsById[incId] || state.incidentsById[shortId(incId)] : null;
    var fullId = (summary && summary.id) || incId;

    var tb = document.querySelector('.alert-detail .v-toolbar__content') || document.querySelector('.alert-detail .v-card__actions') || document.querySelector('.v-card .v-toolbar__content');
    if (tb && !tb.querySelector('.obs-detail-incident-btn')) {
      var b = document.createElement('button');
      b.type = 'button';
      b.className = 'obs-detail-incident-btn obs-btn obs-btn-outline';
      b.setAttribute('data-alert-id', alertId);
      b.innerHTML = INCIDENT_ICON_SVG + '<span>' + (incId ? 'Incident ' + shortId(fullId) : 'Add to Incident') + '</span>';
      tb.appendChild(b);
    }

    var host = document.querySelector('.alert-detail') || document.querySelector('.v-content__wrap > div');
    if (host && incId) {
      var title = (summary && summary.title) || attrs.incidentTitle || 'Linked Incident';
      var banner = document.getElementById('obs-detail-incident-banner');
      if (!banner) {
        banner = document.createElement('div');
        banner.id = 'obs-detail-incident-banner';
        host.insertBefore(banner, host.firstChild);
      }
      var sig = fullId + '|' + title;
      if (banner.getAttribute('data-obs-sig') !== sig) {
        banner.setAttribute('data-obs-sig', sig);
        banner.innerHTML =
          '<div class="obs-banner-left">' + INCIDENT_ICON_SVG +
          '<div><strong>Incident <span class="obs-short-code">' + escapeHtml(shortId(fullId)) + '</span></strong>' +
          '<span class="obs-banner-title">' + escapeHtml(title) + '</span></div></div>' +
          '<div class="obs-banner-actions">' +
          '<button type="button" class="obs-btn obs-btn-blue" data-open-inc="' + escapeHtml(fullId) + '">Open Incident</button>' +
          '<button type="button" class="obs-btn obs-btn-outline" data-filter-inc="' + escapeHtml(fullId) + '">Filter Alerts</button>' +
          '</div>';
      }
    }
  }

  /* ---------- Create / Add-to-Incident Modal ---------- */

  function closeModal() {
    var m = document.getElementById('obs-incident-modal');
    if (m) m.remove();
  }

  function openIncidentModal(alerts, opts) {
    closeModal();
    var options = opts || {};
    var createOnly = Boolean(options.createOnly);
    var alertRefs = (alerts || []).map(normalizeAlertRef);
    var primary = alertRefs[0] || null;
    var defaultTitle = primary
      ? (primary.resource && primary.event ? primary.resource + ' — ' + primary.event : primary.resource || primary.event || '')
      : '';
    var defaultOwner = getCurrentUserLabel();
    var mode = 'new';
    var selectedExistingId = '';
    var activeIncidents = [];

    var overlay = document.createElement('div');
    overlay.id = 'obs-incident-modal';
    overlay.className = 'obs-modal-backdrop';
    overlay.innerHTML =
      '<div class="obs-modal" role="dialog" aria-modal="true">' +
      '  <div class="obs-modal-header">' +
      '    <div class="obs-modal-title-wrap">' + INCIDENT_ICON_SVG +
      '      <h3>' + (createOnly ? 'Create Incident' : 'Add to Incident') + '</h3>' +
      (alertRefs.length ? '<span class="obs-alerts-count-pill">' + alertRefs.length + ' alert' + (alertRefs.length === 1 ? '' : 's') + '</span>' : '') +
      '    </div>' +
      '    <button type="button" class="obs-icon-close" data-m-act="close">&times;</button>' +
      '  </div>' +
      (alertRefs.length
        ? '<div class="obs-modal-alerts-preview">' +
          alertRefs.slice(0, 6).map(function (a) {
            return '<span class="obs-alert-chip"><span class="obs-sev-dot obs-sev-' + escapeHtml((a.severity || '').toLowerCase()) + '"></span>' +
              escapeHtml(a.resource || a.id.slice(0, 8)) + (a.event ? ' <span class="obs-muted">/ ' + escapeHtml(a.event) + '</span>' : '') + '</span>';
          }).join('') +
          (alertRefs.length > 6 ? '<span class="obs-alert-chip obs-muted">+' + (alertRefs.length - 6) + ' more</span>' : '') +
          '</div>'
        : '') +
      (!createOnly && alertRefs.length
        ? '<div class="obs-modal-tabs">' +
          '  <button type="button" class="obs-tab active" data-tab="new">Create New Incident</button>' +
          '  <button type="button" class="obs-tab" data-tab="existing">Add to Existing Incident</button>' +
          '</div>'
        : '') +
      '  <div class="obs-modal-body">' +
      '    <div class="obs-tab-pane active" data-pane="new">' +
      '      <div class="obs-field-row">' +
      '        <label>Title</label>' +
      '        <input type="text" id="obs-m-title" class="obs-input" placeholder="e.g. Paharganj (Om Namo) is down" value="' + escapeHtml(defaultTitle) + '" />' +
      '      </div>' +
      '      <div class="obs-field-grid">' +
      '        <div class="obs-field-row">' +
      '          <label>Owner / Assignee</label>' +
      '          <input type="text" id="obs-m-owner" class="obs-input" placeholder="e.g. Dagar Ventures (OH)-Delhi" value="' + escapeHtml(defaultOwner) + '" />' +
      '        </div>' +
      '        <div class="obs-field-row">' +
      '          <label>External ID <span class="obs-muted">(optional)</span></label>' +
      '          <input type="text" id="obs-m-extid" class="obs-input" placeholder="e.g. 4356" />' +
      '        </div>' +
      '      </div>' +
      '      <div class="obs-field-row">' +
      '        <label>Individual Incident Tag(s)</label>' +
      '        <div class="obs-tag-combobox" id="obs-m-tag-box">' +
      '          <div class="obs-tag-chips-wrap" id="obs-m-tag-chips"></div>' +
      '          <div class="obs-tag-input-line">' +
      '            <input type="text" id="obs-m-tag-input" placeholder="Type tag (e.g. nsa, sa) and press Enter..." />' +
      '            <button type="button" class="obs-btn obs-btn-sm obs-btn-outline" id="obs-m-tag-add">+ Add</button>' +
      '          </div>' +
      '        </div>' +
      '        <div class="obs-tag-suggestions" id="obs-m-tag-sugs"><span class="obs-tag-sug-label">Quick pick / existing:</span></div>' +
      '      </div>' +
      '      <div class="obs-field-row">' +
      '        <label>Initial Note <span class="obs-muted">(optional)</span></label>' +
      '        <textarea id="obs-m-note" class="obs-textarea" rows="3" placeholder="Investigation details, ETA, or ticket context..."></textarea>' +
      '      </div>' +
      '    </div>' +
      '    <div class="obs-tab-pane" data-pane="existing">' +
      '      <div class="obs-field-row">' +
      '        <input type="search" id="obs-m-search" class="obs-input" placeholder="Search open/ack incidents by ID, title, owner, or tags..." />' +
      '      </div>' +
      '      <div id="obs-m-existing-list" class="obs-existing-list"><div class="obs-empty-state">Loading active incidents...</div></div>' +
      '      <div class="obs-field-row">' +
      '        <label>Note <span class="obs-muted">(optional)</span></label>' +
      '        <textarea id="obs-m-ex-note" class="obs-textarea" rows="2" placeholder="Why are these alerts being attached?"></textarea>' +
      '      </div>' +
      '    </div>' +
      (alertRefs.length
        ? '<div class="obs-checkbox-group">' +
          '  <label class="obs-check-label"><input type="checkbox" id="obs-m-ackall" /><span>Acknowledge selected alerts</span></label>' +
          '  <label class="obs-check-label"><input type="checkbox" id="obs-m-synctags" checked /><span>Sync incident tag(s) to linked alerts</span></label>' +
          '  <label class="obs-check-label"><input type="checkbox" id="obs-m-propnote" checked /><span>Also post note to linked alerts in Alerta</span></label>' +
          '</div>'
        : '') +
      '    <div id="obs-m-err" class="obs-form-error" hidden></div>' +
      '  </div>' +
      '  <div class="obs-modal-footer">' +
      '    <button type="button" class="obs-btn obs-btn-outline" data-m-act="close">Cancel</button>' +
      '    <button type="button" class="obs-btn obs-btn-blue" id="obs-m-submit">' + (alertRefs.length ? 'Create Incident &amp; Link Alerts' : 'Create Incident') + '</button>' +
      '  </div>' +
      '</div>';

    document.body.appendChild(overlay);
    var errEl = overlay.querySelector('#obs-m-err');
    var submitBtn = overlay.querySelector('#obs-m-submit');
    var listEl = overlay.querySelector('#obs-m-existing-list');
    var searchEl = overlay.querySelector('#obs-m-search');

    // Interactive individual incident tag state
    var modalTags = [];
    var availableTags = ['sa', 'nsa'];
    var tagChipsEl = overlay.querySelector('#obs-m-tag-chips');
    var tagInputEl = overlay.querySelector('#obs-m-tag-input');
    var tagSugsEl = overlay.querySelector('#obs-m-tag-sugs');

    function hasTag(tag) {
      var k = String(tag || '').toLowerCase();
      return modalTags.some(function (t) { return t.toLowerCase() === k; });
    }

    function addModalTag(raw) {
      parseTagsInput(raw).forEach(function (t) {
        if (!hasTag(t)) modalTags.push(t);
        if (!availableTags.some(function (x) { return x.toLowerCase() === t.toLowerCase(); })) availableTags.push(t);
      });
      renderModalTags();
    }

    function removeModalTag(tag) {
      modalTags = modalTags.filter(function (t) { return t !== tag; });
      renderModalTags();
    }

    function renderModalTags() {
      if (tagChipsEl) {
        tagChipsEl.innerHTML = modalTags.map(function (t) {
          return '<span class="obs-tag-chip">' + escapeHtml(t) + '<button type="button" data-m-rmtag="' + escapeHtml(t) + '" title="Remove tag">&times;</button></span>';
        }).join('');
      }
      if (tagSugsEl) {
        tagSugsEl.innerHTML = '<span class="obs-tag-sug-label">Quick pick / existing:</span>' + availableTags.slice(0, 16).map(function (t) {
          return '<button type="button" class="obs-tag-sug-btn' + (hasTag(t) ? ' active' : '') + '" data-m-sugtag="' + escapeHtml(t) + '">' + escapeHtml(t) + '</button>';
        }).join('');
      }
    }

    renderModalTags();
    apiFetch('/api/incidents/tags').then(function (data) {
      var fetchedTags = Array.isArray(data.tags) ? data.tags : [];
      fetchedTags.forEach(function (t) {
        if (t && !availableTags.some(function (x) { return x.toLowerCase() === String(t).toLowerCase(); })) {
          availableTags.push(String(t));
        }
      });
      renderModalTags();
    }).catch(function () { /* keep sa/nsa defaults */ });

    if (tagInputEl) {
      tagInputEl.addEventListener('keydown', function (ev) {
        if (ev.key === 'Enter' || ev.key === ',') {
          ev.preventDefault();
          var v = tagInputEl.value;
          tagInputEl.value = '';
          addModalTag(v);
        }
      });
    }
    var tagAddBtn = overlay.querySelector('#obs-m-tag-add');
    if (tagAddBtn && tagInputEl) {
      tagAddBtn.addEventListener('click', function () {
        var v = tagInputEl.value;
        tagInputEl.value = '';
        addModalTag(v);
        tagInputEl.focus();
      });
    }

    function setErr(msg) {
      errEl.hidden = !msg;
      errEl.textContent = msg || '';
    }

    function renderExisting(filter) {
      var q = (filter || '').trim().toLowerCase();
      var matches = activeIncidents.filter(function (inc) {
        if (!q) return true;
        return (
          inc.id.toLowerCase().indexOf(q) >= 0 ||
          (inc.title || '').toLowerCase().indexOf(q) >= 0 ||
          (inc.assignee || '').toLowerCase().indexOf(q) >= 0 ||
          (inc.tags || []).join(' ').toLowerCase().indexOf(q) >= 0
        );
      });
      if (!matches.length) {
        listEl.innerHTML = '<div class="obs-empty-state">' + (activeIncidents.length ? 'No matching active incidents.' : 'No active incidents yet.') + '</div>';
        return;
      }
      listEl.innerHTML = matches.map(function (inc) {
        return (
          '<button type="button" class="obs-inc-option' + (inc.id === selectedExistingId ? ' selected' : '') + '" data-inc-opt="' + escapeHtml(inc.id) + '">' +
          '  <div class="obs-inc-option-top">' +
          '    <span class="obs-short-code">' + escapeHtml(shortId(inc.id)) + '</span>' +
          '    <span class="obs-status-badge obs-status-' + escapeHtml(inc.status) + '">' + escapeHtml(inc.status) + '</span>' +
          '    <span class="obs-sev-badge obs-sev-' + escapeHtml(inc.severity) + '">' + escapeHtml(inc.severity) + '</span>' +
          '    <span class="obs-alerts-count-pill">' + inc.alertCount + ' alert' + (inc.alertCount === 1 ? '' : 's') + '</span>' +
          '  </div>' +
          '  <div class="obs-inc-option-title">' + escapeHtml(inc.title) + '</div>' +
          '  <div class="obs-inc-option-meta">' +
          (inc.assignee ? 'Assignee: ' + escapeHtml(inc.assignee) + ' • ' : '') +
          escapeHtml(timeAgo(inc.lastReceiveTime || inc.updatedAt)) +
          '  </div>' +
          '</button>'
        );
      }).join('');
    }

    if (!createOnly && alertRefs.length) {
      apiFetch('/api/incidents?status=active&limit=100')
        .then(function (data) {
          activeIncidents = Array.isArray(data.incidents) ? data.incidents : [];
          if (!selectedExistingId && activeIncidents.length) selectedExistingId = activeIncidents[0].id;
          renderExisting(searchEl ? searchEl.value : '');
        })
        .catch(function (err) {
          listEl.innerHTML = '<div class="obs-empty-state obs-err-text">Failed loading incidents: ' + escapeHtml(err.message) + '</div>';
        });
      if (searchEl) searchEl.addEventListener('input', function () { renderExisting(searchEl.value); });
    }

    overlay.addEventListener('click', function (ev) {
      if (ev.target === overlay || ev.target.closest('[data-m-act="close"]')) { closeModal(); return; }
      var rmTagBtn = ev.target.closest('[data-m-rmtag]');
      if (rmTagBtn) { removeModalTag(rmTagBtn.getAttribute('data-m-rmtag')); return; }
      var sugTagBtn = ev.target.closest('[data-m-sugtag]');
      if (sugTagBtn) {
        var st = sugTagBtn.getAttribute('data-m-sugtag');
        if (hasTag(st)) removeModalTag(st);
        else addModalTag(st);
        return;
      }
      var tb = ev.target.closest('.obs-tab');
      if (tb) {
        mode = tb.getAttribute('data-tab');
        setErr('');
        overlay.querySelectorAll('.obs-tab').forEach(function (b) { b.classList.toggle('active', b === tb); });
        overlay.querySelectorAll('.obs-tab-pane').forEach(function (p) { p.classList.toggle('active', p.getAttribute('data-pane') === mode); });
        submitBtn.textContent = mode === 'new' ? 'Create Incident & Link Alerts' : 'Attach to Selected Incident';
        return;
      }
      var opt = ev.target.closest('[data-inc-opt]');
      if (opt) { selectedExistingId = opt.getAttribute('data-inc-opt'); renderExisting(searchEl.value); }
    });

    submitBtn.addEventListener('click', function () {
      setErr('');
      var ackAllEl = overlay.querySelector('#obs-m-ackall');
      var syncTagsEl = overlay.querySelector('#obs-m-synctags');
      var propEl = overlay.querySelector('#obs-m-propnote');
      var ackAll = ackAllEl ? Boolean(ackAllEl.checked) : false;
      var syncTags = syncTagsEl ? Boolean(syncTagsEl.checked) : false;
      var propNote = propEl ? Boolean(propEl.checked) : true;

      if (mode === 'new') {
        if (tagInputEl && tagInputEl.value.trim()) {
          addModalTag(tagInputEl.value);
          tagInputEl.value = '';
        }
        var title = (overlay.querySelector('#obs-m-title').value || '').trim();
        var assignee = (overlay.querySelector('#obs-m-owner').value || '').trim();
        var externalId = (overlay.querySelector('#obs-m-extid').value || '').trim();
        var tags = modalTags.slice();
        var note = (overlay.querySelector('#obs-m-note').value || '').trim();
        if (!title && !alertRefs.length) { setErr('Please enter an incident title.'); return; }
        submitBtn.disabled = true;
        submitBtn.textContent = 'Creating...';

        apiFetch('/api/incidents', {
          method: 'POST',
          body: { title: title, assignee: assignee, external_id: externalId, tags: tags, syncTags: syncTags, note: note, ackAll: ackAll, propagateNote: propNote, alerts: alertRefs }
        }).then(function (resp) {
          var inc = resp.incident;
          state.incidentsById[inc.id] = inc;
          state.incidentsById[shortId(inc.id)] = inc;
          alertRefs.forEach(function (a) {
            if (state.alertsById[a.id]) {
              state.alertsById[a.id].attributes = Object.assign({}, state.alertsById[a.id].attributes || {}, { incident: inc.id, incidentTitle: inc.title, incidentOwner: inc.assignee, incidentExternalId: inc.external_id });
              if (ackAll) state.alertsById[a.id].status = 'ack';
            }
          });
          closeModal();
          clearAlertaSelection();
          refreshIncidentSummaries(true);
          refreshAlertaTable();
          if (options.onSuccess) options.onSuccess(inc);
          showToast('Created incident ' + shortId(inc.id), 'success', inc.id);
        }).catch(function (err) {
          setErr(err.message);
          submitBtn.disabled = false;
          submitBtn.textContent = alertRefs.length ? 'Create Incident & Link Alerts' : 'Create Incident';
        });
      } else {
        if (!selectedExistingId) { setErr('Select an active incident first.'); return; }
        var exNote = (overlay.querySelector('#obs-m-ex-note').value || '').trim();
        submitBtn.disabled = true;
        submitBtn.textContent = 'Linking...';

        apiFetch('/api/incidents/' + encodeURIComponent(selectedExistingId) + '/alerts', {
          method: 'POST',
          body: { alerts: alertRefs, note: exNote, ackAll: ackAll, propagateNote: propNote }
        }).then(function (resp) {
          var inc = resp.incident;
          state.incidentsById[inc.id] = inc;
          state.incidentsById[shortId(inc.id)] = inc;
          alertRefs.forEach(function (a) {
            if (state.alertsById[a.id]) {
              state.alertsById[a.id].attributes = Object.assign({}, state.alertsById[a.id].attributes || {}, { incident: inc.id, incidentTitle: inc.title, incidentOwner: inc.assignee });
              if (ackAll) state.alertsById[a.id].status = 'ack';
            }
          });
          closeModal();
          clearAlertaSelection();
          refreshIncidentSummaries(true);
          refreshAlertaTable();
          showToast('Linked ' + resp.linked + ' alert(s) to incident ' + shortId(inc.id), 'success', inc.id);
        }).catch(function (err) {
          setErr(err.message);
          submitBtn.disabled = false;
          submitBtn.textContent = 'Attach to Selected Incident';
        });
      }
    });
  }

  /* ---------- /incidents List Page ---------- */

  function renderIncidentsListPage() {
    var root = ensureIncidentsRoot();
    if (!root.querySelector('#obs-inc-list-shell')) {
      root.innerHTML =
        '<div id="obs-inc-list-shell" class="obs-page-card">' +
        '  <div class="obs-list-toolbar">' +
        '    <div class="obs-list-title">' + INCIDENT_ICON_SVG + '<span>Incidents</span></div>' +
        '    <button type="button" class="obs-btn obs-btn-blue" id="obs-btn-add-incident">+ ADD INCIDENT</button>' +
        '    <div class="obs-status-tabs" id="obs-list-status-tabs">' +
        '      <button type="button" class="obs-status-tab" data-st="active">Active</button>' +
        '      <button type="button" class="obs-status-tab" data-st="open">Open</button>' +
        '      <button type="button" class="obs-status-tab" data-st="ack">Ack</button>' +
        '      <button type="button" class="obs-status-tab" data-st="shelved">Shelved</button>' +
        '      <button type="button" class="obs-status-tab" data-st="closed">Closed</button>' +
        '      <button type="button" class="obs-status-tab" data-st="all">All</button>' +
        '    </div>' +
        '    <input type="search" id="obs-list-search" class="obs-toolbar-search" placeholder="Search title, ID, tags, note, host..." value="' + escapeHtml(state.listQuery) + '" />' +
        '    <div class="obs-spacer"></div>' +
        '    <select id="obs-list-owner" class="obs-owner-select" title="Filter by Incident Owner"><option value="">All Incident Owners</option></select>' +
        '    <button type="button" class="obs-btn obs-btn-outline" id="obs-list-refresh" title="Refresh">&#x21bb;</button>' +
        '  </div>' +
        '  <div class="obs-table-wrap">' +
        '    <table class="obs-inc-table">' +
        '      <thead><tr>' +
        '        <th>Status</th>' +
        '        <th>Severity</th>' +
        '        <th>Last Received</th>' +
        '        <th>Duration</th>' +
        '        <th>Last Updated</th>' +
        '        <th>Title</th>' +
        '        <th>Alerts</th>' +
        '        <th>Assignee</th>' +
        '        <th>Actions</th>' +
        '      </tr></thead>' +
        '      <tbody id="obs-inc-list-tbody"><tr><td colspan="9" class="obs-empty-state">Loading incidents...</td></tr></tbody>' +
        '    </table>' +
        '  </div>' +
        '</div>';

      root.querySelector('#obs-btn-add-incident').addEventListener('click', function () {
        openIncidentModal([], { createOnly: true, onSuccess: function () { fetchAndRenderIncidentsList(); } });
      });
      root.querySelector('#obs-list-refresh').addEventListener('click', fetchAndRenderIncidentsList);
      root.querySelector('#obs-list-status-tabs').addEventListener('click', function (ev) {
        var b = ev.target.closest('.obs-status-tab');
        if (!b) return;
        state.listStatus = b.getAttribute('data-st');
        updateStatusTabActive();
        fetchAndRenderIncidentsList();
      });
      var searchTimer = null;
      root.querySelector('#obs-list-search').addEventListener('input', function (ev) {
        state.listQuery = ev.target.value;
        clearTimeout(searchTimer);
        searchTimer = setTimeout(fetchAndRenderIncidentsList, 250);
      });
      root.querySelector('#obs-list-owner').addEventListener('change', function (ev) {
        state.listOwner = ev.target.value;
        fetchAndRenderIncidentsList();
      });
      root.querySelector('#obs-inc-list-tbody').addEventListener('click', function (ev) {
        var actBtn = ev.target.closest('[data-row-act]');
        if (actBtn) {
          ev.stopPropagation();
          var id = actBtn.getAttribute('data-id');
          var act = actBtn.getAttribute('data-row-act');
          if (act === 'refresh') { fetchAndRenderIncidentsList(); return; }
          var body = { action: act };
          if (act === 'shelve') body.timeout = 3600;
          actBtn.disabled = true;
          apiFetch('/api/incidents/' + encodeURIComponent(id) + '/action', { method: 'POST', body: body })
            .then(function (r) {
              showToast('Incident ' + shortId(id) + ': ' + act + ' (' + r.succeeded + '/' + r.total + ')', 'success');
              fetchAndRenderIncidentsList();
            })
            .catch(function (err) { showToast(err.message, 'error'); actBtn.disabled = false; });
          return;
        }
        var tr = ev.target.closest('tr[data-inc-id]');
        if (tr) navigateTo('/incidents/' + encodeURIComponent(tr.getAttribute('data-inc-id')));
      });
    }
    updateStatusTabActive();
    fetchAndRenderIncidentsList();
  }

  function updateStatusTabActive() {
    var tabs = document.querySelectorAll('#obs-list-status-tabs .obs-status-tab');
    for (var i = 0; i < tabs.length; i++) {
      tabs[i].classList.toggle('active', tabs[i].getAttribute('data-st') === state.listStatus);
    }
  }

  function fetchAndRenderIncidentsList() {
    var qs = 'status=' + encodeURIComponent(state.listStatus) + '&limit=200';
    if (state.listOwner) qs += '&owner=' + encodeURIComponent(state.listOwner);
    if (state.listQuery.trim()) qs += '&q=' + encodeURIComponent(state.listQuery.trim());

    apiFetch('/api/incidents?' + qs)
      .then(function (data) {
        var list = Array.isArray(data.incidents) ? data.incidents : [];
        var owners = Array.isArray(data.owners) ? data.owners : [];
        state.listData = list;
        state.listOwners = owners;
        for (var i = 0; i < list.length; i++) {
          state.incidentsById[list[i].id] = list[i];
          state.incidentsById[shortId(list[i].id)] = list[i];
        }

        var ownerSel = document.getElementById('obs-list-owner');
        if (ownerSel) {
          var optsHtml = '<option value="">All Incident Owners</option>' + owners.map(function (o) {
            return '<option value="' + escapeHtml(o) + '"' + (o === state.listOwner ? ' selected' : '') + '>' + escapeHtml(o) + '</option>';
          }).join('');
          ownerSel.innerHTML = optsHtml;
        }

        var tbody = document.getElementById('obs-inc-list-tbody');
        if (!tbody) return;
        if (!list.length) {
          tbody.innerHTML = '<tr><td colspan="9" class="obs-empty-state">No incidents found for the current filter.</td></tr>';
          return;
        }
        tbody.innerHTML = list.map(function (inc) {
          var sev = (inc.severity || 'indeterminate').toLowerCase();
          var st = (inc.status || 'open').toLowerCase();
          var rowCls = st === 'closed' ? 'obs-row-closed' : (sev === 'critical' ? 'obs-row-critical' : (sev === 'major' ? 'obs-row-major' : ''));
          var tagsHtml = (inc.tags || []).map(function (t) { return '<span class="obs-tag-chip">' + escapeHtml(t) + '</span>'; }).join('');
          var noteHtml = '';
          if (inc.latestNote && inc.latestNote.text) {
            var ago = shortTimeAgo(inc.latestNote.timestamp || inc.latestNote.createdAt);
            noteHtml =
              '<div class="obs-inline-note"><strong>' +
              escapeHtml(inc.latestNote.user || 'operator') +
              ':</strong> ' +
              escapeHtml(inc.latestNote.text) +
              (ago ? ' <span class="obs-note-ago">(' + escapeHtml(ago) + ')</span>' : '') +
              '</div>';
          }
          var ackBtn = st === 'ack'
            ? '<button type="button" class="obs-act-icon-btn" data-row-act="unack" data-id="' + escapeHtml(inc.id) + '" title="Unack">&#x21a9;</button>'
            : '<button type="button" class="obs-act-icon-btn" data-row-act="ack" data-id="' + escapeHtml(inc.id) + '" title="Ack">&#x2713;</button>';
          return (
            '<tr class="' + rowCls + '" data-inc-id="' + escapeHtml(inc.id) + '">' +
            '  <td><span class="obs-status-badge obs-status-' + escapeHtml(st) + '">' + escapeHtml(st) + '</span></td>' +
            '  <td><span class="obs-sev-badge obs-sev-' + escapeHtml(sev) + '">' + escapeHtml(sev) + '</span></td>' +
            '  <td title="' + escapeHtml(formatDateTime(inc.lastReceiveTime)) + '">' + escapeHtml(timeAgo(inc.lastReceiveTime)) + '</td>' +
            '  <td style="font-family:monospace;">' + escapeHtml(formatDuration(inc.createdAt, st === 'closed' ? inc.closedAt : null)) + '</td>' +
            '  <td>' + escapeHtml(formatDateTime(inc.updatedAt)) + '</td>' +
            '  <td class="obs-col-title">' +
            '    <div class="obs-title-top"><span class="obs-short-code">' + escapeHtml(shortId(inc.id)) + '</span><span class="obs-title-text">' + escapeHtml(inc.title) + '</span></div>' +
            (tagsHtml ? '<div class="obs-tags-row"><span class="obs-tags-label">Tags:</span>' + tagsHtml + '</div>' : '') +
            noteHtml +
            '  </td>' +
            '  <td><span class="obs-alerts-count-pill">' + inc.alertCount + ' alert' + (inc.alertCount === 1 ? '' : 's') + '</span></td>' +
            '  <td>' + escapeHtml(inc.assignee || '—') + '</td>' +
            '  <td><div class="obs-row-actions">' +
            '    <button type="button" class="obs-act-icon-btn" data-row-act="refresh" data-id="' + escapeHtml(inc.id) + '" title="Refresh">&#x21bb;</button>' +
            ackBtn +
            '    <button type="button" class="obs-act-icon-btn" data-row-act="shelve" data-id="' + escapeHtml(inc.id) + '" title="Shelve (1h)">&#x1f552;</button>' +
            '    <button type="button" class="obs-act-icon-btn" data-row-act="close" data-id="' + escapeHtml(inc.id) + '" title="Close">&#x2715;</button>' +
            '  </div></td>' +
            '</tr>'
          );
        }).join('');
      })
      .catch(function (err) {
        var tbody = document.getElementById('obs-inc-list-tbody');
        if (tbody) tbody.innerHTML = '<tr><td colspan="9" class="obs-empty-state obs-err-text">Failed to load incidents: ' + escapeHtml(err.message) + '</td></tr>';
      });
  }

  /* ---------- /incidents/<uuid> Detail Page ---------- */

  function renderIncidentDetailLoading(id) {
    var root = ensureIncidentsRoot();
    root.innerHTML = '<div class="obs-page-card"><div class="obs-empty-state">Loading incident ' + escapeHtml(shortId(id)) + '...</div></div>';
  }

  function fetchAndRenderIncidentDetail(id) {
    apiFetch('/api/incidents/' + encodeURIComponent(id))
      .then(function (data) {
        var inc = data.incident;
        state.detailData = inc;
        state.incidentsById[inc.id] = inc;
        state.incidentsById[shortId(inc.id)] = inc;
        renderIncidentDetailPage(inc);
      })
      .catch(function (err) {
        var root = ensureIncidentsRoot();
        root.innerHTML =
          '<div class="obs-page-card">' +
          '  <div class="obs-detail-actionbar"><button type="button" class="obs-btn obs-btn-outline" id="obs-back-btn">&larr; Back to Incidents</button></div>' +
          '  <div class="obs-empty-state obs-err-text">Error loading incident: ' + escapeHtml(err.message) + '</div>' +
          '</div>';
        root.querySelector('#obs-back-btn').addEventListener('click', function () { navigateTo('/incidents'); });
      });
  }

  function filterAlertsByTimeRange(alerts) {
    if (state.detailTimeRange === 'all') return alerts;
    var now = Date.now();
    var cutoffFrom = 0;
    var cutoffTo = Infinity;
    if (state.detailTimeRange === '1h') cutoffFrom = now - 3600 * 1000;
    else if (state.detailTimeRange === '2h') cutoffFrom = now - 7200 * 1000;
    else if (state.detailTimeRange === 'custom') {
      if (state.detailCustomFrom) cutoffFrom = new Date(state.detailCustomFrom).getTime() || 0;
      if (state.detailCustomTo) cutoffTo = new Date(state.detailCustomTo).getTime() || Infinity;
    }
    return alerts.filter(function (a) {
      var ts = new Date(a.lastReceiveTime || a.receiveTime || a.addedAt || 0).getTime();
      if (!ts) return true;
      return ts >= cutoffFrom && ts <= cutoffTo;
    });
  }

  function renderIncidentDetailPage(inc) {
    var root = ensureIncidentsRoot();
    var sev = (inc.severity || 'indeterminate').toLowerCase();
    var st = (inc.status || 'open').toLowerCase();
    var allAlerts = Array.isArray(inc.alerts) ? inc.alerts : [];
    var alerts = filterAlertsByTimeRange(allAlerts);
    var history = Array.isArray(inc.history) ? inc.history.slice().reverse() : [];
    var selectedIds = Object.keys(state.detailSelectedAlertIds).filter(function (k) { return state.detailSelectedAlertIds[k]; });

    var tagsHtml = (inc.tags || []).map(function (t) {
      return '<span class="obs-tag-chip">' + escapeHtml(t) + '<button type="button" data-rm-tag="' + escapeHtml(t) + '" title="Remove tag">&times;</button></span>';
    }).join('');

    var bodyHtml = '';
    if (state.detailTab === 'details') {
      var bulkBarHtml = selectedIds.length
        ? '<div class="obs-linked-bulkbar">' +
          '  <strong>' + selectedIds.length + ' selected</strong>' +
          '  <button type="button" class="obs-btn obs-btn-sm obs-btn-danger" data-la-bulk="unlink">Unlink from Incident</button>' +
          '  <button type="button" class="obs-btn obs-btn-sm obs-btn-ack" data-la-bulk="ack">Ack</button>' +
          '  <button type="button" class="obs-btn obs-btn-sm obs-btn-shelve" data-la-bulk="shelve">Shelve</button>' +
          '  <button type="button" class="obs-btn obs-btn-sm obs-btn-close" data-la-bulk="close">Close</button>' +
          '</div>'
        : '';

      var rowsHtml = alerts.length
        ? alerts.map(function (a) {
            var asev = (a.severity || 'indeterminate').toLowerCase();
            var ast = (a.status || 'open').toLowerCase();
            var checked = state.detailSelectedAlertIds[a.id] ? ' checked' : '';
            var aTags = (a.tags || []).map(function (t) { return '<span class="obs-tag-chip">' + escapeHtml(t) + '</span>'; }).join('');
            return (
              '<tr class="' + (asev === 'critical' ? 'obs-row-critical' : asev === 'major' ? 'obs-row-major' : '') + '">' +
              '  <td><input type="checkbox" class="obs-la-cb" data-aid="' + escapeHtml(a.id) + '"' + checked + ' /></td>' +
              '  <td><span class="obs-sev-badge obs-sev-' + escapeHtml(asev) + '">' + escapeHtml(asev) + '</span></td>' +
              '  <td><span class="obs-status-badge obs-status-' + escapeHtml(ast) + '">' + escapeHtml(ast) + '</span></td>' +
              '  <td>' + escapeHtml(formatDateTime(a.lastReceiveTime || a.receiveTime)) + '</td>' +
              '  <td style="font-family:monospace;">' + escapeHtml(formatDuration(a.receiveTime || a.addedAt, ast === 'closed' ? a.lastReceiveTime : null)) + '</td>' +
              '  <td>' + escapeHtml(String(a.duplicateCount || 0)) + '</td>' +
              '  <td>' + escapeHtml(a.location || a.customer || '—') + '</td>' +
              '  <td>' + (aTags || '—') + '</td>' +
              '  <td>' + escapeHtml((a.service || []).join(', ') || '—') + '</td>' +
              '  <td><a href="/alert/' + encodeURIComponent(a.id) + '" style="color:#1565C0;font-weight:600;text-decoration:none;">' + escapeHtml(a.resource || a.id.slice(0, 8)) + '</a></td>' +
              '  <td>' + escapeHtml(a.event || '—') + '</td>' +
              '  <td class="obs-col-title">' + escapeHtml(a.text || '') + (a.value ? '<div class="obs-muted" style="font-size:11.5px;">' + escapeHtml(a.value) + '</div>' : '') + '</td>' +
              '</tr>'
            );
          }).join('')
        : '<tr><td colspan="12" class="obs-empty-state">No linked alerts in this view. Click <strong>Link Alerts</strong> above to attach alerts.</td></tr>';

      bodyHtml =
        '<div class="obs-detail-header-block">' +
        '  <div class="obs-detail-head-top">' +
        '    <div class="obs-detail-title-line">' +
        '      <span class="obs-detail-inc-icon">' + INCIDENT_ICON_SVG + '</span>' +
        '      <span class="obs-short-code" style="font-size:13px;">' + escapeHtml(shortId(inc.id)) + '</span>' +
        '      <h2>' + escapeHtml(inc.title) + '</h2>' +
        '      <span class="obs-status-badge obs-status-' + escapeHtml(st) + '">' + escapeHtml(st) + '</span>' +
        '      <span class="obs-sev-badge obs-sev-' + escapeHtml(sev) + '">' + escapeHtml(sev) + '</span>' +
        '    </div>' +
        '    <div class="obs-detail-assignee-box">' +
        '      <span class="obs-label-muted">Assignee</span>' +
        '      <span class="obs-assignee-val">' + escapeHtml(inc.assignee || 'Unassigned') + '</span>' +
        '    </div>' +
        '  </div>' +
        '  <div class="obs-detail-meta-grid">' +
        '    <div class="obs-meta-item"><span class="obs-label-muted">Incident UUID</span><span style="font-family:monospace;font-size:12px;">' + escapeHtml(inc.id) + '</span></div>' +
        '    <div class="obs-meta-item"><span class="obs-label-muted">Created At</span><span>' + escapeHtml(formatDateTime(inc.createdAt)) + '</span></div>' +
        '    <div class="obs-meta-item"><span class="obs-label-muted">Updated At</span><span>' + escapeHtml(formatDateTime(inc.updatedAt)) + '</span></div>' +
        '    <div class="obs-meta-item"><span class="obs-label-muted">Last Receive Time</span><span>' + escapeHtml(formatDateTime(inc.lastReceiveTime)) + ' (' + escapeHtml(timeAgo(inc.lastReceiveTime)) + ')</span></div>' +
        '    <div class="obs-meta-item"><span class="obs-label-muted">External ID</span><span>' + escapeHtml(inc.externalId || '—') + '</span></div>' +
        '  </div>' +
        '  <div class="obs-tags-editor-bar">' +
        tagsHtml +
        '    <input type="text" id="obs-detail-tag-input" placeholder="Add tag and press Enter..." />' +
        '  </div>' +
        '</div>' +
        '<div class="obs-linked-section">' +
        '  <div class="obs-linked-header">' +
        '    <h3>Linked Alerts (' + alerts.length + (state.detailTimeRange !== 'all' ? ' of ' + allAlerts.length : '') + ')</h3>' +
        '  </div>' +
        bulkBarHtml +
        '  <div class="obs-table-wrap">' +
        '    <table class="obs-inc-table">' +
        '      <thead><tr>' +
        '        <th><input type="checkbox" id="obs-la-selectall"' + (alerts.length && selectedIds.length === alerts.length ? ' checked' : '') + ' /></th>' +
        '        <th>Severity</th><th>Status</th><th>Receive Time</th><th>Duration</th><th>Dupl.</th>' +
        '        <th>Customer/Location</th><th>Tags</th><th>Service</th><th>Resource</th><th>Event</th><th>Description</th>' +
        '      </tr></thead>' +
        '      <tbody>' + rowsHtml + '</tbody>' +
        '    </table>' +
        '  </div>' +
        '</div>';
    } else {
      bodyHtml =
        '<div class="obs-history-panel">' +
        '  <div class="obs-field-row">' +
        '    <textarea id="obs-hist-note" class="obs-textarea" rows="2" placeholder="Add a note to this incident timeline..."></textarea>' +
        '    <div style="display:flex;justify-content:space-between;align-items:center;margin-top:6px;">' +
        '      <label class="obs-check-label"><input type="checkbox" id="obs-hist-note-prop" checked /><span>Also post note to linked alerts in Alerta</span></label>' +
        '      <button type="button" class="obs-btn obs-btn-blue" data-d-act="submit-note">Add Note</button>' +
        '    </div>' +
        '  </div>' +
        (history.length
          ? history.map(function (h) {
              var act = String(h.action || 'info').toLowerCase();
              return (
                '<div class="obs-history-item obs-h-' + escapeHtml(act) + '">' +
                '  <span class="obs-history-badge">' + escapeHtml(act.replace(/_/g, ' ')) + '</span>' +
                '  <div style="flex:1;">' +
                '    <div class="obs-history-meta"><strong>' + escapeHtml(h.user || 'operator') + '</strong> • ' + escapeHtml(formatDateTime(h.timestamp || h.createdAt)) + ' (' + escapeHtml(timeAgo(h.timestamp || h.createdAt)) + ')</div>' +
                '    <div class="obs-history-text">' + escapeHtml(h.text || '') + '</div>' +
                '  </div>' +
                '</div>'
              );
            }).join('')
          : '<div class="obs-empty-state">No history entries recorded yet.</div>') +
        '</div>';
    }

    root.innerHTML =
      '<div class="obs-page-card">' +
      '  <div class="obs-detail-actionbar">' +
      '    <button type="button" class="obs-btn obs-btn-outline" data-d-act="back">&larr; Back</button>' +
      '    <button type="button" class="obs-btn obs-btn-outline" data-d-act="refresh">&#x21bb; Refresh</button>' +
      '    <button type="button" class="obs-btn obs-btn-ack" data-d-bulk="ack">Ack</button>' +
      '    <button type="button" class="obs-btn obs-btn-outline" data-d-bulk="unack">Unack</button>' +
      '    <button type="button" class="obs-btn obs-btn-shelve" data-d-bulk="shelve">Shelve</button>' +
      '    <button type="button" class="obs-btn obs-btn-close" data-d-bulk="close">Close</button>' +
      '    <button type="button" class="obs-btn obs-btn-danger" data-d-act="delete">Delete</button>' +
      '    <button type="button" class="obs-btn obs-btn-blue" data-d-act="link-alerts">Link Alerts</button>' +
      '    <button type="button" class="obs-btn obs-btn-outline" data-d-act="add-note">Add Note</button>' +
      '    <div class="obs-timerange-group">' +
      '      <button type="button" class="obs-tr-btn' + (state.detailTimeRange === 'all' ? ' active' : '') + '" data-tr="all">ALL</button>' +
      '      <button type="button" class="obs-tr-btn' + (state.detailTimeRange === '1h' ? ' active' : '') + '" data-tr="1h">1H</button>' +
      '      <button type="button" class="obs-tr-btn' + (state.detailTimeRange === '2h' ? ' active' : '') + '" data-tr="2h">2H</button>' +
      '      <button type="button" class="obs-tr-btn' + (state.detailTimeRange === 'custom' ? ' active' : '') + '" data-tr="custom">CUSTOM</button>' +
      '    </div>' +
      '    <div class="obs-spacer"></div>' +
      '    <button type="button" class="obs-btn obs-btn-blue" data-d-act="edit">EDIT</button>' +
      '  </div>' +
      '  <div class="obs-detail-subtabs">' +
      '    <button type="button" class="obs-subtab' + (state.detailTab === 'details' ? ' active' : '') + '" data-subtab="details">DETAILS</button>' +
      '    <button type="button" class="obs-subtab' + (state.detailTab === 'history' ? ' active' : '') + '" data-subtab="history">HISTORY (' + history.length + ')</button>' +
      '  </div>' +
      bodyHtml +
      '</div>';

    wireDetailEvents(root, inc, alerts);
  }

  function wireDetailEvents(root, inc, visibleAlerts) {
    var tagInput = root.querySelector('#obs-detail-tag-input');
    if (tagInput) {
      tagInput.addEventListener('keydown', function (ev) {
        if (ev.key !== 'Enter') return;
        ev.preventDefault();
        var val = tagInput.value.trim();
        if (!val) return;
        var nextTags = (inc.tags || []).slice();
        if (nextTags.indexOf(val) < 0) nextTags.push(val);
        apiFetch('/api/incidents/' + encodeURIComponent(inc.id), { method: 'PATCH', body: { tags: nextTags } })
          .then(function (r) { state.detailData = r.incident; renderIncidentDetailPage(r.incident); })
          .catch(function (err) { showToast(err.message, 'error'); });
      });
    }

    var selAll = root.querySelector('#obs-la-selectall');
    if (selAll) {
      selAll.addEventListener('change', function () {
        visibleAlerts.forEach(function (a) { state.detailSelectedAlertIds[a.id] = selAll.checked; });
        renderIncidentDetailPage(inc);
      });
    }

    root.querySelectorAll('.obs-la-cb').forEach(function (cb) {
      cb.addEventListener('change', function () {
        state.detailSelectedAlertIds[cb.getAttribute('data-aid')] = cb.checked;
        renderIncidentDetailPage(inc);
      });
    });

    root.onclick = function (ev) {
      var rmTag = ev.target.closest('[data-rm-tag]');
      if (rmTag) {
        var tag = rmTag.getAttribute('data-rm-tag');
        var next = (inc.tags || []).filter(function (t) { return t !== tag; });
        apiFetch('/api/incidents/' + encodeURIComponent(inc.id), { method: 'PATCH', body: { tags: next } })
          .then(function (r) { state.detailData = r.incident; renderIncidentDetailPage(r.incident); })
          .catch(function (err) { showToast(err.message, 'error'); });
        return;
      }

      var sub = ev.target.closest('[data-subtab]');
      if (sub) { state.detailTab = sub.getAttribute('data-subtab'); renderIncidentDetailPage(inc); return; }

      var trBtn = ev.target.closest('[data-tr]');
      if (trBtn) {
        var range = trBtn.getAttribute('data-tr');
        if (range === 'custom') {
          var from = window.prompt('From timestamp (YYYY-MM-DDTHH:MM):', state.detailCustomFrom || '');
          if (from === null) return;
          var to = window.prompt('To timestamp (YYYY-MM-DDTHH:MM, optional):', state.detailCustomTo || '');
          state.detailCustomFrom = from.trim();
          state.detailCustomTo = (to || '').trim();
        }
        state.detailTimeRange = range;
        renderIncidentDetailPage(inc);
        return;
      }

      var bulkBtn = ev.target.closest('[data-d-bulk]');
      if (bulkBtn) {
        var act = bulkBtn.getAttribute('data-d-bulk');
        var body = { action: act };
        if (act === 'shelve') body.timeout = 3600;
        bulkBtn.disabled = true;
        apiFetch('/api/incidents/' + encodeURIComponent(inc.id) + '/action', { method: 'POST', body: body })
          .then(function (r) {
            showToast('Applied ' + act + ' to ' + r.succeeded + '/' + r.total + ' alert(s)', 'success');
            fetchAndRenderIncidentDetail(inc.id);
          })
          .catch(function (err) { showToast(err.message, 'error'); bulkBtn.disabled = false; });
        return;
      }

      var laBulk = ev.target.closest('[data-la-bulk]');
      if (laBulk) {
        var lact = laBulk.getAttribute('data-la-bulk');
        var aids = Object.keys(state.detailSelectedAlertIds).filter(function (k) { return state.detailSelectedAlertIds[k]; });
        if (!aids.length) return;
        laBulk.disabled = true;
        if (lact === 'unlink') {
          Promise.all(aids.map(function (aid) {
            return apiFetch('/api/incidents/' + encodeURIComponent(inc.id) + '/alerts/' + encodeURIComponent(aid), { method: 'DELETE' });
          })).then(function () {
            state.detailSelectedAlertIds = Object.create(null);
            showToast('Unlinked ' + aids.length + ' alert(s)', 'success');
            fetchAndRenderIncidentDetail(inc.id);
          }).catch(function (err) { showToast(err.message, 'error'); laBulk.disabled = false; });
        } else {
          Promise.all(aids.map(function (aid) {
            var p = { action: lact, text: 'Incident ' + shortId(inc.id) };
            if (lact === 'shelve') p.timeout = 3600;
            return apiFetch('/api/alert/' + encodeURIComponent(aid) + '/action', { method: 'PUT', body: p });
          })).then(function () {
            state.detailSelectedAlertIds = Object.create(null);
            showToast('Applied ' + lact + ' to ' + aids.length + ' alert(s)', 'success');
            fetchAndRenderIncidentDetail(inc.id);
          }).catch(function (err) { showToast(err.message, 'error'); laBulk.disabled = false; });
        }
        return;
      }

      var actBtn = ev.target.closest('[data-d-act]');
      if (!actBtn) return;
      var a = actBtn.getAttribute('data-d-act');
      if (a === 'back') navigateTo('/incidents');
      else if (a === 'refresh') fetchAndRenderIncidentDetail(inc.id);
      else if (a === 'edit') openEditIncidentModal(inc);
      else if (a === 'add-note') openAddNoteModal(inc);
      else if (a === 'link-alerts') openLinkAlertsModal(inc);
      else if (a === 'delete') {
        if (!window.confirm('Delete incident ' + shortId(inc.id) + ' and unlink all alerts?')) return;
        apiFetch('/api/incidents/' + encodeURIComponent(inc.id), { method: 'DELETE' })
          .then(function () { showToast('Deleted incident ' + shortId(inc.id), 'success'); navigateTo('/incidents'); })
          .catch(function (err) { showToast(err.message, 'error'); });
      } else if (a === 'submit-note') {
        var txt = (root.querySelector('#obs-hist-note').value || '').trim();
        if (!txt) { showToast('Enter a note first.', 'warning'); return; }
        var prop = Boolean(root.querySelector('#obs-hist-note-prop').checked);
        actBtn.disabled = true;
        apiFetch('/api/incidents/' + encodeURIComponent(inc.id) + '/note', { method: 'POST', body: { text: txt, propagateToAlerts: prop } })
          .then(function (r) { state.detailData = r.incident; renderIncidentDetailPage(r.incident); showToast('Note added', 'success'); })
          .catch(function (err) { showToast(err.message, 'error'); actBtn.disabled = false; });
      }
    };
  }

  function openEditIncidentModal(inc) {
    closeModal();
    var overlay = document.createElement('div');
    overlay.id = 'obs-incident-modal';
    overlay.className = 'obs-modal-backdrop';
    overlay.innerHTML =
      '<div class="obs-modal" role="dialog" aria-modal="true">' +
      '  <div class="obs-modal-header"><div class="obs-modal-title-wrap">' + INCIDENT_ICON_SVG + '<h3>Edit Incident ' + escapeHtml(shortId(inc.id)) + '</h3></div><button type="button" class="obs-icon-close" data-x="1">&times;</button></div>' +
      '  <div class="obs-modal-body">' +
      '    <div class="obs-field-row"><label>Title</label><input type="text" id="obs-e-title" class="obs-input" value="' + escapeHtml(inc.title || '') + '" /></div>' +
      '    <div class="obs-field-grid">' +
      '      <div class="obs-field-row"><label>Assignee / Owner</label><input type="text" id="obs-e-owner" class="obs-input" value="' + escapeHtml(inc.assignee || '') + '" /></div>' +
      '      <div class="obs-field-row"><label>External ID</label><input type="text" id="obs-e-extid" class="obs-input" value="' + escapeHtml(inc.externalId || '') + '" /></div>' +
      '    </div>' +
      '    <div class="obs-field-row"><label>Tags (comma-separated)</label><input type="text" id="obs-e-tags" class="obs-input" value="' + escapeHtml((inc.tags || []).join(', ')) + '" /></div>' +
      '    <div id="obs-e-err" class="obs-form-error" hidden></div>' +
      '  </div>' +
      '  <div class="obs-modal-footer"><button type="button" class="obs-btn obs-btn-outline" data-x="1">Cancel</button><button type="button" class="obs-btn obs-btn-blue" id="obs-e-save">Save Changes</button></div>' +
      '</div>';
    document.body.appendChild(overlay);
    overlay.addEventListener('click', function (ev) { if (ev.target === overlay || ev.target.closest('[data-x="1"]')) closeModal(); });
    overlay.querySelector('#obs-e-save').addEventListener('click', function () {
      var body = {
        title: overlay.querySelector('#obs-e-title').value.trim(),
        assignee: overlay.querySelector('#obs-e-owner').value.trim(),
        external_id: overlay.querySelector('#obs-e-extid').value.trim(),
        tags: parseTagsInput(overlay.querySelector('#obs-e-tags').value)
      };
      apiFetch('/api/incidents/' + encodeURIComponent(inc.id), { method: 'PATCH', body: body })
        .then(function (r) { closeModal(); state.detailData = r.incident; renderIncidentDetailPage(r.incident); showToast('Incident updated', 'success'); })
        .catch(function (err) { var ee = overlay.querySelector('#obs-e-err'); ee.hidden = false; ee.textContent = err.message; });
    });
  }

  function openAddNoteModal(inc) {
    closeModal();
    var overlay = document.createElement('div');
    overlay.id = 'obs-incident-modal';
    overlay.className = 'obs-modal-backdrop';
    overlay.innerHTML =
      '<div class="obs-modal" role="dialog" aria-modal="true">' +
      '  <div class="obs-modal-header"><div class="obs-modal-title-wrap">' + INCIDENT_ICON_SVG + '<h3>Add Note — ' + escapeHtml(shortId(inc.id)) + '</h3></div><button type="button" class="obs-icon-close" data-x="1">&times;</button></div>' +
      '  <div class="obs-modal-body">' +
      '    <div class="obs-field-row"><textarea id="obs-n-text" class="obs-textarea" rows="4" placeholder="Enter investigation note..."></textarea></div>' +
      '    <label class="obs-check-label"><input type="checkbox" id="obs-n-prop" checked /><span>Also post note to all linked alerts in Alerta</span></label>' +
      '    <div id="obs-n-err" class="obs-form-error" hidden></div>' +
      '  </div>' +
      '  <div class="obs-modal-footer"><button type="button" class="obs-btn obs-btn-outline" data-x="1">Cancel</button><button type="button" class="obs-btn obs-btn-blue" id="obs-n-save">Save Note</button></div>' +
      '</div>';
    document.body.appendChild(overlay);
    overlay.addEventListener('click', function (ev) { if (ev.target === overlay || ev.target.closest('[data-x="1"]')) closeModal(); });
    overlay.querySelector('#obs-n-save').addEventListener('click', function () {
      var txt = overlay.querySelector('#obs-n-text').value.trim();
      if (!txt) return;
      apiFetch('/api/incidents/' + encodeURIComponent(inc.id) + '/note', { method: 'POST', body: { text: txt, propagateToAlerts: overlay.querySelector('#obs-n-prop').checked } })
        .then(function (r) { closeModal(); state.detailData = r.incident; renderIncidentDetailPage(r.incident); showToast('Note added', 'success'); })
        .catch(function (err) { var ee = overlay.querySelector('#obs-n-err'); ee.hidden = false; ee.textContent = err.message; });
    });
  }

  function openLinkAlertsModal(inc) {
    closeModal();
    var existingSet = Object.create(null);
    (inc.alerts || []).forEach(function (a) { existingSet[a.id] = true; });
    var chosen = Object.create(null);
    var fetched = [];

    var overlay = document.createElement('div');
    overlay.id = 'obs-incident-modal';
    overlay.className = 'obs-modal-backdrop';
    overlay.innerHTML =
      '<div class="obs-modal" role="dialog" aria-modal="true">' +
      '  <div class="obs-modal-header"><div class="obs-modal-title-wrap">' + INCIDENT_ICON_SVG + '<h3>Link Alerts to ' + escapeHtml(shortId(inc.id)) + '</h3></div><button type="button" class="obs-icon-close" data-x="1">&times;</button></div>' +
      '  <div class="obs-modal-body">' +
      '    <div class="obs-field-row"><input type="search" id="obs-la-search" class="obs-input" placeholder="Search open/ack alerts by host, event, or tag..." /></div>' +
      '    <div id="obs-la-list" class="obs-link-alert-list"><div class="obs-empty-state">Loading alerts...</div></div>' +
      '    <div class="obs-checkbox-group"><label class="obs-check-label"><input type="checkbox" id="obs-la-ack" /><span>Ack newly linked alerts</span></label></div>' +
      '    <div id="obs-la-err" class="obs-form-error" hidden></div>' +
      '  </div>' +
      '  <div class="obs-modal-footer"><button type="button" class="obs-btn obs-btn-outline" data-x="1">Cancel</button><button type="button" class="obs-btn obs-btn-blue" id="obs-la-save">Link Selected Alerts</button></div>' +
      '</div>';
    document.body.appendChild(overlay);
    var listEl = overlay.querySelector('#obs-la-list');
    var searchEl = overlay.querySelector('#obs-la-search');

    function draw() {
      var q = searchEl.value.trim().toLowerCase();
      var items = fetched.filter(function (a) {
        if (existingSet[a.id]) return false;
        if (!q) return true;
        return (a.resource + ' ' + a.event + ' ' + a.text + ' ' + (a.tags || []).join(' ')).toLowerCase().indexOf(q) >= 0;
      });
      if (!items.length) { listEl.innerHTML = '<div class="obs-empty-state">No unlinked alerts match.</div>'; return; }
      listEl.innerHTML = items.map(function (a) {
        return (
          '<label class="obs-link-alert-item">' +
          '  <input type="checkbox" data-pick="' + escapeHtml(a.id) + '"' + (chosen[a.id] ? ' checked' : '') + ' />' +
          '  <span class="obs-sev-badge obs-sev-' + escapeHtml((a.severity || '').toLowerCase()) + '">' + escapeHtml(a.severity) + '</span>' +
          '  <strong style="white-space:nowrap;">' + escapeHtml(a.resource) + '</strong>' +
          '  <span class="obs-muted">' + escapeHtml(a.event) + ' — ' + escapeHtml((a.text || '').slice(0, 60)) + '</span>' +
          '</label>'
        );
      }).join('');
    }

    apiFetch('/api/alerts?status=open&status=ack&status=shelved&page-size=100')
      .then(function (data) {
        fetched = (Array.isArray(data.alerts) ? data.alerts : []).filter(function (a) { return !isSuppressedHeartbeatAlert(a); });
        draw();
      })
      .catch(function (err) { listEl.innerHTML = '<div class="obs-empty-state obs-err-text">' + escapeHtml(err.message) + '</div>'; });

    searchEl.addEventListener('input', draw);
    overlay.addEventListener('click', function (ev) { if (ev.target === overlay || ev.target.closest('[data-x="1"]')) closeModal(); });
    listEl.addEventListener('change', function (ev) {
      var aid = ev.target.getAttribute('data-pick');
      if (aid) chosen[aid] = ev.target.checked;
    });
    overlay.querySelector('#obs-la-save').addEventListener('click', function () {
      var selected = fetched.filter(function (a) { return chosen[a.id]; }).map(normalizeAlertRef);
      if (!selected.length) return;
      apiFetch('/api/incidents/' + encodeURIComponent(inc.id) + '/alerts', { method: 'POST', body: { alerts: selected, ackAll: overlay.querySelector('#obs-la-ack').checked } })
        .then(function (r) { closeModal(); state.detailData = r.incident; renderIncidentDetailPage(r.incident); showToast('Linked ' + r.linked + ' alert(s)', 'success'); })
        .catch(function (err) { var ee = overlay.querySelector('#obs-la-err'); ee.hidden = false; ee.textContent = err.message; });
    });
  }

  /* ---------- Global Event Delegation ---------- */

  document.addEventListener('click', function (event) {
    var t = event.target;
    if (!t || !t.closest) return;

    // Clicking any native sidebar link (Alerts, Heartbeats, etc.) cleanly exits /incidents view
    var navTile = t.closest('.v-navigation-drawer .v-list__tile');
    if (navTile && !navTile.closest('.obs-nav-incidents-item') && parseIncidentsRoute().view !== 'native') {
      window._obsLockedIncidentPath = '';
      unmountIncidentsRoot();
    }

    var openInc = t.closest('[data-open-inc]');
    if (openInc) {
      event.preventDefault();
      event.stopPropagation();
      navigateTo('/incidents/' + encodeURIComponent(openInc.getAttribute('data-open-inc')));
      return;
    }

    var filterInc = t.closest('[data-filter-inc]');
    if (filterInc) {
      event.preventDefault();
      event.stopPropagation();
      navigateToNative('/alerts', { q: 'attributes.incident:"' + filterInc.getAttribute('data-filter-inc') + '"' });
      return;
    }

    var badge = t.closest('.obs-incident-badge');
    if (badge) {
      event.preventDefault();
      event.stopPropagation();
      var iid = badge.getAttribute('data-incident-id');
      if (event.shiftKey || event.ctrlKey || event.metaKey) navigateToNative('/alerts', { q: 'attributes.incident:"' + iid + '"' });
      else navigateTo('/incidents/' + encodeURIComponent(iid));
      return;
    }

    var mini = t.closest('.obs-incident-add-mini');
    if (mini) {
      event.preventDefault();
      event.stopPropagation();
      var maid = mini.getAttribute('data-alert-id');
      openIncidentModal([state.alertsById[maid] || { id: maid }]);
      return;
    }

    var rowBtn = t.closest('.obs-row-incident-btn');
    if (rowBtn) {
      event.preventDefault();
      event.stopPropagation();
      var raid = rowBtn.getAttribute('data-alert-id');
      var ra = state.alertsById[raid] || { id: raid };
      if (ra.attributes && ra.attributes.incident) navigateTo('/incidents/' + encodeURIComponent(ra.attributes.incident));
      else openIncidentModal([ra]);
      return;
    }

    if (t.closest('.obs-bulk-incident-btn') || t.closest('.obs-floating-add-btn')) {
      event.preventDefault();
      event.stopPropagation();
      openIncidentModal(getSelectedAlerts());
      return;
    }

    if (t.closest('.obs-floating-clear-btn')) {
      event.preventDefault();
      clearAlertaSelection();
      updateBulkToolbar();
      return;
    }

    var detailBtn = t.closest('.obs-detail-incident-btn');
    if (detailBtn) {
      event.preventDefault();
      event.stopPropagation();
      var daid = detailBtn.getAttribute('data-alert-id');
      var da = state.alertsById[daid] || { id: daid };
      if (da.attributes && da.attributes.incident) navigateTo('/incidents/' + encodeURIComponent(da.attributes.incident));
      else openIncidentModal([da]);
      return;
    }

    var pill = t.closest('.alert-table tbody td span.label');
    if (pill) {
      var cell = pill.closest('td');
      var table = pill.closest('table');
      if (cell && table && cell.cellIndex === findColumnIndex(table, 'tags')) {
        var tagText = (pill.textContent || '').trim();
        if (tagText) {
          event.preventDefault();
          event.stopPropagation();
          navigateToNative('/alerts', { q: 'tags:"' + tagText + '"' });
          return;
        }
      }
    }

    var header = t.closest('.alert-table thead th');
    if (header && !header.classList.contains('obs-incident-th')) userChoseSort = true;
  }, true);

  document.addEventListener('keydown', function (ev) {
    if (ev.key === 'Escape' && document.getElementById('obs-incident-modal')) closeModal();
  });

  document.addEventListener('change', function (ev) {
    if (ev.target && ev.target.type === 'checkbox' && parseIncidentsRoute().view === 'native') {
      setTimeout(updateBulkToolbar, 20);
    }
  }, true);

  function enhance() {
    state.rafPending = false;
    injectSidebarLink();
    if (parseIncidentsRoute().view !== 'native') return;
    markClickableTags();
    hideHeartbeatOkRows();
    enforceChronologicalDefaultSort();
    injectIncidentColumn();
    updateBulkToolbar();
    injectSingleAlertDetailUI();
    refreshIncidentSummaries(false);
  }

  function scheduleEnhance() {
    if (state.rafPending) return;
    state.rafPending = true;
    var raf = window.requestAnimationFrame || function (cb) { return setTimeout(cb, 16); };
    raf(enhance);
  }

  function isOwnMutation(muts) {
    for (var i = 0; i < muts.length; i++) {
      var el = muts[i].target;
      if (!el || !el.closest) return false;
      if (!el.closest('#obs-incidents-root') && !el.closest('#obs-incident-modal') && !el.closest('#obs-incident-toast') && !el.closest('#obs-incident-floating-bar')) {
        return false;
      }
    }
    return true;
  }

  patchHistoryForSPA();

  var observer = new MutationObserver(function (muts) {
    if (isOwnMutation(muts)) return;
    scheduleEnhance();
  });

  function boot() {
    syncRouteView();
    enhance();
    if (document.body) observer.observe(document.body, { childList: true, subtree: true });
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot);
  else boot();
})();
