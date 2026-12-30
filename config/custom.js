/* Observium Alerta UI Extensions:
 * 1. Click-to-filter Observium location tag pills
 * 2. Suppress residual HeartbeatOK rows from /alerts (leaving /heartbeats untouched)
 * 3. Enforce chronological default sort (lastReceiveTime desc) without blocking manual sort
 * 4. Full Incident Grouping UI (column + badge, bulk toolbar button, row/detail actions,
 *    Create/Attach modal, Incident Detail Drawer with filter, unlink, notes & bulk actions)
 */
(function () {
  var INCIDENT_ICON_SVG =
    '<svg class="obs-incident-svg" viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
    '<path d="M16 4h2a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2v-2"/>' +
    '<rect x="4" y="2" width="12" height="16" rx="2" fill="currentColor" fill-opacity="0.12"/>' +
    '<line x1="7.5" y1="7" x2="12.5" y2="7"/>' +
    '<line x1="7.5" y1="10.5" x2="12.5" y2="10.5"/>' +
    '<circle cx="10" cy="14" r="0.9" fill="currentColor" stroke="none"/>' +
    '</svg>';

  var state = {
    authHeader: '',
    alertsById: Object.create(null),
    alertsList: [],
    incidentsById: Object.create(null),
    lastIncidentsFetch: 0,
    incidentsFetchInFlight: false,
    openModalAlerts: null,
    openDrawerIncidentId: null,
    rafPending: false
  };

  function escapeHtml(raw) {
    return String(raw == null ? '' : raw)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function randomIncidentId() {
    var bytes = new Uint8Array(4);
    if (window.crypto && window.crypto.getRandomValues) {
      window.crypto.getRandomValues(bytes);
    } else {
      for (var i = 0; i < 4; i++) bytes[i] = Math.floor(Math.random() * 256);
    }
    var hex = '';
    for (var j = 0; j < bytes.length; j++) {
      hex += ('0' + bytes[j].toString(16)).slice(-2);
    }
    return hex;
  }

  function formatTimestamp(iso) {
    if (!iso) return '';
    try {
      var d = new Date(iso);
      if (isNaN(d.getTime())) return String(iso);
      return d.toLocaleString(undefined, {
        month: 'short',
        day: '2-digit',
        hour: '2-digit',
        minute: '2-digit'
      });
    } catch (_e) {
      return String(iso);
    }
  }

  function timeAgo(iso) {
    if (!iso) return '';
    var d = new Date(iso);
    if (isNaN(d.getTime())) return '';
    var diffSec = Math.max(0, Math.floor((Date.now() - d.getTime()) / 1000));
    if (diffSec < 60) return diffSec + 's ago';
    if (diffSec < 3600) return Math.floor(diffSec / 60) + 'm ago';
    if (diffSec < 86400) return Math.floor(diffSec / 3600) + 'h ago';
    return Math.floor(diffSec / 86400) + 'd ago';
  }

  function getVueRoot() {
    var appEl = document.getElementById('app');
    return appEl && appEl.__vue__ ? appEl.__vue__ : null;
  }

  function getVueStore() {
    var vue = getVueRoot();
    return vue && vue.$store ? vue.$store : null;
  }

  function resolveAuthHeader() {
    if (state.authHeader) return state.authHeader;
    var store = getVueStore();
    if (store && store.state && store.state.auth) {
      var tok = store.state.auth.token;
      if (tok) {
        return tok.indexOf(' ') >= 0 ? tok : 'Bearer ' + tok;
      }
    }
    try {
      var keys = Object.keys(window.localStorage || {});
      for (var i = 0; i < keys.length; i++) {
        var k = keys[i];
        if (!/token|auth|jwt/i.test(k)) continue;
        var v = window.localStorage.getItem(k);
        if (v && v.length > 20 && v.split('.').length === 3) {
          return 'Bearer ' + v.replace(/^"|"$/g, '');
        }
      }
    } catch (_e) {
      /* ignore storage errors */
    }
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
          var json = JSON.parse(atob(parts[1].replace(/-/g, '+').replace(/_/g, '/')));
          return json.email || json.preferred_username || json.name || '';
        }
      } catch (_e) {
        /* ignore decode errors */
      }
    }
    return '';
  }

  function apiFetch(path, options) {
    var opts = options ? Object.assign({}, options) : {};
    var headers = Object.assign({ Accept: 'application/json' }, opts.headers || {});
    var auth = resolveAuthHeader();
    if (auth && !headers.Authorization) {
      headers.Authorization = auth;
    }
    if (opts.body && typeof opts.body === 'object' && !(opts.body instanceof FormData)) {
      headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(opts.body);
    }
    opts.headers = headers;
    return origFetch(path, opts).then(function (resp) {
      return resp
        .json()
        .catch(function () {
          return {};
        })
        .then(function (data) {
          if (!resp.ok) {
            var errMsg = (data && (data.detail || data.message || data.error)) || 'HTTP ' + resp.status;
            var err = new Error(errMsg);
            err.status = resp.status;
            err.data = data;
            throw err;
          }
          return data;
        });
    });
  }

  function findColumnIndex(table, name) {
    var target = (name || '').toLowerCase();
    var headers = table.querySelectorAll('thead th');
    for (var i = 0; i < headers.length; i++) {
      var label = (headers[i].textContent || '').trim().toLowerCase();
      if (label === target || label.indexOf(target) === 0) {
        return i;
      }
    }
    return -1;
  }

  function findTagsColumnIndex(table) {
    return findColumnIndex(table, 'tags');
  }

  function isHeartbeatsView() {
    var path = (window.location.pathname || '').toLowerCase();
    var hash = (window.location.hash || '').toLowerCase();
    return path.indexOf('/heartbeats') === 0 || hash.indexOf('#/heartbeats') === 0;
  }

  function isAlertsView() {
    var path = (window.location.pathname || '').toLowerCase();
    var hash = (window.location.hash || '').toLowerCase();
    return (
      path === '/' ||
      path.indexOf('/alerts') === 0 ||
      hash === '' ||
      hash === '#/' ||
      hash.indexOf('#/alerts') === 0
    );
  }

  function getDetailAlertId() {
    var path = window.location.pathname || '';
    var m = path.match(/^\/alert\/([^/?#]+)/i);
    if (m) return decodeURIComponent(m[1]);
    var hash = window.location.hash || '';
    var hm = hash.match(/^#\/alert\/([^/?#]+)/i);
    if (hm) return decodeURIComponent(hm[1]);
    return null;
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
    var filtered = payload.alerts.filter(function (a) {
      return !isSuppressedHeartbeatAlert(a);
    });
    if (filtered.length !== before) {
      var removed = before - filtered.length;
      payload.alerts = filtered;
      if (typeof payload.total === 'number') {
        payload.total = Math.max(0, payload.total - removed);
      }
    }
    return payload;
  }

  function cacheAlertsList(alerts) {
    if (!Array.isArray(alerts)) return;
    state.alertsList = alerts.slice();
    for (var i = 0; i < alerts.length; i++) {
      var a = alerts[i];
      if (a && a.id) {
        state.alertsById[String(a.id)] = a;
      }
    }
  }

  function isAlertsListApiUrl(url) {
    if (!url) return false;
    var s = String(url);
    return /\/api\/alerts(?:\?|$)/i.test(s) && !/\/api\/heartbeats/i.test(s);
  }

  function isSingleAlertApiUrl(url) {
    if (!url) return false;
    var s = String(url);
    return /\/api\/alert\/[^/?#]+(?:\?|$)/i.test(s);
  }

  /* Intercept XMLHttpRequest (used by Axios in Alerta Web UI) */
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
      if (name && String(name).toLowerCase() === 'authorization' && value) {
        state.authHeader = String(value);
      }
      return origSetHeader.apply(this, arguments);
    };

    XMLHttpRequest.prototype.send = function () {
      var xhr = this;
      if (xhr._obsMethod === 'GET' && isAlertsListApiUrl(xhr._obsUrl)) {
        xhr.addEventListener('readystatechange', function () {
          if (xhr.readyState !== 4 || xhr.status !== 200 || xhr._obsFiltered) return;
          xhr._obsFiltered = true;
          try {
            var text = typeof xhr.responseText === 'string' ? xhr.responseText : '';
            if (!text) return;
            var parsed = JSON.parse(text);
            var before = Array.isArray(parsed.alerts) ? parsed.alerts.length : 0;
            filterAlertsPayload(parsed);
            if (Array.isArray(parsed.alerts)) {
              cacheAlertsList(parsed.alerts);
              scheduleEnhanceUI();
            }
            if (Array.isArray(parsed.alerts) && parsed.alerts.length !== before) {
              var newText = JSON.stringify(parsed);
              Object.defineProperty(xhr, 'responseText', {
                configurable: true,
                get: function () {
                  return newText;
                }
              });
              Object.defineProperty(xhr, 'response', {
                configurable: true,
                get: function () {
                  return xhr.responseType === 'json' ? parsed : newText;
                }
              });
            }
          } catch (_err) {
            /* Never break alert loading on unexpected payloads */
          }
        });
      } else if (xhr._obsMethod === 'GET' && isSingleAlertApiUrl(xhr._obsUrl)) {
        xhr.addEventListener('readystatechange', function () {
          if (xhr.readyState !== 4 || xhr.status !== 200) return;
          try {
            var data = JSON.parse(xhr.responseText || '{}');
            if (data && data.alert && data.alert.id) {
              state.alertsById[String(data.alert.id)] = data.alert;
              scheduleEnhanceUI();
            }
          } catch (_err) {
            /* ignore */
          }
        });
      }
      return origSend.apply(this, arguments);
    };
  }

  /* Intercept window.fetch cleanly */
  var origFetch =
    typeof window.fetch === 'function'
      ? window.fetch.bind(window)
      : function () {
          return Promise.reject(new Error('fetch unavailable'));
        };

  if (typeof window.fetch === 'function') {
    window.fetch = function (input, init) {
      var url = typeof input === 'string' ? input : (input && input.url) || '';
      var method = ((init && init.method) || (input && input.method) || 'GET').toUpperCase();
      try {
        var hdrs = (init && init.headers) || (input && input.headers);
        if (hdrs) {
          var authVal =
            typeof hdrs.get === 'function'
              ? hdrs.get('Authorization') || hdrs.get('authorization')
              : hdrs.Authorization || hdrs.authorization;
          if (authVal) state.authHeader = String(authVal);
        }
      } catch (_e) {
        /* ignore */
      }

      if (method !== 'GET' || (!isAlertsListApiUrl(url) && !isSingleAlertApiUrl(url))) {
        return origFetch(input, init);
      }
      return origFetch(input, init).then(function (resp) {
        if (!resp || !resp.ok) return resp;
        return resp
          .clone()
          .json()
          .then(function (data) {
            if (isSingleAlertApiUrl(url)) {
              if (data && data.alert && data.alert.id) {
                state.alertsById[String(data.alert.id)] = data.alert;
                scheduleEnhanceUI();
              }
              return resp;
            }
            var before = Array.isArray(data.alerts) ? data.alerts.length : 0;
            filterAlertsPayload(data);
            if (Array.isArray(data.alerts)) {
              cacheAlertsList(data.alerts);
              scheduleEnhanceUI();
            }
            if (!Array.isArray(data.alerts) || data.alerts.length === before) {
              return resp;
            }
            return new Response(JSON.stringify(data), {
              status: resp.status,
              statusText: resp.statusText,
              headers: resp.headers
            });
          })
          .catch(function () {
            return resp;
          });
      });
    };
  }

  function refreshIncidentSummaries(force) {
    if (!resolveAuthHeader()) return;
    var now = Date.now();
    if (!force && (state.incidentsFetchInFlight || now - state.lastIncidentsFetch < 20000)) {
      return;
    }
    state.incidentsFetchInFlight = true;
    state.lastIncidentsFetch = now;
    apiFetch('/api/incidents?status=all&limit=200')
      .then(function (data) {
        var list = Array.isArray(data.incidents) ? data.incidents : [];
        var map = Object.create(null);
        for (var i = 0; i < list.length; i++) {
          map[list[i].id] = list[i];
        }
        state.incidentsById = map;
        scheduleEnhanceUI();
      })
      .catch(function () {
        /* Silently skip if unauthenticated or backend unavailable */
      })
      .finally(function () {
        state.incidentsFetchInFlight = false;
      });
  }

  function refreshAlertaTable() {
    var store = getVueStore();
    if (store && typeof store.dispatch === 'function' && store._actions && store._actions['alerts/getAlerts']) {
      store.dispatch('alerts/getAlerts');
    }
  }

  function clearAlertaSelection() {
    var store = getVueStore();
    if (!store) return;
    try {
      if (store._actions && store._actions['alerts/updateSelected']) {
        store.dispatch('alerts/updateSelected', []);
      } else if (store._mutations && store._mutations['alerts/SET_SELECTED']) {
        store.commit('alerts/SET_SELECTED', []);
      } else if (store.state && store.state.alerts && Array.isArray(store.state.alerts.selected)) {
        store.state.alerts.selected.splice(0, store.state.alerts.selected.length);
      }
    } catch (_e) {
      /* ignore */
    }
  }

  function hideHeartbeatOkRows() {
    if (isHeartbeatsView()) return;
    var tables = document.querySelectorAll('.alert-table table');
    for (var t = 0; t < tables.length; t++) {
      var eventIdx = findColumnIndex(tables[t], 'event');
      if (eventIdx < 0) continue;
      var resourceIdx = findColumnIndex(tables[t], 'resource');
      var serviceIdx = findColumnIndex(tables[t], 'service');
      var rows = tables[t].querySelectorAll('tbody tr');
      for (var r = 0; r < rows.length; r++) {
        var row = rows[r];
        var cells = row.cells;
        if (!cells || !cells[eventIdx]) continue;
        var evText = (cells[eventIdx].textContent || '').trim();
        var resText = resourceIdx >= 0 && cells[resourceIdx] ? (cells[resourceIdx].textContent || '').trim() : '';
        var svcText = serviceIdx >= 0 && cells[serviceIdx] ? (cells[serviceIdx].textContent || '').trim() : '';
        var hide =
          evText === 'HeartbeatOK' ||
          (resText === 'obs-alerta-bridge' && svcText === 'Alerta' && evText !== 'HeartbeatFail');
        if (hide) {
          row.classList.add('obs-hidden-heartbeat-ok');
        } else if (row.classList.contains('obs-hidden-heartbeat-ok')) {
          row.classList.remove('obs-hidden-heartbeat-ok');
        }
      }
    }
  }

  function applyQueryFilter(q) {
    var vue = getVueRoot();
    if (vue && vue.$router) {
      vue.$router.push({ path: '/alerts', query: { q: q } });
      return;
    }
    window.location.href = '/alerts?q=' + encodeURIComponent(q);
  }

  function applyTagFilter(tag) {
    applyQueryFilter('tags:"' + tag + '"');
  }

  function filterByIncident(incidentId) {
    if (!incidentId) return;
    applyQueryFilter('attributes.incident:"' + incidentId + '"');
  }

  /* Mark Tags column pills as clickable on hover */
  function markClickableTags() {
    var tables = document.querySelectorAll('.alert-table table');
    for (var t = 0; t < tables.length; t++) {
      var idx = findTagsColumnIndex(tables[t]);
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

  /* Enforce chronological default sort (lastReceiveTime descending) on /alerts without blocking manual sorting */
  var userChoseSort = false;
  var defaultSortApplied = false;

  function hasExplicitSortInUrl() {
    var full = (window.location.search || '') + '&' + (window.location.hash || '');
    if (/(?:^|[?&#;])sb:default(?:$|[&#;])/i.test(full)) {
      return false;
    }
    return /(?:^|[?&#;])(?:sb:[^&#;]+|sort-by=[^&#;]+|sortby=[^&#;]+)/i.test(full);
  }

  function enforceChronologicalDefaultSort() {
    if (userChoseSort || defaultSortApplied || !isAlertsView() || hasExplicitSortInUrl()) {
      return;
    }

    var hash = window.location.hash || '';
    if (/(?:^|[?&#;])sb:default(?:$|[&#;])/i.test(hash)) {
      var updatedHash = hash.replace(/([?&#;]|^)sb:default(?=$|[&#;])/i, '$1sb:lastReceiveTime');
      if (updatedHash !== hash && window.history && window.history.replaceState) {
        window.history.replaceState(null, '', window.location.pathname + window.location.search + updatedHash);
      }
    }

    var store = getVueStore();
    if (!store || !store.state || !store.state.alerts) return;
    var pagination = store.state.alerts.pagination;
    if (!pagination) return;

    if (pagination.sortBy === 'lastReceiveTime' && pagination.descending === true) {
      defaultSortApplied = true;
      return;
    }

    var nextPagination = Object.assign({}, pagination, {
      sortBy: 'lastReceiveTime',
      descending: true
    });

    if (typeof store.dispatch === 'function' && store._actions && store._actions['alerts/setPagination']) {
      store.dispatch('alerts/setPagination', nextPagination);
      if (store._actions['alerts/getAlerts']) {
        store.dispatch('alerts/getAlerts');
      }
      defaultSortApplied = true;
    } else if (typeof store.commit === 'function' && store._mutations && store._mutations['alerts/SET_PAGINATION']) {
      store.commit('alerts/SET_PAGINATION', nextPagination);
      if (typeof store.dispatch === 'function' && store._actions && store._actions['alerts/getAlerts']) {
        store.dispatch('alerts/getAlerts');
      }
      defaultSortApplied = true;
    }
  }

  /* =========================================================================
   * INCIDENT GROUPING UI
   * ========================================================================= */

  function getActiveAlertsList() {
    var store = getVueStore();
    if (store && store.state && store.state.alerts && Array.isArray(store.state.alerts.alerts)) {
      var list = store.state.alerts.alerts.filter(function (a) {
        return a && !isSuppressedHeartbeatAlert(a);
      });
      if (list.length > 0) {
        cacheAlertsList(list);
        return list;
      }
    }
    return state.alertsList;
  }

  function findAlertForRow(row, dataRowIndex, activeAlerts) {
    if (!row) return null;
    // 1. Existing dataset ID if already resolved cleanly
    if (row.dataset && row.dataset.obsAlertId && state.alertsById[row.dataset.obsAlertId]) {
      return state.alertsById[row.dataset.obsAlertId];
    }
    // 2. Vue 2 component instance attached to row or children
    var candidates = [row, row.firstElementChild, row.querySelector && row.querySelector('.v-input--selection-controls')];
    for (var i = 0; i < candidates.length; i++) {
      var el = candidates[i];
      var v = el && el.__vue__;
      var depth = 0;
      while (v && depth < 4) {
        if (v.item && v.item.id) return v.item;
        if (v.alert && v.alert.id) return v.alert;
        if (v.$props && v.$props.item && v.$props.item.id) return v.$props.item;
        if (v.$attrs && v.$attrs['data-id'] && state.alertsById[v.$attrs['data-id']]) {
          return state.alertsById[v.$attrs['data-id']];
        }
        v = v.$parent;
        depth++;
      }
    }
    // 3. Fallback: match by index against Alerta's live alerts list
    if (activeAlerts && activeAlerts[dataRowIndex]) {
      return activeAlerts[dataRowIndex];
    }
    return null;
  }

  function getSelectedAlerts() {
    var found = [];
    var seen = Object.create(null);
    var activeAlerts = getActiveAlertsList();

    function pushAlert(objOrId) {
      if (!objOrId) return;
      var id = typeof objOrId === 'string' ? objOrId : objOrId.id;
      if (!id || seen[id]) return;
      seen[id] = true;
      var full = typeof objOrId === 'object' ? objOrId : state.alertsById[id] || { id: id };
      if (!full.resource && state.alertsById[id]) full = state.alertsById[id];
      found.push(full);
    }

    var store = getVueStore();
    if (store && store.state && store.state.alerts && Array.isArray(store.state.alerts.selected)) {
      var sel = store.state.alerts.selected;
      for (var i = 0; i < sel.length; i++) {
        pushAlert(sel[i]);
      }
    }

    if (found.length === 0) {
      var tables = document.querySelectorAll('.alert-table table');
      for (var t = 0; t < tables.length; t++) {
        var rows = tables[t].querySelectorAll('tbody tr');
        var dataIdx = 0;
        for (var r = 0; r < rows.length; r++) {
          var row = rows[r];
          if (
            row.classList.contains('v-datatable__progress') ||
            row.classList.contains('v-datatable__expand-row') ||
            row.querySelector('td[colspan]')
          ) {
            continue;
          }
          var cb = row.querySelector('td:first-child input[type="checkbox"]');
          if (cb && cb.checked) {
            var alertObj = findAlertForRow(row, dataIdx, activeAlerts);
            if (alertObj) pushAlert(alertObj);
          }
          dataIdx++;
        }
      }
    }
    return found;
  }

  function normalizeAlertRef(a) {
    return {
      id: String(a.id || ''),
      resource: String(a.resource || ''),
      event: String(a.event || ''),
      environment: String(a.environment || ''),
      severity: String(a.severity || ''),
      status: String(a.status || ''),
      text: String(a.text || ''),
      value: String(a.value || '')
    };
  }

  function bumpColspan(cell) {
    if (!cell || cell.getAttribute('data-obs-colspan-bumped') === '1') return;
    var raw = parseInt(cell.getAttribute('colspan'), 10);
    if (!isNaN(raw) && raw > 1) {
      cell.setAttribute('colspan', String(raw + 1));
      cell.setAttribute('data-obs-colspan-bumped', '1');
    }
  }

  function injectIncidentColumn() {
    if (isHeartbeatsView()) return;
    var tables = document.querySelectorAll('.alert-table table');
    var activeAlerts = getActiveAlertsList();

    for (var t = 0; t < tables.length; t++) {
      var table = tables[t];
      var sevIdx = findColumnIndex(table, 'severity');
      if (sevIdx < 0) continue;

      // 1. Insert Incident header right after checkbox column (col 0)
      var theadRows = table.querySelectorAll('thead tr');
      for (var hr = 0; hr < theadRows.length; hr++) {
        var hrow = theadRows[hr];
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
            th.setAttribute('title', 'Linked Incident ID');
            if (firstTh.nextSibling) {
              hrow.insertBefore(th, firstTh.nextSibling);
            } else {
              hrow.appendChild(th);
            }
          }
        }
      }

      // 2. Insert / update Incident cell in every data row right after checkbox cell (td[0])
      var bodyRows = table.querySelectorAll('tbody tr');
      var dataIdx = 0;
      for (var r = 0; r < bodyRows.length; r++) {
        var row = bodyRows[r];
        if (
          row.classList.contains('v-datatable__progress') ||
          row.classList.contains('v-datatable__expand-row')
        ) {
          bumpColspan(row.querySelector('td[colspan]'));
          continue;
        }
        var colspanTd = row.querySelector('td[colspan]');
        if (colspanTd && row.cells.length === 1) {
          bumpColspan(colspanTd);
          continue;
        }
        if (!row.cells || row.cells.length < 2) continue;

        var alertObj = findAlertForRow(row, dataIdx, activeAlerts);
        dataIdx++;

        var alertId = alertObj && alertObj.id ? String(alertObj.id) : '';
        if (alertId) row.dataset.obsAlertId = alertId;

        var incTd = row.querySelector('td.obs-incident-td');
        if (!incTd) {
          incTd = document.createElement('td');
          incTd.className = 'obs-incident-td text-xs-center';
          var firstTd = row.cells[0];
          if (firstTd && firstTd.nextSibling) {
            row.insertBefore(incTd, firstTd.nextSibling);
          } else {
            row.appendChild(incTd);
          }
        }

        var attrs = (alertObj && alertObj.attributes) || {};
        var incidentId = attrs.incident ? String(attrs.incident).trim() : '';
        var summary = incidentId ? state.incidentsById[incidentId] : null;
        var incTitle = (summary && summary.title) || attrs.incidentTitle || '';
        var incCount = summary && typeof summary.alertCount === 'number' ? summary.alertCount : '';
        var sig = alertId + '|' + incidentId + '|' + incTitle + '|' + incCount;

        if (incTd.getAttribute('data-obs-inc-sig') !== sig) {
          incTd.setAttribute('data-obs-inc-sig', sig);
          incTd.setAttribute('data-alert-id', alertId);
          if (incidentId) {
            var tipParts = ['Incident ' + incidentId];
            if (incTitle) tipParts.push(incTitle);
            if (incCount) tipParts.push(incCount + ' alert' + (incCount === 1 ? '' : 's'));
            tipParts.push('Click to view details (Shift+Click to filter table)');
            incTd.innerHTML =
              '<button type="button" class="obs-incident-badge" data-incident-id="' +
              escapeHtml(incidentId) +
              '" title="' +
              escapeHtml(tipParts.join(' • ')) +
              '">' +
              INCIDENT_ICON_SVG +
              '<span class="obs-incident-id">' +
              escapeHtml(incidentId.slice(0, 8)) +
              '</span></button>';
          } else if (alertId) {
            incTd.innerHTML =
              '<button type="button" class="obs-incident-add-mini" data-alert-id="' +
              escapeHtml(alertId) +
              '" title="Add to Incident">' +
              INCIDENT_ICON_SVG +
              '</button>';
          } else {
            incTd.innerHTML = '';
          }
        }

        // 3. Inject row-hover quick action button inside div.action-buttons
        var actionBox = row.querySelector('div.action-buttons');
        if (actionBox && alertId && !actionBox.querySelector('.obs-row-incident-btn')) {
          var rowBtn = document.createElement('button');
          rowBtn.type = 'button';
          rowBtn.className = 'v-btn v-btn--flat v-btn--icon theme--light obs-row-incident-btn';
          rowBtn.setAttribute('data-alert-id', alertId);
          rowBtn.setAttribute('title', incidentId ? 'Manage Incident ' + incidentId : 'Add to Incident');
          rowBtn.setAttribute('aria-label', 'Add to Incident');
          rowBtn.innerHTML = '<div class="v-btn__content">' + INCIDENT_ICON_SVG + '</div>';
          actionBox.insertBefore(rowBtn, actionBox.firstChild);
        }
      }
    }
  }

  /* Detect Alerta's native bulk-action toolbar container when 1+ rows are checked */
  function findNativeBulkToolbar() {
    var table = document.querySelector('.alert-table table');
    if (!table) return null;
    var root = table.closest('.alert-table') || document.body;
    var buttons = document.querySelectorAll('button');
    var bestContainer = null;
    var bestScore = 0;

    for (var i = 0; i < buttons.length; i++) {
      var btn = buttons[i];
      if (btn.closest('table') || btn.closest('#obs-incident-modal') || btn.closest('#obs-incident-drawer')) {
        continue;
      }
      if (btn.closest('#obs-incident-floating-bar')) continue;
      // Only consider buttons near the alerts table (above it in the document)
      if (table.compareDocumentPosition(btn) & Node.DOCUMENT_POSITION_FOLLOWING) {
        continue;
      }
      var parent = btn.parentElement;
      if (!parent || parent === document.body) continue;
      var text = (parent.textContent || '').toLowerCase();
      var titleStr = '';
      var siblingBtns = parent.querySelectorAll('button');
      if (siblingBtns.length < 2 || siblingBtns.length > 10) continue;
      for (var s = 0; s < siblingBtns.length; s++) {
        titleStr +=
          ' ' +
          (siblingBtns[s].getAttribute('title') || '') +
          ' ' +
          (siblingBtns[s].getAttribute('aria-label') || '');
      }
      var combined = (text + ' ' + titleStr).toLowerCase();
      var score = 0;
      if (/watch|visibility|remove_red_eye/.test(combined)) score++;
      if (/\back\b|check|done/.test(combined)) score++;
      if (/shelve|schedule|access_time|pause|restore/.test(combined)) score++;
      if (/close|highlight_off|cancel|clear/.test(combined)) score++;
      if (score >= 3 && score > bestScore && (root.contains(parent) || parent.compareDocumentPosition(table) & Node.DOCUMENT_POSITION_FOLLOWING)) {
        bestScore = score;
        bestContainer = parent;
      }
    }
    return bestContainer;
  }

  function updateBulkToolbar() {
    var selected = isAlertsView() && !isHeartbeatsView() ? getSelectedAlerts() : [];
    var existingNativeBtn = document.querySelector('.obs-bulk-incident-btn');
    var floatingBar = document.getElementById('obs-incident-floating-bar');

    if (selected.length === 0) {
      if (existingNativeBtn) existingNativeBtn.remove();
      if (floatingBar) floatingBar.classList.remove('obs-visible');
      return;
    }

    var nativeBar = findNativeBulkToolbar();
    if (nativeBar) {
      if (!existingNativeBtn || existingNativeBtn.parentElement !== nativeBar) {
        if (existingNativeBtn) existingNativeBtn.remove();
        var btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'v-btn v-btn--flat v-btn--icon theme--light obs-bulk-incident-btn';
        btn.setAttribute('title', 'Add to Incident');
        btn.setAttribute('aria-label', 'Add to Incident');
        btn.innerHTML = '<div class="v-btn__content">' + INCIDENT_ICON_SVG + '</div>';
        nativeBar.insertBefore(btn, nativeBar.firstChild);
      }
      if (floatingBar) floatingBar.classList.remove('obs-visible');
      return;
    }

    // Fallback docked bar guarantees Add to Incident is always accessible
    if (!floatingBar) {
      floatingBar = document.createElement('div');
      floatingBar.id = 'obs-incident-floating-bar';
      floatingBar.innerHTML =
        '<span class="obs-floating-count"></span>' +
        '<button type="button" class="obs-btn obs-btn-primary obs-floating-add-btn" title="Add to Incident">' +
        INCIDENT_ICON_SVG +
        '<span>Add to Incident</span></button>' +
        '<button type="button" class="obs-btn obs-btn-ghost obs-floating-clear-btn" title="Clear selection">Clear</button>';
      document.body.appendChild(floatingBar);
    }
    var countEl = floatingBar.querySelector('.obs-floating-count');
    if (countEl) {
      countEl.textContent = selected.length + ' alert' + (selected.length === 1 ? '' : 's') + ' selected';
    }
    floatingBar.classList.add('obs-visible');
  }

  function injectSingleAlertDetailUI() {
    var alertId = getDetailAlertId();
    if (!alertId) {
      var staleBanner = document.getElementById('obs-detail-incident-banner');
      if (staleBanner) staleBanner.remove();
      return;
    }

    var alertObj = state.alertsById[alertId];
    var attrs = (alertObj && alertObj.attributes) || {};
    var incidentId = attrs.incident ? String(attrs.incident).trim() : '';

    // Inject button near the alert detail page toolbar
    var toolbar =
      document.querySelector('.alert-detail .v-toolbar__content') ||
      document.querySelector('.alert-detail .v-card__actions') ||
      document.querySelector('.v-card .v-toolbar__content');

    if (toolbar && !toolbar.querySelector('.obs-detail-incident-btn')) {
      var btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'obs-detail-incident-btn obs-btn obs-btn-outline';
      btn.setAttribute('data-alert-id', alertId);
      btn.setAttribute('title', incidentId ? 'Manage Incident ' + incidentId : 'Add to Incident');
      btn.innerHTML = INCIDENT_ICON_SVG + '<span>' + (incidentId ? 'Incident ' + escapeHtml(incidentId.slice(0, 8)) : 'Add to Incident') + '</span>';
      toolbar.appendChild(btn);
    } else if (toolbar) {
      var existingBtn = toolbar.querySelector('.obs-detail-incident-btn');
      if (existingBtn) {
        var span = existingBtn.querySelector('span');
        var label = incidentId ? 'Incident ' + incidentId.slice(0, 8) : 'Add to Incident';
        if (span && span.textContent !== label) span.textContent = label;
      }
    }

    // Show linked Incident banner on the detail card
    var hostContainer = document.querySelector('.alert-detail') || document.querySelector('.v-content__wrap > div');
    if (hostContainer && incidentId) {
      var banner = document.getElementById('obs-detail-incident-banner');
      var summary = state.incidentsById[incidentId];
      var title = (summary && summary.title) || attrs.incidentTitle || 'Linked Incident';
      var sig = alertId + '|' + incidentId + '|' + title;
      if (!banner) {
        banner = document.createElement('div');
        banner.id = 'obs-detail-incident-banner';
        hostContainer.insertBefore(banner, hostContainer.firstChild);
      }
      if (banner.getAttribute('data-obs-sig') !== sig) {
        banner.setAttribute('data-obs-sig', sig);
        banner.innerHTML =
          '<div class="obs-banner-left">' +
          INCIDENT_ICON_SVG +
          '<div><strong>Incident <code class="obs-code">' +
          escapeHtml(incidentId.slice(0, 8)) +
          '</code></strong>' +
          '<span class="obs-banner-title">' +
          escapeHtml(title) +
          '</span></div></div>' +
          '<div class="obs-banner-actions">' +
          '<button type="button" class="obs-btn obs-btn-primary obs-banner-view-btn" data-incident-id="' +
          escapeHtml(incidentId) +
          '">Open Incident</button>' +
          '<button type="button" class="obs-btn obs-btn-ghost obs-banner-filter-btn" data-incident-id="' +
          escapeHtml(incidentId) +
          '">Filter All Alerts</button>' +
          '</div>';
      }
    } else if (!incidentId) {
      var oldBanner = document.getElementById('obs-detail-incident-banner');
      if (oldBanner) oldBanner.remove();
    }
  }

  /* =========================================================================
   * TOAST NOTIFICATION
   * ========================================================================= */

  var toastTimer = null;
  function showToast(message, type, incidentId) {
    var existing = document.getElementById('obs-incident-toast');
    if (existing) existing.remove();
    if (toastTimer) clearTimeout(toastTimer);

    var el = document.createElement('div');
    el.id = 'obs-incident-toast';
    el.className = 'obs-toast obs-toast-' + (type || 'info');
    el.innerHTML =
      '<span class="obs-toast-msg">' +
      escapeHtml(message) +
      '</span>' +
      (incidentId
        ? '<button type="button" class="obs-toast-link" data-incident-id="' +
          escapeHtml(incidentId) +
          '">View Incident</button>'
        : '') +
      '<button type="button" class="obs-toast-close" aria-label="Dismiss">&times;</button>';
    document.body.appendChild(el);

    el.querySelector('.obs-toast-close').addEventListener('click', function () {
      el.remove();
    });
    var viewBtn = el.querySelector('.obs-toast-link');
    if (viewBtn) {
      viewBtn.addEventListener('click', function () {
        el.remove();
        openIncidentDrawer(incidentId);
      });
    }
    toastTimer = setTimeout(function () {
      if (el.parentNode) el.remove();
    }, 6000);
  }

  /* =========================================================================
   * 'ADD TO INCIDENT' MODAL DIALOG
   * ========================================================================= */

  function closeIncidentModal() {
    var m = document.getElementById('obs-incident-modal');
    if (m) m.remove();
    state.openModalAlerts = null;
  }

  function openAddToIncidentModal(alerts) {
    if (!alerts || !alerts.length) {
      showToast('Select at least one alert first.', 'warning');
      return;
    }
    closeIncidentModal();
    state.openModalAlerts = alerts.map(normalizeAlertRef);

    var generatedId = randomIncidentId();
    var primary = state.openModalAlerts[0];
    var defaultTitle =
      primary.resource && primary.event
        ? primary.resource + ' — ' + primary.event
        : primary.resource || primary.event || 'Incident ' + generatedId;
    var defaultOwner = getCurrentUserLabel();
    var mode = 'new';
    var selectedExistingId = '';
    var existingIncidents = [];

    var overlay = document.createElement('div');
    overlay.id = 'obs-incident-modal';
    overlay.className = 'obs-modal-backdrop';
    overlay.innerHTML =
      '<div class="obs-modal" role="dialog" aria-modal="true" aria-labelledby="obs-inc-modal-title">' +
      '  <div class="obs-modal-header">' +
      '    <div class="obs-modal-title-wrap">' +
      INCIDENT_ICON_SVG +
      '      <h3 id="obs-inc-modal-title">Add to Incident</h3>' +
      '      <span class="obs-pill-count">' +
      state.openModalAlerts.length +
      ' alert' +
      (state.openModalAlerts.length === 1 ? '' : 's') +
      '</span>' +
      '    </div>' +
      '    <button type="button" class="obs-icon-close" data-action="close" aria-label="Close">&times;</button>' +
      '  </div>' +
      '  <div class="obs-modal-alerts-preview">' +
      state.openModalAlerts
        .slice(0, 6)
        .map(function (a) {
          var sev = (a.severity || 'unknown').toLowerCase();
          return (
            '<span class="obs-alert-chip">' +
            '<span class="obs-sev-dot obs-sev-' +
            escapeHtml(sev) +
            '"></span>' +
            escapeHtml(a.resource || a.id.slice(0, 8)) +
            (a.event ? ' <span class="obs-muted">/ ' + escapeHtml(a.event) + '</span>' : '') +
            '</span>'
          );
        })
        .join('') +
      (state.openModalAlerts.length > 6
        ? '<span class="obs-alert-chip obs-muted">+' + (state.openModalAlerts.length - 6) + ' more</span>'
        : '') +
      '  </div>' +
      '  <div class="obs-modal-tabs">' +
      '    <button type="button" class="obs-tab active" data-tab="new">Create New Incident</button>' +
      '    <button type="button" class="obs-tab" data-tab="existing">Add to Existing Active Incident</button>' +
      '  </div>' +
      '  <div class="obs-modal-body">' +
      '    <div class="obs-tab-pane active" data-pane="new">' +
      '      <div class="obs-field-row">' +
      '        <label>Incident ID</label>' +
      '        <div class="obs-id-gen-row">' +
      '          <input type="text" id="obs-new-inc-id" class="obs-input obs-mono" maxlength="16" value="' +
      escapeHtml(generatedId) +
      '" />' +
      '          <button type="button" class="obs-btn obs-btn-ghost" data-action="regen-id">Regenerate</button>' +
      '        </div>' +
      '      </div>' +
      '      <div class="obs-field-row">' +
      '        <label for="obs-new-inc-title">Title / Summary</label>' +
      '        <input type="text" id="obs-new-inc-title" class="obs-input" placeholder="e.g. GHITORNI-DLF uplink outage" value="' +
      escapeHtml(defaultTitle) +
      '" />' +
      '      </div>' +
      '      <div class="obs-field-row">' +
      '        <label for="obs-new-inc-owner">Owner / Assignee <span class="obs-muted">(optional)</span></label>' +
      '        <input type="text" id="obs-new-inc-owner" class="obs-input" placeholder="NOC Engineer / Team" value="' +
      escapeHtml(defaultOwner) +
      '" />' +
      '      </div>' +
      '      <div class="obs-field-row">' +
      '        <label for="obs-new-inc-note">Initial Note <span class="obs-muted">(optional)</span></label>' +
      '        <textarea id="obs-new-inc-note" class="obs-textarea" rows="3" placeholder="Root cause, ticket ref, or investigation details..."></textarea>' +
      '      </div>' +
      '    </div>' +
      '    <div class="obs-tab-pane" data-pane="existing">' +
      '      <div class="obs-field-row">' +
      '        <input type="search" id="obs-existing-search" class="obs-input" placeholder="Search active incidents by ID, title, owner, or host..." />' +
      '      </div>' +
      '      <div id="obs-existing-list" class="obs-existing-list">' +
      '        <div class="obs-empty-state">Loading active incidents...</div>' +
      '      </div>' +
      '      <div class="obs-field-row">' +
      '        <label for="obs-existing-note">Note <span class="obs-muted">(optional)</span></label>' +
      '        <textarea id="obs-existing-note" class="obs-textarea" rows="2" placeholder="Why are these alerts being attached?"></textarea>' +
      '      </div>' +
      '    </div>' +
      '    <div class="obs-checkbox-group">' +
      '      <label class="obs-check-label">' +
      '        <input type="checkbox" id="obs-modal-ack-all" />' +
      '        <span>Acknowledge all linked alerts at once</span>' +
      '      </label>' +
      '      <label class="obs-check-label">' +
      '        <input type="checkbox" id="obs-modal-prop-note" checked />' +
      '        <span>Also log note onto linked alerts in Alerta</span>' +
      '      </label>' +
      '    </div>' +
      '    <div id="obs-modal-error" class="obs-form-error" hidden></div>' +
      '  </div>' +
      '  <div class="obs-modal-footer">' +
      '    <button type="button" class="obs-btn obs-btn-ghost" data-action="close">Cancel</button>' +
      '    <button type="button" class="obs-btn obs-btn-primary" id="obs-modal-submit">Create Incident &amp; Link Alerts</button>' +
      '  </div>' +
      '</div>';

    document.body.appendChild(overlay);

    var submitBtn = overlay.querySelector('#obs-modal-submit');
    var errorEl = overlay.querySelector('#obs-modal-error');
    var existingListEl = overlay.querySelector('#obs-existing-list');
    var searchEl = overlay.querySelector('#obs-existing-search');

    function setError(msg) {
      if (!msg) {
        errorEl.hidden = true;
        errorEl.textContent = '';
      } else {
        errorEl.hidden = false;
        errorEl.textContent = msg;
      }
    }

    function renderExistingList(filter) {
      var q = (filter || '').trim().toLowerCase();
      var matches = existingIncidents.filter(function (inc) {
        if (!q) return true;
        return (
          inc.id.toLowerCase().indexOf(q) >= 0 ||
          (inc.title || '').toLowerCase().indexOf(q) >= 0 ||
          (inc.owner || '').toLowerCase().indexOf(q) >= 0
        );
      });
      if (!matches.length) {
        existingListEl.innerHTML =
          '<div class="obs-empty-state">' +
          (existingIncidents.length
            ? 'No active incidents match your search.'
            : 'No active incidents yet. Create a new one instead.') +
          '</div>';
        return;
      }
      existingListEl.innerHTML = matches
        .map(function (inc) {
          var isSel = inc.id === selectedExistingId;
          return (
            '<button type="button" class="obs-inc-option' +
            (isSel ? ' selected' : '') +
            '" data-incident-id="' +
            escapeHtml(inc.id) +
            '">' +
            '  <div class="obs-inc-option-top">' +
            '    <span class="obs-inc-opt-id">' +
            INCIDENT_ICON_SVG +
            '<code>' +
            escapeHtml(inc.id) +
            '</code></span>' +
            '    <span class="obs-status-badge obs-status-' +
            escapeHtml(inc.status) +
            '">' +
            escapeHtml(inc.status) +
            '</span>' +
            '    <span class="obs-count-badge">' +
            inc.alertCount +
            ' alert' +
            (inc.alertCount === 1 ? '' : 's') +
            '</span>' +
            '  </div>' +
            '  <div class="obs-inc-option-title">' +
            escapeHtml(inc.title) +
            '</div>' +
            '  <div class="obs-inc-option-meta">' +
            (inc.owner ? 'Owner: ' + escapeHtml(inc.owner) + ' • ' : '') +
            escapeHtml(timeAgo(inc.updatedAt || inc.createdAt)) +
            ' (' +
            escapeHtml(formatTimestamp(inc.createdAt)) +
            ')' +
            '  </div>' +
            '</button>'
          );
        })
        .join('');
    }

    function loadActiveIncidents() {
      apiFetch('/api/incidents?status=active&limit=100')
        .then(function (data) {
          existingIncidents = Array.isArray(data.incidents) ? data.incidents : [];
          if (!selectedExistingId && existingIncidents.length > 0) {
            selectedExistingId = existingIncidents[0].id;
          }
          renderExistingList(searchEl.value);
        })
        .catch(function (err) {
          existingListEl.innerHTML =
            '<div class="obs-empty-state obs-err-text">Failed to load incidents: ' +
            escapeHtml(err.message) +
            '</div>';
        });
    }

    loadActiveIncidents();

    searchEl.addEventListener('input', function () {
      renderExistingList(searchEl.value);
    });

    overlay.addEventListener('click', function (ev) {
      if (ev.target === overlay || ev.target.closest('[data-action="close"]')) {
        closeIncidentModal();
        return;
      }
      if (ev.target.closest('[data-action="regen-id"]')) {
        overlay.querySelector('#obs-new-inc-id').value = randomIncidentId();
        return;
      }
      var tabBtn = ev.target.closest('.obs-tab');
      if (tabBtn) {
        mode = tabBtn.getAttribute('data-tab');
        setError('');
        overlay.querySelectorAll('.obs-tab').forEach(function (b) {
          b.classList.toggle('active', b === tabBtn);
        });
        overlay.querySelectorAll('.obs-tab-pane').forEach(function (p) {
          p.classList.toggle('active', p.getAttribute('data-pane') === mode);
        });
        submitBtn.textContent = mode === 'new' ? 'Create Incident & Link Alerts' : 'Attach to Selected Incident';
        return;
      }
      var optBtn = ev.target.closest('.obs-inc-option');
      if (optBtn) {
        selectedExistingId = optBtn.getAttribute('data-incident-id');
        renderExistingList(searchEl.value);
      }
    });

    submitBtn.addEventListener('click', function () {
      setError('');
      var ackAll = Boolean(overlay.querySelector('#obs-modal-ack-all').checked);
      var propagateNote = Boolean(overlay.querySelector('#obs-modal-prop-note').checked);
      var alertsPayload = state.openModalAlerts;

      if (mode === 'new') {
        var newId = (overlay.querySelector('#obs-new-inc-id').value || '').trim().toLowerCase();
        var title = (overlay.querySelector('#obs-new-inc-title').value || '').trim();
        var owner = (overlay.querySelector('#obs-new-inc-owner').value || '').trim();
        var note = (overlay.querySelector('#obs-new-inc-note').value || '').trim();

        if (!/^[0-9a-f]{4,16}$/.test(newId)) {
          setError('Incident ID must be 4–16 lowercase hexadecimal characters (e.g. 4763ba7c).');
          return;
        }
        submitBtn.disabled = true;
        submitBtn.textContent = 'Creating...';

        apiFetch('/api/incidents', {
          method: 'POST',
          body: {
            id: newId,
            title: title,
            owner: owner,
            note: note,
            ackAll: ackAll,
            propagateNote: propagateNote,
            alerts: alertsPayload
          }
        })
          .then(function (resp) {
            var inc = resp.incident;
            state.incidentsById[inc.id] = inc;
            alertsPayload.forEach(function (a) {
              if (state.alertsById[a.id]) {
                state.alertsById[a.id].attributes = Object.assign(
                  {},
                  state.alertsById[a.id].attributes || {},
                  { incident: inc.id, incidentTitle: inc.title, incidentOwner: inc.owner }
                );
                if (ackAll) state.alertsById[a.id].status = 'ack';
              }
            });
            closeIncidentModal();
            clearAlertaSelection();
            refreshIncidentSummaries(true);
            refreshAlertaTable();
            scheduleEnhanceUI();
            var msg =
              'Created incident ' +
              inc.id +
              ' with ' +
              resp.linked +
              ' alert' +
              (resp.linked === 1 ? '' : 's') +
              (ackAll ? ' (acknowledged)' : '');
            showToast(msg, resp.failed && resp.failed.length ? 'warning' : 'success', inc.id);
          })
          .catch(function (err) {
            setError(err.message);
            submitBtn.disabled = false;
            submitBtn.textContent = 'Create Incident & Link Alerts';
          });
      } else {
        if (!selectedExistingId) {
          setError('Please select an active incident from the list.');
          return;
        }
        var attachNote = (overlay.querySelector('#obs-existing-note').value || '').trim();
        submitBtn.disabled = true;
        submitBtn.textContent = 'Linking...';

        apiFetch('/api/incidents/' + encodeURIComponent(selectedExistingId) + '/alerts', {
          method: 'POST',
          body: {
            alerts: alertsPayload,
            note: attachNote,
            ackAll: ackAll,
            propagateNote: propagateNote
          }
        })
          .then(function (resp) {
            var inc = resp.incident;
            state.incidentsById[inc.id] = inc;
            alertsPayload.forEach(function (a) {
              if (state.alertsById[a.id]) {
                state.alertsById[a.id].attributes = Object.assign(
                  {},
                  state.alertsById[a.id].attributes || {},
                  { incident: inc.id, incidentTitle: inc.title, incidentOwner: inc.owner }
                );
                if (ackAll) state.alertsById[a.id].status = 'ack';
              }
            });
            closeIncidentModal();
            clearAlertaSelection();
            refreshIncidentSummaries(true);
            refreshAlertaTable();
            scheduleEnhanceUI();
            showToast(
              'Linked ' +
                resp.linked +
                ' alert' +
                (resp.linked === 1 ? '' : 's') +
                ' to incident ' +
                inc.id +
                (ackAll ? ' (acknowledged)' : ''),
              resp.failed && resp.failed.length ? 'warning' : 'success',
              inc.id
            );
          })
          .catch(function (err) {
            setError(err.message);
            submitBtn.disabled = false;
            submitBtn.textContent = 'Attach to Selected Incident';
          });
      }
    });
  }

  /* =========================================================================
   * INCIDENT DETAIL DRAWER
   * ========================================================================= */

  function closeIncidentDrawer() {
    var d = document.getElementById('obs-incident-drawer');
    if (d) d.remove();
    state.openDrawerIncidentId = null;
  }

  function openIncidentDrawer(incidentId) {
    if (!incidentId) return;
    closeIncidentDrawer();
    state.openDrawerIncidentId = incidentId;

    var wrap = document.createElement('div');
    wrap.id = 'obs-incident-drawer';
    wrap.className = 'obs-drawer-backdrop';
    wrap.innerHTML =
      '<aside class="obs-drawer" role="dialog" aria-modal="true">' +
      '  <div class="obs-drawer-header">' +
      '    <div class="obs-drawer-title-wrap">' +
      INCIDENT_ICON_SVG +
      '      <div>' +
      '        <div class="obs-drawer-id-row">' +
      '          <span class="obs-mono obs-drawer-id">' +
      escapeHtml(incidentId) +
      '</span>' +
      '          <span id="obs-drw-status" class="obs-status-badge obs-status-open">...</span>' +
      '        </div>' +
      '        <h3 id="obs-drw-title">Loading incident...</h3>' +
      '      </div>' +
      '    </div>' +
      '    <button type="button" class="obs-icon-close" data-drw-action="close" aria-label="Close">&times;</button>' +
      '  </div>' +
      '  <div id="obs-drw-content" class="obs-drawer-body">' +
      '    <div class="obs-empty-state">Loading incident details...</div>' +
      '  </div>' +
      '</aside>';
    document.body.appendChild(wrap);

    var editingMeta = false;
    var currentIncident = null;

    function renderDrawer(inc) {
      currentIncident = inc;
      state.incidentsById[inc.id] = inc;
      var statusEl = wrap.querySelector('#obs-drw-status');
      statusEl.className = 'obs-status-badge obs-status-' + (inc.status || 'open');
      statusEl.textContent = (inc.status || 'open').toUpperCase();
      wrap.querySelector('#obs-drw-title').textContent = inc.title || 'Incident ' + inc.id;

      var alerts = Array.isArray(inc.alerts) ? inc.alerts : [];
      var notes = Array.isArray(inc.notes) ? inc.notes : [];

      var metaHtml = editingMeta
        ? '<div class="obs-drw-edit-box">' +
          '  <label>Title</label>' +
          '  <input type="text" id="obs-edit-title" class="obs-input" value="' +
          escapeHtml(inc.title || '') +
          '" />' +
          '  <label>Owner</label>' +
          '  <input type="text" id="obs-edit-owner" class="obs-input" value="' +
          escapeHtml(inc.owner || '') +
          '" />' +
          '  <label>Summary</label>' +
          '  <textarea id="obs-edit-summary" class="obs-textarea" rows="2">' +
          escapeHtml(inc.summary || '') +
          '</textarea>' +
          '  <div class="obs-drw-edit-btns">' +
          '    <button type="button" class="obs-btn obs-btn-primary" data-drw-action="save-meta">Save</button>' +
          '    <button type="button" class="obs-btn obs-btn-ghost" data-drw-action="cancel-edit">Cancel</button>' +
          '  </div>' +
          '</div>'
        : '<div class="obs-drw-meta">' +
          '  <div><span class="obs-muted">Owner:</span> ' +
          escapeHtml(inc.owner || 'Unassigned') +
          '</div>' +
          '  <div><span class="obs-muted">Created:</span> ' +
          escapeHtml(formatTimestamp(inc.createdAt)) +
          (inc.createdBy ? ' by ' + escapeHtml(inc.createdBy) : '') +
          '</div>' +
          '  <div><span class="obs-muted">Updated:</span> ' +
          escapeHtml(timeAgo(inc.updatedAt)) +
          '</div>' +
          (inc.summary ? '<div class="obs-drw-summary">' + escapeHtml(inc.summary) + '</div>' : '') +
          '</div>';

      var alertsHtml = alerts.length
        ? alerts
            .map(function (a) {
              var sev = (a.severity || 'unknown').toLowerCase();
              var st = (a.status || 'open').toLowerCase();
              return (
                '<div class="obs-drw-alert-row">' +
                '  <div class="obs-drw-alert-main">' +
                '    <div class="obs-drw-alert-badges">' +
                '      <span class="obs-mini-pill obs-sev-pill-' +
                escapeHtml(sev) +
                '">' +
                escapeHtml(sev) +
                '</span>' +
                '      <span class="obs-status-badge obs-status-' +
                escapeHtml(st) +
                '">' +
                escapeHtml(st) +
                '</span>' +
                '      <a href="/alert/' +
                encodeURIComponent(a.id) +
                '" class="obs-drw-alert-link">' +
                escapeHtml(a.resource || a.id.slice(0, 8)) +
                '</a>' +
                '    </div>' +
                '    <div class="obs-drw-alert-sub">' +
                escapeHtml(a.event || '') +
                (a.text ? ' — ' + escapeHtml(a.text) : '') +
                '</div>' +
                (a.value ? '<div class="obs-drw-alert-val">' + escapeHtml(a.value) + '</div>' : '') +
                '  </div>' +
                '  <button type="button" class="obs-btn obs-btn-xs obs-btn-ghost obs-unlink-btn" data-alert-id="' +
                escapeHtml(a.id) +
                '" title="Remove alert from this incident">Unlink</button>' +
                '</div>'
              );
            })
            .join('')
        : '<div class="obs-empty-state">No alerts linked to this incident.</div>';

      var notesHtml = notes.length
        ? notes
            .map(function (n) {
              return (
                '<div class="obs-drw-note">' +
                '  <div class="obs-drw-note-meta"><strong>' +
                escapeHtml(n.author || 'operator') +
                '</strong> • ' +
                escapeHtml(formatTimestamp(n.createdAt)) +
                '</div>' +
                '  <div class="obs-drw-note-text">' +
                escapeHtml(n.text) +
                '</div>' +
                '</div>'
              );
            })
            .join('')
        : '<div class="obs-empty-state">No notes yet.</div>';

      wrap.querySelector('#obs-drw-content').innerHTML =
        '<div class="obs-drw-toolbar">' +
        '  <button type="button" class="obs-btn obs-btn-primary" data-drw-action="filter">Filter Alerts in Table</button>' +
        '  <button type="button" class="obs-btn obs-btn-outline" data-drw-action="edit-meta">Edit Details</button>' +
        '</div>' +
        metaHtml +
        '<div class="obs-drw-section">' +
        '  <h4>Bulk Actions Across All Linked Alerts (' +
        alerts.length +
        ')</h4>' +
        '  <input type="text" id="obs-drw-action-text" class="obs-input obs-mb-6" placeholder="Optional reason / note for bulk action..." />' +
        '  <div class="obs-drw-actions-grid">' +
        '    <button type="button" class="obs-btn obs-act-ack" data-drw-bulk="ack">Ack All</button>' +
        '    <button type="button" class="obs-btn obs-act-shelve" data-drw-bulk="shelve">Shelve All (1h)</button>' +
        '    <button type="button" class="obs-btn obs-act-close" data-drw-bulk="close">Close All</button>' +
        '    <button type="button" class="obs-btn obs-act-open" data-drw-bulk="open">Reopen All</button>' +
        '  </div>' +
        '</div>' +
        '<div class="obs-drw-section">' +
        '  <h4>Linked Alerts (' +
        alerts.length +
        ')</h4>' +
        '  <div class="obs-drw-alerts-list">' +
        alertsHtml +
        '</div>' +
        '</div>' +
        '<div class="obs-drw-section">' +
        '  <h4>Notes &amp; Activity (' +
        notes.length +
        ')</h4>' +
        '  <div class="obs-drw-notes-list">' +
        notesHtml +
        '</div>' +
        '  <textarea id="obs-drw-note-input" class="obs-textarea" rows="2" placeholder="Add investigation note or update..."></textarea>' +
        '  <div class="obs-drw-note-footer">' +
        '    <label class="obs-check-label"><input type="checkbox" id="obs-drw-note-prop" checked /><span>Also post to linked alerts</span></label>' +
        '    <button type="button" class="obs-btn obs-btn-primary" data-drw-action="add-note">Add Note</button>' +
        '  </div>' +
        '</div>';
    }

    function loadIncident() {
      apiFetch('/api/incidents/' + encodeURIComponent(incidentId))
        .then(function (data) {
          if (data && data.incident) renderDrawer(data.incident);
        })
        .catch(function (err) {
          wrap.querySelector('#obs-drw-content').innerHTML =
            '<div class="obs-empty-state obs-err-text">Could not load incident ' +
            escapeHtml(incidentId) +
            ': ' +
            escapeHtml(err.message) +
            '</div>';
        });
    }

    loadIncident();

    wrap.addEventListener('click', function (ev) {
      if (ev.target === wrap || ev.target.closest('[data-drw-action="close"]')) {
        closeIncidentDrawer();
        return;
      }
      var actBtn = ev.target.closest('[data-drw-action]');
      if (actBtn) {
        var action = actBtn.getAttribute('data-drw-action');
        if (action === 'filter') {
          filterByIncident(incidentId);
          closeIncidentDrawer();
          return;
        }
        if (action === 'edit-meta') {
          editingMeta = true;
          if (currentIncident) renderDrawer(currentIncident);
          return;
        }
        if (action === 'cancel-edit') {
          editingMeta = false;
          if (currentIncident) renderDrawer(currentIncident);
          return;
        }
        if (action === 'save-meta') {
          var newTitle = (wrap.querySelector('#obs-edit-title').value || '').trim();
          var newOwner = (wrap.querySelector('#obs-edit-owner').value || '').trim();
          var newSummary = (wrap.querySelector('#obs-edit-summary').value || '').trim();
          actBtn.disabled = true;
          apiFetch('/api/incidents/' + encodeURIComponent(incidentId), {
            method: 'PATCH',
            body: { title: newTitle, owner: newOwner, summary: newSummary }
          })
            .then(function (resp) {
              editingMeta = false;
              renderDrawer(resp.incident);
              refreshIncidentSummaries(true);
              refreshAlertaTable();
              showToast('Updated incident ' + incidentId, 'success');
            })
            .catch(function (err) {
              showToast('Update failed: ' + err.message, 'error');
              actBtn.disabled = false;
            });
          return;
        }
        if (action === 'add-note') {
          var noteInput = wrap.querySelector('#obs-drw-note-input');
          var noteText = (noteInput.value || '').trim();
          if (!noteText) {
            showToast('Enter a note first.', 'warning');
            return;
          }
          var prop = Boolean(wrap.querySelector('#obs-drw-note-prop').checked);
          actBtn.disabled = true;
          apiFetch('/api/incidents/' + encodeURIComponent(incidentId) + '/notes', {
            method: 'POST',
            body: { text: noteText, propagateToAlerts: prop }
          })
            .then(function () {
              showToast('Note added to incident ' + incidentId, 'success');
              loadIncident();
            })
            .catch(function (err) {
              showToast('Failed to add note: ' + err.message, 'error');
              actBtn.disabled = false;
            });
          return;
        }
      }

      var bulkBtn = ev.target.closest('[data-drw-bulk]');
      if (bulkBtn) {
        var bulkAction = bulkBtn.getAttribute('data-drw-bulk');
        var reasonEl = wrap.querySelector('#obs-drw-action-text');
        var reason = reasonEl ? (reasonEl.value || '').trim() : '';
        bulkBtn.disabled = true;
        var payload = { action: bulkAction, text: reason };
        if (bulkAction === 'shelve') payload.timeout = 3600;
        apiFetch('/api/incidents/' + encodeURIComponent(incidentId) + '/action', {
          method: 'POST',
          body: payload
        })
          .then(function (resp) {
            showToast(
              'Applied "' +
                bulkAction +
                '" to ' +
                resp.succeeded +
                '/' +
                resp.total +
                ' alert(s) in ' +
                incidentId,
              resp.failed && resp.failed.length ? 'warning' : 'success'
            );
            renderDrawer(resp.incident);
            refreshIncidentSummaries(true);
            refreshAlertaTable();
          })
          .catch(function (err) {
            showToast('Action failed: ' + err.message, 'error');
            bulkBtn.disabled = false;
          });
        return;
      }

      var unlinkBtn = ev.target.closest('.obs-unlink-btn');
      if (unlinkBtn) {
        var aid = unlinkBtn.getAttribute('data-alert-id');
        unlinkBtn.disabled = true;
        apiFetch('/api/incidents/' + encodeURIComponent(incidentId) + '/alerts/' + encodeURIComponent(aid), {
          method: 'DELETE'
        })
          .then(function (resp) {
            if (state.alertsById[aid] && state.alertsById[aid].attributes) {
              delete state.alertsById[aid].attributes.incident;
              delete state.alertsById[aid].attributes.incidentTitle;
              delete state.alertsById[aid].attributes.incidentOwner;
            }
            showToast('Alert unlinked from incident ' + incidentId, 'success');
            if (resp && resp.incident) renderDrawer(resp.incident);
            else loadIncident();
            refreshIncidentSummaries(true);
            refreshAlertaTable();
            scheduleEnhanceUI();
          })
          .catch(function (err) {
            showToast('Unlink failed: ' + err.message, 'error');
            unlinkBtn.disabled = false;
          });
      }
    });
  }

  /* =========================================================================
   * EVENT DELEGATION & LIFECYCLE
   * ========================================================================= */

  document.addEventListener(
    'click',
    function (event) {
      var target = event.target;
      if (!target || !target.closest) return;

      // 1. Clicking an Incident badge in the table cell
      var badge = target.closest('.obs-incident-badge');
      if (badge) {
        event.preventDefault();
        event.stopPropagation();
        var incId = badge.getAttribute('data-incident-id');
        if (event.shiftKey || event.ctrlKey || event.metaKey) {
          filterByIncident(incId);
        } else {
          openIncidentDrawer(incId);
        }
        return;
      }

      // 2. Clicking mini '+' Add to Incident button in an empty Incident cell
      var miniAdd = target.closest('.obs-incident-add-mini');
      if (miniAdd) {
        event.preventDefault();
        event.stopPropagation();
        var aid = miniAdd.getAttribute('data-alert-id');
        var alertObj = state.alertsById[aid] || { id: aid };
        openAddToIncidentModal([alertObj]);
        return;
      }

      // 3. Clicking row-hover quick action Add to Incident button
      var rowBtn = target.closest('.obs-row-incident-btn');
      if (rowBtn) {
        event.preventDefault();
        event.stopPropagation();
        var rowAid = rowBtn.getAttribute('data-alert-id');
        var rowAlert = state.alertsById[rowAid] || { id: rowAid };
        var existingInc = rowAlert.attributes && rowAlert.attributes.incident;
        if (existingInc) {
          openIncidentDrawer(existingInc);
        } else {
          openAddToIncidentModal([rowAlert]);
        }
        return;
      }

      // 4. Clicking bulk-action toolbar 'Add to Incident' button
      if (target.closest('.obs-bulk-incident-btn') || target.closest('.obs-floating-add-btn')) {
        event.preventDefault();
        event.stopPropagation();
        openAddToIncidentModal(getSelectedAlerts());
        return;
      }

      if (target.closest('.obs-floating-clear-btn')) {
        event.preventDefault();
        event.stopPropagation();
        clearAlertaSelection();
        updateBulkToolbar();
        return;
      }

      // 5. Single-alert detail view buttons / banner
      var detailBtn = target.closest('.obs-detail-incident-btn');
      if (detailBtn) {
        event.preventDefault();
        event.stopPropagation();
        var daid = detailBtn.getAttribute('data-alert-id');
        var dAlert = state.alertsById[daid] || { id: daid };
        var dInc = dAlert.attributes && dAlert.attributes.incident;
        if (dInc) openIncidentDrawer(dInc);
        else openAddToIncidentModal([dAlert]);
        return;
      }

      var viewBannerBtn = target.closest('.obs-banner-view-btn');
      if (viewBannerBtn) {
        event.preventDefault();
        openIncidentDrawer(viewBannerBtn.getAttribute('data-incident-id'));
        return;
      }

      var filterBannerBtn = target.closest('.obs-banner-filter-btn');
      if (filterBannerBtn) {
        event.preventDefault();
        filterByIncident(filterBannerBtn.getAttribute('data-incident-id'));
        return;
      }

      // 6. Clickable location tag pills in Tags column
      var pill = target.closest('.alert-table tbody td span.label');
      if (pill) {
        var cell = pill.closest('td');
        var table = pill.closest('table');
        if (cell && table) {
          var tagsIdx = findTagsColumnIndex(table);
          if (tagsIdx >= 0 && cell.cellIndex === tagsIdx) {
            var tagText = (pill.textContent || '').trim();
            if (tagText) {
              event.preventDefault();
              event.stopPropagation();
              applyTagFilter(tagText);
              return;
            }
          }
        }
      }

      // 7. Manual sort detection
      var header = target.closest('.alert-table thead th');
      if (header && !header.classList.contains('obs-incident-th')) {
        userChoseSort = true;
      }
    },
    true
  );

  // Close modal/drawer on Escape
  document.addEventListener('keydown', function (event) {
    if (event.key === 'Escape') {
      if (document.getElementById('obs-incident-modal')) closeIncidentModal();
      else if (document.getElementById('obs-incident-drawer')) closeIncidentDrawer();
    }
  });

  // React immediately to checkbox toggles
  document.addEventListener(
    'change',
    function (event) {
      if (event.target && event.target.type === 'checkbox') {
        setTimeout(updateBulkToolbar, 20);
      }
    },
    true
  );

  function enhanceUI() {
    state.rafPending = false;
    markClickableTags();
    hideHeartbeatOkRows();
    enforceChronologicalDefaultSort();
    injectIncidentColumn();
    updateBulkToolbar();
    injectSingleAlertDetailUI();
    refreshIncidentSummaries(false);
  }

  function scheduleEnhanceUI() {
    if (state.rafPending) return;
    state.rafPending = true;
    var raf = window.requestAnimationFrame || function (cb) { return setTimeout(cb, 16); };
    raf(enhanceUI);
  }

  function isOwnMutation(mutations) {
    for (var i = 0; i < mutations.length; i++) {
      var t = mutations[i].target;
      if (!t || !t.closest) return false;
      if (
        !t.closest('#obs-incident-modal') &&
        !t.closest('#obs-incident-drawer') &&
        !t.closest('#obs-incident-toast') &&
        !t.closest('#obs-incident-floating-bar')
      ) {
        return false;
      }
    }
    return true;
  }

  if (typeof MutationObserver !== 'undefined') {
    var observer = new MutationObserver(function (mutations) {
      if (isOwnMutation(mutations)) return;
      scheduleEnhanceUI();
    });
    var init = function () {
      enhanceUI();
      if (document.body) {
        observer.observe(document.body, { childList: true, subtree: true });
      }
    };
    if (document.readyState === 'loading') {
      document.addEventListener('DOMContentLoaded', init);
    } else {
      init();
    }
  }
})();
