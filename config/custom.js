/* Make Observium location tag pills in the Alerta Tags column click-to-filter */
(function () {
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

  function isAlertsListApiUrl(url) {
    if (!url) return false;
    var s = String(url);
    return /\/api\/alerts(?:\?|$)/i.test(s) && !/\/api\/heartbeats/i.test(s);
  }

  /* Intercept XMLHttpRequest (used by Axios in Alerta Web UI) for GET /api/alerts */
  if (typeof XMLHttpRequest !== 'undefined' && XMLHttpRequest.prototype) {
    var origOpen = XMLHttpRequest.prototype.open;
    var origSend = XMLHttpRequest.prototype.send;

    XMLHttpRequest.prototype.open = function (method, url) {
      this._obsMethod = String(method || '').toUpperCase();
      this._obsUrl = url;
      return origOpen.apply(this, arguments);
    };

    XMLHttpRequest.prototype.send = function () {
      var xhr = this;
      if (xhr._obsMethod === 'GET' && isAlertsListApiUrl(xhr._obsUrl)) {
        xhr.addEventListener('readystatechange', function () {
          if (xhr.readyState !== 4 || xhr.status !== 200 || xhr._obsFiltered) return;
          xhr._obsFiltered = true;
          try {
            var text = typeof xhr.responseText === 'string' ? xhr.responseText : '';
            if (!text || text.indexOf('HeartbeatOK') === -1 && text.indexOf('obs-alerta-bridge') === -1) {
              return;
            }
            var parsed = JSON.parse(text);
            var before = Array.isArray(parsed.alerts) ? parsed.alerts.length : 0;
            filterAlertsPayload(parsed);
            if (Array.isArray(parsed.alerts) && parsed.alerts.length !== before) {
              var newText = JSON.stringify(parsed);
              Object.defineProperty(xhr, 'responseText', { configurable: true, get: function () { return newText; } });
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
      }
      return origSend.apply(this, arguments);
    };
  }

  /* Also intercept window.fetch for GET /api/alerts if used */
  if (typeof window.fetch === 'function') {
    var origFetch = window.fetch.bind(window);
    window.fetch = function (input, init) {
      var url = typeof input === 'string' ? input : (input && input.url) || '';
      var method = ((init && init.method) || (input && input.method) || 'GET').toUpperCase();
      if (method !== 'GET' || !isAlertsListApiUrl(url)) {
        return origFetch(input, init);
      }
      return origFetch(input, init).then(function (resp) {
        if (!resp || !resp.ok) return resp;
        return resp.clone().json().then(function (data) {
          var before = Array.isArray(data.alerts) ? data.alerts.length : 0;
          filterAlertsPayload(data);
          if (!Array.isArray(data.alerts) || data.alerts.length === before) {
            return resp;
          }
          return new Response(JSON.stringify(data), {
            status: resp.status,
            statusText: resp.statusText,
            headers: resp.headers
          });
        }).catch(function () {
          return resp;
        });
      });
    };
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

  function applyTagFilter(tag) {
    var q = 'tags:"' + tag + '"';
    var appEl = document.getElementById('app');
    var vue = appEl && appEl.__vue__;
    if (vue && vue.$router) {
      vue.$router.push({ path: '/alerts', query: { q: q } });
      return;
    }
    window.location.href = '/alerts?q=' + encodeURIComponent(q);
  }

  document.addEventListener(
    'click',
    function (event) {
      var pill = event.target && event.target.closest ? event.target.closest('.alert-table tbody td span.label') : null;
      if (!pill) return;
      var cell = pill.closest('td');
      var table = pill.closest('table');
      if (!cell || !table) return;

      var tagsIdx = findTagsColumnIndex(table);
      if (tagsIdx < 0 || cell.cellIndex !== tagsIdx) return;

      var tagText = (pill.textContent || '').trim();
      if (!tagText) return;

      event.preventDefault();
      event.stopPropagation();
      applyTagFilter(tagText);
    },
    true
  );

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

  function isAlertsView() {
    var path = (window.location.pathname || '').toLowerCase();
    var hash = (window.location.hash || '').toLowerCase();
    return path === '/' || path.indexOf('/alerts') === 0 || hash.indexOf('#/alerts') === 0;
  }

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

    var appEl = document.getElementById('app');
    var vue = appEl && appEl.__vue__;
    var store = vue && vue.$store;
    if (!store || !store.state || !store.state.alerts) {
      return;
    }

    var pagination = store.state.alerts.pagination;
    if (!pagination) {
      return;
    }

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

  document.addEventListener(
    'click',
    function (event) {
      var header = event.target && event.target.closest ? event.target.closest('.alert-table thead th') : null;
      if (header) {
        userChoseSort = true;
      }
    },
    true
  );

  if (typeof MutationObserver !== 'undefined') {
    var observer = new MutationObserver(function () {
      markClickableTags();
      hideHeartbeatOkRows();
      enforceChronologicalDefaultSort();
    });
    var init = function () {
      markClickableTags();
      hideHeartbeatOkRows();
      enforceChronologicalDefaultSort();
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
