/* Make Observium location tag pills in the Alerta Tags column click-to-filter */
(function () {
  function findTagsColumnIndex(table) {
    var headers = table.querySelectorAll('thead th');
    for (var i = 0; i < headers.length; i++) {
      var label = (headers[i].textContent || '').trim().toLowerCase();
      if (label === 'tags' || label.indexOf('tags') === 0) {
        return i;
      }
    }
    return -1;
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
      enforceChronologicalDefaultSort();
    });
    var init = function () {
      markClickableTags();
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
