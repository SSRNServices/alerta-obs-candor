import IncidentsApi from '@/services/api/incident.service'

const namespaced = true

const state = {
  isLoading: false,
  incidents: [],
  incident: {},
  total: 0,
  page: 1,
  pageSize: 50,
  pages: 1,
  more: false,
  statusCounts: {},
  severityCounts: {},
  query: {},
  filter: {
    text: null,
    status: ['open', 'ack'],
    severity: null,
    assignee: null,
    dateRange: [null, null]
  },
  pagination: {
    descending: true,
    page: 1,
    rowsPerPage: 25,
    sortBy: 'lastReceiveTime',
    totalItems: 0
  }
}

const mutations = {
  SET_LOADING(state, loading) {
    state.isLoading = loading
  },
  SET_INCIDENTS(state, data) {
    state.incidents = data.incidents || []
    state.total = data.total || 0
    state.page = data.page || 1
    state.pageSize = data.pageSize || 50
    state.pages = data.pages || 1
    state.more = Boolean(data.more)
    state.statusCounts = data.statusCounts || {}
    state.severityCounts = data.severityCounts || {}
    state.pagination.totalItems = data.total || 0
  },
  SET_INCIDENT(state, incident) {
    if (!incident) {
      state.incident = {}
      return
    }
    // Preserve linked alerts list if mutation response omits alerts array (no manual push into notes/history)
    if (
      !Array.isArray(incident.alerts) &&
      state.incident &&
      state.incident.id === incident.id &&
      Array.isArray(state.incident.alerts)
    ) {
      state.incident = Object.assign({}, incident, { alerts: state.incident.alerts })
    } else {
      state.incident = incident
    }
  },
  SET_FILTER(state, filter) {
    state.filter = Object.assign({}, state.filter, filter)
  },
  SET_PAGINATION(state, pagination) {
    state.pagination = Object.assign({}, state.pagination, pagination)
  }
}

const actions = {
  getIncidents({ commit, state }, extraParams = {}) {
    commit('SET_LOADING', true)
    const params: any = {
      page: state.pagination.page || 1,
      'page-size': state.pagination.rowsPerPage || 25
    }
    if (state.pagination.sortBy) {
      params['sort-by'] = (state.pagination.descending ? '-' : '') + state.pagination.sortBy
    }
    if (state.filter.text) {
      params.q = state.filter.text
    }
    if (state.filter.status && state.filter.status.length) {
      params.status = state.filter.status
    }
    if (state.filter.severity && state.filter.severity.length) {
      params.severity = state.filter.severity
    }
    if (state.filter.assignee) {
      params.assignee = state.filter.assignee
    }
    if (state.filter.dateRange && state.filter.dateRange[0]) {
      params['from-date'] = state.filter.dateRange[0]
    }
    if (state.filter.dateRange && state.filter.dateRange[1]) {
      params['to-date'] = state.filter.dateRange[1]
    }
    Object.assign(params, extraParams)

    return IncidentsApi.getIncidents(params)
      .then(response => {
        commit('SET_INCIDENTS', response)
        return response
      })
      .finally(() => {
        commit('SET_LOADING', false)
      })
  },
  getIncident({ commit }, incidentId) {
    commit('SET_LOADING', true)
    return IncidentsApi.getIncident(incidentId)
      .then(response => {
        commit('SET_INCIDENT', response.incident)
        return response.incident
      })
      .finally(() => {
        commit('SET_LOADING', false)
      })
  },
  createIncident({ dispatch }, data) {
    return IncidentsApi.createIncident(data).then(response => {
      dispatch('getIncidents')
      return response
    })
  },
  updateIncident({ commit }, [incidentId, data]) {
    return IncidentsApi.updateIncident(incidentId, data).then(response => {
      commit('SET_INCIDENT', response.incident)
      return response.incident
    })
  },
  actionIncident({ commit }, [incidentId, payload]) {
    return IncidentsApi.actionIncident(incidentId, payload).then(response => {
      commit('SET_INCIDENT', response.incident)
      return response.incident
    })
  },
  linkAlerts({ commit }, [incidentId, alertIds]) {
    return IncidentsApi.linkAlerts(incidentId, alertIds).then(response => {
      commit('SET_INCIDENT', response.incident)
      return response
    })
  },
  removeAlerts({ commit }, [incidentId, alertIds]) {
    return IncidentsApi.removeAlerts(incidentId, alertIds).then(response => {
      commit('SET_INCIDENT', response.incident)
      return response
    })
  },
  addNote({ commit }, [incidentId, text]) {
    return IncidentsApi.addNote(incidentId, text).then(response => {
      commit('SET_INCIDENT', response.incident)
      return response
    })
  },
  deleteNote({ commit }, [incidentId, noteId]) {
    return IncidentsApi.deleteNote(incidentId, noteId).then(response => {
      commit('SET_INCIDENT', response.incident)
      return response
    })
  },
  deleteIncident({ dispatch }, incidentId) {
    return IncidentsApi.deleteIncident(incidentId).then(response => {
      dispatch('getIncidents')
      return response
    })
  },
  assignAlertsToIncident({ dispatch }, payload) {
    return IncidentsApi.assignAlertsToIncident(payload).then(response => {
      dispatch('getIncidents')
      return response
    })
  },
  setFilter({ commit }, filter) {
    commit('SET_FILTER', filter)
  },
  setPagination({ commit }, pagination) {
    commit('SET_PAGINATION', pagination)
  }
}

const getters = {
  getIncidents: state => state.incidents,
  getIncident: state => state.incident,
  getAssignees: state => {
    const set = new Set<string>()
    state.incidents.forEach(i => {
      if (i.assignee) set.add(i.assignee)
    })
    return Array.from(set).sort()
  },
  getTags: state => {
    const set = new Set<string>()
    state.incidents.forEach(i => {
      (i.tags || []).forEach(t => {
        if (t) set.add(t)
      })
    })
    return Array.from(set).sort()
  }
}

export default {
  namespaced,
  state,
  mutations,
  actions,
  getters
}
