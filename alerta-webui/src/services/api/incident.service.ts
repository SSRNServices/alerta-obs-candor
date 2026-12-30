import api from './index'
import { path } from './path'

function serializeParams(params: Record<string, any>): string {
  const sp = new URLSearchParams()
  Object.keys(params || {}).forEach(key => {
    const val = params[key]
    if (val === undefined || val === null || val === '') return
    if (Array.isArray(val)) {
      val.forEach(item => {
        if (item !== undefined && item !== null && item !== '') {
          sp.append(key, String(item))
        }
      })
    } else {
      sp.append(key, String(val))
    }
  })
  return sp.toString()
}

export default {
  getIncidents(query: object) {
    return api.get('/incidents', { params: query, paramsSerializer: serializeParams })
  },
  getIncident(incidentId: string) {
    return api.get(path`/incident/${incidentId}`)
  },
  createIncident(data: object) {
    return api.post('/incident', data)
  },
  updateIncident(incidentId: string, data: object) {
    return api.put(path`/incident/${incidentId}`, data)
  },
  actionIncident(incidentId: string, data: object) {
    return api.post(path`/incident/${incidentId}/action`, data)
  },
  linkAlerts(incidentId: string, alertIds: string[]) {
    return api.post(path`/incident/${incidentId}/alerts`, { alertIds })
  },
  unlinkAlert(incidentId: string, alertId: string) {
    return api.delete(path`/incident/${incidentId}/alerts/${alertId}`)
  },
  removeAlerts(incidentId: string, alertIds: string[]) {
    return api.post(path`/incident/${incidentId}/alerts/remove`, { alertIds })
  },
  addNote(incidentId: string, text: string) {
    return api.post(path`/incident/${incidentId}/note`, { text })
  },
  deleteNote(incidentId: string, noteId: string) {
    return api.delete(path`/incident/${incidentId}/note/${noteId}`)
  },
  deleteIncident(incidentId: string) {
    return api.delete(path`/incident/${incidentId}`)
  },
  assignAlertsToIncident(data: object) {
    return api.put('/alerts/incident', data)
  }
}
