import api from './index'
import { path } from './path'

export default {
  getIncidents(query: object) {
    return api.get('/incidents', { params: query })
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
