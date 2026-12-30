<template>
  <div class="incident-detail-page pa-3">
    <v-card
      v-if="incident && incident.id"
      flat
      class="elevation-1"
    >
      <!-- Top Action Toolbar (no stray code pill) -->
      <v-toolbar
        flat
        dense
        color="grey lighten-4"
        class="px-1"
      >
        <v-btn
          icon
          title="Back"
          @click="$router.push('/incidents')"
        >
          <v-icon>arrow_back</v-icon>
        </v-btn>
        <v-btn
          icon
          title="Refresh"
          @click="loadIncident"
        >
          <v-icon>refresh</v-icon>
        </v-btn>

        <v-btn
          v-if="incident.status !== 'ack'"
          small
          flat
          color="amber darken-3"
          @click="runAction('ack')"
        >
          <v-icon
            left
            small
          >
            check
          </v-icon>Ack
        </v-btn>
        <v-btn
          v-if="incident.status === 'ack'"
          small
          flat
          @click="runAction('unack')"
        >
          <v-icon
            left
            small
          >
            undo
          </v-icon>Unack
        </v-btn>

        <v-btn
          v-if="incident.status !== 'shelved'"
          small
          flat
          color="blue darken-2"
          @click="runAction('shelve')"
        >
          <v-icon
            left
            small
          >
            schedule
          </v-icon>Shelve
        </v-btn>
        <v-btn
          v-else
          small
          flat
          @click="runAction('unshelve')"
        >
          <v-icon
            left
            small
          >
            restore
          </v-icon>Unshelve
        </v-btn>

        <v-btn
          v-if="incident.status !== 'closed'"
          small
          flat
          color="green darken-2"
          @click="runAction('close')"
        >
          <v-icon
            left
            small
          >
            highlight_off
          </v-icon>Close
        </v-btn>
        <v-btn
          v-else
          small
          flat
          color="orange darken-2"
          @click="runAction('open')"
        >
          <v-icon
            left
            small
          >
            replay
          </v-icon>Reopen
        </v-btn>

        <v-btn
          small
          flat
          color="error"
          @click="confirmDelete"
        >
          <v-icon
            left
            small
          >
            delete
          </v-icon>Delete
        </v-btn>

        <v-btn
          small
          flat
          color="primary"
          @click="openLinkAlertsDialog"
        >
          <incident-icon
            :size="18"
            class="mr-1"
          />
          Link Alerts
        </v-btn>

        <v-btn
          small
          flat
          @click="noteDialog = true"
        >
          <v-icon
            left
            small
          >
            note_add
          </v-icon>Add Note
        </v-btn>

        <v-btn-toggle
          v-model="timeRange"
          class="ml-2"
        >
          <v-btn
            flat
            small
            value="1h"
          >
            1H
          </v-btn>
          <v-btn
            flat
            small
            value="2h"
          >
            2H
          </v-btn>
          <v-btn
            flat
            small
            value="custom"
          >
            CUSTOM
          </v-btn>
        </v-btn-toggle>

        <v-spacer />
        <v-btn
          small
          color="primary"
          @click="toggleEdit"
        >
          <v-icon
            left
            small
          >
            {{ editing ? 'close' : 'edit' }}
          </v-icon>
          {{ editing ? 'Cancel' : 'EDIT' }}
        </v-btn>
      </v-toolbar>

      <!-- Exact Excitel two-line Latest Note Banner -->
      <v-alert
        v-if="latestNote && !noteBannerDismissed"
        :value="true"
        type="info"
        dismissible
        class="ma-0 latest-note-banner"
        @input="dismissLatestNote"
      >
        <div class="caption">
          <strong>{{ latestNote.user }}</strong> added note on {{ formatTimestamp(latestNote.createTime) }} ({{ relativeTime(latestNote.createTime) }})
        </div>
        <div class="body-2 mt-1">
          {{ latestNote.text }}
        </div>
      </v-alert>

      <v-tabs
        v-model="activeTab"
        color="white"
        slider-color="primary"
      >
        <v-tab>DETAILS</v-tab>
        <v-tab>HISTORY</v-tab>

        <!-- DETAILS TAB -->
        <v-tab-item>
          <!-- Clean Excitel Header Block -->
          <div class="pa-4 incident-header-block">
            <div v-if="!editing">
              <v-layout
                row
                wrap
                align-start
              >
                <v-flex
                  xs12
                  sm8
                >
                  <h2 class="headline font-weight-medium mb-2">
                    {{ incident.title }}
                  </h2>
                  <div class="mb-3">
                    <span :class="['label', 'mr-2', 'status-' + incident.status]">{{ incident.status | capitalize }}</span>
                    <span :class="['label', 'label-' + (incident.severity || 'indeterminate').toLowerCase()]">{{ incident.severity | capitalize }}</span>
                    <v-chip
                      v-if="incident.attributes && incident.attributes.allAlertsClosed"
                      small
                      color="green lighten-4"
                      text-color="green darken-3"
                      class="ml-2 my-0"
                    >
                      All alerts closed
                    </v-chip>
                  </div>
                </v-flex>
                <v-flex
                  xs12
                  sm4
                  class="text-sm-right"
                >
                  <div class="d-inline-flex align-center">
                    <span class="subheading font-weight-medium mr-2">{{ incident.assignee || 'Unassigned' }}</span>
                    <v-avatar
                      size="34"
                      color="grey lighten-2"
                    >
                      <v-icon color="grey darken-2">
                        person
                      </v-icon>
                    </v-avatar>
                  </div>
                </v-flex>
              </v-layout>

              <!-- Stacked metadata lines matching Excitel -->
              <div class="metadata-stack body-2 grey--text text--darken-2 mb-3">
                <div><strong>Created at:</strong> {{ formatTimestamp(incident.createTime) }}</div>
                <div><strong>Updated at:</strong> {{ formatTimestamp(incident.updateTime) }}</div>
                <div><strong>Last Receive Time:</strong> {{ formatTimestamp(incident.lastReceiveTime) }}</div>
                <div v-if="externalId">
                  <strong>External ID:</strong> {{ externalId }}
                </div>
                <div><strong>ID:</strong> <span class="font-mono">{{ cleanUuid }}</span></div>
              </div>

              <!-- Static read-only Tags display (immutable after creation) -->
              <fieldset class="outlined-tags-box readonly-tags-fieldset">
                <legend class="caption grey--text text--darken-1 px-1">
                  Tags
                </legend>
                <div
                  v-if="incident.tags && incident.tags.length"
                  class="d-flex flex-wrap align-center"
                >
                  <v-chip
                    v-for="tag in incident.tags"
                    :key="tag"
                    small
                    class="mr-1 my-1 readonly-tag-chip"
                  >
                    {{ tag }}
                  </v-chip>
                </div>
                <span
                  v-else
                  class="body-2 grey--text"
                >None</span>
              </fieldset>
            </div>

            <div v-else>
              <v-text-field
                v-model.trim="editForm.title"
                label="Title"
              />
              <v-layout
                row
                wrap
              >
                <v-flex
                  xs12
                  sm6
                  pr-sm-2
                >
                  <v-select
                    v-model="editForm.severity"
                    :items="severities"
                    label="Severity"
                  />
                </v-flex>
                <v-flex
                  xs12
                  sm6
                  pl-sm-2
                >
                  <v-combobox
                    v-model="editForm.assignee"
                    :items="assigneeNames"
                    label="Assignee"
                    clearable
                  />
                </v-flex>
              </v-layout>
              <v-btn
                color="primary"
                small
                @click="saveEdit"
              >
                Save Changes
              </v-btn>
            </div>
          </div>

          <!-- Bulk remove bar only appears when linked alerts are selected -->
          <v-toolbar
            v-if="selectedAlerts.length"
            flat
            dense
            color="blue lighten-5"
          >
            <span class="body-2 font-weight-medium">{{ selectedAlerts.length }} alert(s) selected</span>
            <v-spacer />
            <v-btn
              small
              color="error"
              @click="removeSelectedAlerts"
            >
              <v-icon
                left
                small
              >
                link_off
              </v-icon>
              Remove from Incident
            </v-btn>
          </v-toolbar>

          <v-divider />

          <!-- Linked Alerts Table directly beneath header with pagination bar at the bottom -->
          <v-data-table
            v-model="selectedAlerts"
            :headers="alertHeaders"
            :items="filteredAlerts"
            :rows-per-page-items="[10, 25, 50, 100]"
            item-key="id"
            select-all
          >
            <template #items="props">
              <tr>
                <td>
                  <v-checkbox
                    v-model="props.selected"
                    primary
                    hide-details
                  />
                </td>
                <td class="text-no-wrap">
                  <span :class="['label', 'label-' + props.item.severity.toLowerCase()]">{{ props.item.severity | capitalize }}</span>
                </td>
                <td class="text-no-wrap">
                  {{ props.item.status | capitalize }}
                </td>
                <td class="text-no-wrap">
                  {{ formatTimestamp(props.item.lastReceiveTime) }}
                </td>
                <td class="text-no-wrap">
                  {{ props.item.duplicateCount }}
                </td>
                <td class="text-no-wrap">
                  {{ props.item.customer || (props.item.attributes && props.item.attributes.location) || '—' }}
                </td>
                <td class="text-no-wrap">
                  {{ (props.item.service || []).join(', ') }}
                </td>
                <td class="text-no-wrap">
                  <router-link :to="'/alert/' + props.item.id">
                    {{ props.item.resource }}
                  </router-link>
                </td>
                <td class="text-no-wrap">
                  {{ props.item.event }}
                </td>
                <td>{{ props.item.text }}</td>
              </tr>
            </template>
          </v-data-table>
        </v-tab-item>

        <!-- HISTORY TAB -->
        <v-tab-item>
          <div class="pa-3">
            <v-timeline dense>
              <v-timeline-item
                v-for="entry in reversedHistory"
                :key="entry.id"
                small
                color="primary"
              >
                <v-card
                  flat
                  class="pa-2 grey lighten-5"
                >
                  <div class="caption grey--text">
                    <strong>{{ (entry.type || '').toUpperCase() }}</strong> • {{ entry.user }} •
                    {{ formatTimestamp(entry.updateTime) }}
                  </div>
                  <div class="body-1 mt-1">
                    {{ entry.text }}
                  </div>
                </v-card>
              </v-timeline-item>
            </v-timeline>
          </div>
        </v-tab-item>
      </v-tabs>
    </v-card>

    <div
      v-else
      class="text-xs-center pa-5"
    >
      <v-progress-circular
        v-if="isLoading"
        indeterminate
        color="primary"
      />
      <div v-else>
        Incident not found.
      </div>
    </div>

    <!-- Add Note Dialog (guarded against double submit) -->
    <v-dialog
      v-model="noteDialog"
      max-width="500px"
    >
      <v-form @submit.prevent="submitNote">
        <v-card>
          <v-card-title class="title">
            Add Note
          </v-card-title>
          <v-card-text>
            <v-textarea
              v-model="noteText"
              label="Note"
              rows="3"
              autofocus
            />
          </v-card-text>
          <v-card-actions>
            <v-spacer />
            <v-btn
              flat
              :disabled="submittingNote"
              @click="noteDialog = false"
            >
              {{ $t('Cancel') }}
            </v-btn>
            <v-btn
              type="submit"
              color="primary"
              :loading="submittingNote"
              :disabled="submittingNote || !noteText.trim()"
            >
              Save Note
            </v-btn>
          </v-card-actions>
        </v-card>
      </v-form>
    </v-dialog>

    <!-- Link Alerts Dialog -->
    <v-dialog
      v-model="linkDialog"
      max-width="720px"
    >
      <v-card>
        <v-card-title class="title">
          <incident-icon
            :size="20"
            class="mr-2 primary--text"
          />
          Link Alerts
          <v-spacer />
          <v-btn
            icon
            @click="linkDialog = false"
          >
            <v-icon>close</v-icon>
          </v-btn>
        </v-card-title>
        <v-card-text>
          <v-text-field
            v-model="linkSearch"
            label="Search alerts"
            prepend-inner-icon="search"
            clearable
            @input="fetchLinkableAlerts"
          />
          <v-data-table
            v-model="alertsToLink"
            :headers="linkHeaders"
            :items="linkableAlerts"
            :loading="loadingLinkable"
            item-key="id"
            select-all
            hide-actions
          >
            <template #items="props">
              <tr>
                <td>
                  <v-checkbox
                    v-model="props.selected"
                    primary
                    hide-details
                  />
                </td>
                <td><span :class="['label', 'label-' + props.item.severity.toLowerCase()]">{{ props.item.severity | capitalize }}</span></td>
                <td>{{ props.item.resource }}</td>
                <td>{{ props.item.event }}</td>
                <td>{{ props.item.text }}</td>
              </tr>
            </template>
          </v-data-table>
        </v-card-text>
        <v-card-actions>
          <v-spacer />
          <v-btn
            flat
            @click="linkDialog = false"
          >
            {{ $t('Cancel') }}
          </v-btn>
          <v-btn
            color="primary"
            :disabled="!alertsToLink.length"
            @click="confirmLinkAlerts"
          >
            Link Selected ({{ alertsToLink.length }})
          </v-btn>
        </v-card-actions>
      </v-card>
    </v-dialog>
  </div>
</template>

<script>
import moment from 'moment'
import AlertsApi from '@/services/api/alert.service'
import IncidentIcon from '@/components/lib/IncidentIcon.vue'

export default {
  name: 'IncidentDetail',
  components: {
    IncidentIcon
  },
  props: {
    id: {
      type: String,
      required: true
    }
  },
  data: () => ({
    activeTab: 0,
    editing: false,
    editForm: { title: '', severity: 'indeterminate', assignee: null },
    severities: ['critical', 'major', 'minor', 'warning', 'indeterminate', 'normal', 'ok', 'cleared'],
    selectedAlerts: [],
    noteDialog: false,
    noteText: '',
    submittingNote: false,
    noteBannerDismissed: false,
    timeRange: null,
    linkDialog: false,
    linkSearch: '',
    linkableAlerts: [],
    alertsToLink: [],
    loadingLinkable: false,
    alertHeaders: [
      { text: 'Severity', value: 'severity' },
      { text: 'Status', value: 'status' },
      { text: 'Last Received', value: 'lastReceiveTime' },
      { text: 'Dupl.', value: 'duplicateCount' },
      { text: 'Customer / Location', value: 'customer' },
      { text: 'Service', value: 'service' },
      { text: 'Resource', value: 'resource' },
      { text: 'Event', value: 'event' },
      { text: 'Description', value: 'text' }
    ],
    linkHeaders: [
      { text: 'Severity', value: 'severity', sortable: false },
      { text: 'Resource', value: 'resource', sortable: false },
      { text: 'Event', value: 'event', sortable: false },
      { text: 'Description', value: 'text', sortable: false }
    ]
  }),
  computed: {
    incident() {
      return this.$store.state.incidents.incident || {}
    },
    cleanUuid() {
      return String(this.incident.id || '').replace(/\/+/g, '')
    },
    externalId() {
      const attrs = this.incident.attributes || {}
      return this.incident.externalId || attrs.externalId || attrs.external_id || ''
    },
    isLoading() {
      return this.$store.state.incidents.isLoading
    },
    latestNote() {
      const notes = this.incident.notes || []
      return notes.length ? notes[notes.length - 1] : null
    },
    reversedHistory() {
      return (this.incident.history || []).slice().reverse()
    },
    filteredAlerts() {
      const alerts = this.incident.alerts || []
      const hoursMap = { '1h': 1, '2h': 2 }
      if (!this.timeRange || !hoursMap[this.timeRange]) return alerts
      const cutoff = moment.utc().subtract(hoursMap[this.timeRange], 'hours')
      return alerts.filter(a => moment.utc(a.lastReceiveTime).isAfter(cutoff))
    },
    assigneeNames() {
      const set = new Set(this.$store.getters['incidents/getAssignees'] || [])
      const users = (this.$store.state.users && this.$store.state.users.users) || []
      users.forEach(u => {
        if (u.name) set.add(u.name)
        else if (u.login) set.add(u.login)
      })
      return Array.from(set).sort()
    }
  },
  watch: {
    id() {
      this.loadIncident()
    }
  },
  mounted() {
    this.loadIncident()
  },
  methods: {
    formatTimestamp(iso) {
      if (!iso) return '—'
      return moment.utc(iso).local().format('ddd D MMM, YYYY HH:mm:ss')
    },
    relativeTime(iso) {
      if (!iso) return ''
      return moment.utc(iso).fromNow()
    },
    dismissLatestNote(val) {
      if (val) return
      const note = this.latestNote
      this.noteBannerDismissed = true
      if (note && note.id && this.incident && this.incident.id) {
        this.$store.dispatch('incidents/deleteNote', [this.incident.id, note.id]).catch(() => {})
      }
    },
    loadIncident() {
      this.$store.dispatch('incidents/getIncident', this.id).then(() => {
        this.noteBannerDismissed = false
      })
    },
    toggleEdit() {
      this.editing = !this.editing
      if (this.editing) {
        this.editForm = {
          title: this.incident.title || '',
          severity: this.incident.severity || 'indeterminate',
          assignee: this.incident.assignee || null
        }
      }
    },
    saveEdit() {
      const payload = {
        title: this.editForm.title,
        severity: this.editForm.severity,
        assignee: this.editForm.assignee || null
      }
      this.$store.dispatch('incidents/updateIncident', [this.incident.id, payload]).then(() => {
        this.editing = false
        this.loadIncident()
      })
    },
    runAction(action) {
      this.$store
        .dispatch('incidents/actionIncident', [this.incident.id, { action, closeAlerts: true, syncAlerts: true }])
        .then(() => this.loadIncident())
    },
    submitNote() {
      const text = (this.noteText || '').trim()
      if (this.submittingNote || !text) return
      this.submittingNote = true
      this.$store
        .dispatch('incidents/addNote', [this.incident.id, text])
        .then(() => {
          this.noteText = ''
          this.noteDialog = false
          this.noteBannerDismissed = false
        })
        .finally(() => {
          this.submittingNote = false
        })
    },
    removeSelectedAlerts() {
      const ids = this.selectedAlerts.map(a => a.id)
      if (!ids.length) return
      this.$store.dispatch('incidents/removeAlerts', [this.incident.id, ids]).then(() => {
        this.selectedAlerts = []
        this.loadIncident()
      })
    },
    openLinkAlertsDialog() {
      this.alertsToLink = []
      this.linkSearch = ''
      this.linkDialog = true
      this.fetchLinkableAlerts()
    },
    fetchLinkableAlerts() {
      this.loadingLinkable = true
      const params = { status: ['open', 'ack'], 'page-size': 50 }
      if (this.linkSearch) params.q = this.linkSearch
      AlertsApi.getAlerts(params)
        .then(res => {
          const existingIds = new Set((this.incident.alerts || []).map(a => a.id))
          this.linkableAlerts = (res.alerts || []).filter(a => !existingIds.has(a.id))
        })
        .finally(() => {
          this.loadingLinkable = false
        })
    },
    confirmLinkAlerts() {
      const ids = this.alertsToLink.map(a => a.id)
      if (!ids.length) return
      this.$store.dispatch('incidents/linkAlerts', [this.incident.id, ids]).then(() => {
        this.linkDialog = false
        this.loadIncident()
      })
    },
    confirmDelete() {
      if (!confirm('Delete this incident and unlink all alerts?')) return
      this.$store.dispatch('incidents/deleteIncident', this.incident.id).then(() => {
        this.$router.push('/incidents')
      })
    }
  }
}
</script>

<style scoped>
.incident-header-block {
  background: #fff;
}
.metadata-stack > div {
  line-height: 1.6;
}
.outlined-tags-box {
  max-width: 720px;
}
.readonly-tags-fieldset {
  border: 1px solid rgba(0, 0, 0, 0.24);
  border-radius: 4px;
  padding: 6px 12px 8px 12px;
  min-height: 44px;
  cursor: default;
}
.readonly-tag-chip {
  cursor: default;
}
.font-mono {
  font-family: monospace;
}
.status-open { background-color: #f5824a; }
.status-ack { background-color: #f9a825; color: #1a1a1a; }
.status-shelved { background-color: #1976d2; }
.status-closed { background-color: #2e7d32; }
</style>
