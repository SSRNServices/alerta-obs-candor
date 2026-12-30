<template>
  <div class="incident-detail-page pa-3">
    <v-card v-if="incident && incident.id">
      <!-- Top Action Bar -->
      <v-toolbar
        flat
        dense
        color="grey lighten-4"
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
          v-else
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
          @click="noteDialog = true"
        >
          <v-icon
            left
            small
          >
            note_add
          </v-icon>Add Note
        </v-btn>

        <v-btn
          small
          flat
          @click="copyCode"
        >
          <v-icon
            left
            small
          >
            content_copy
          </v-icon>{{ incident.incidentCode }}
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
            value="6h"
          >
            6H
          </v-btn>
          <v-btn
            flat
            small
            value="24h"
          >
            24H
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

      <!-- Dismissible Latest Note Banner -->
      <v-alert
        v-if="latestNote && !noteBannerDismissed"
        :value="true"
        type="info"
        dismissible
        class="ma-0"
        @input="noteBannerDismissed = true"
      >
        <strong>{{ latestNote.user }}:</strong> {{ latestNote.text }}
        <span class="ml-2 caption">({{ latestNote.createTime }})</span>
      </v-alert>

      <v-tabs
        v-model="activeTab"
        color="white"
        slider-color="primary"
      >
        <v-tab>DETAILS</v-tab>
        <v-tab>HISTORY ({{ (incident.history || []).length }})</v-tab>

        <!-- DETAILS TAB -->
        <v-tab-item>
          <div class="pa-3">
            <v-card
              outline
              class="pa-3 mb-3"
            >
              <div v-if="!editing">
                <v-layout
                  row
                  wrap
                  align-center
                >
                  <v-flex
                    xs12
                    sm8
                    class="d-flex align-center"
                  >
                    <incident-icon
                      :size="26"
                      class="mr-2 primary--text"
                    />
                    <div>
                      <div class="title">
                        <span class="incident-code-badge mr-2">{{ incident.incidentCode }}</span>
                        {{ incident.title }}
                      </div>
                      <div class="mt-1">
                        <span :class="['label', 'mr-2', 'status-' + incident.status]">{{ incident.status | capitalize }}</span>
                        <span :class="['label', 'label-' + (incident.severity || '').toLowerCase()]">{{ incident.severity | capitalize }}</span>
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
                    </div>
                  </v-flex>
                  <v-flex
                    xs12
                    sm4
                    class="text-sm-right"
                  >
                    <div class="caption grey--text">
                      Assignee
                    </div>
                    <div class="subheading font-weight-bold">
                      {{ incident.assignee || 'Unassigned' }}
                    </div>
                  </v-flex>
                </v-layout>

                <v-divider class="my-2" />
                <v-layout
                  row
                  wrap
                  class="caption"
                >
                  <v-flex
                    xs6
                    sm3
                  >
                    <strong>UUID:</strong> <span class="font-mono">{{ incident.id }}</span>
                  </v-flex>
                  <v-flex
                    xs6
                    sm3
                  >
                    <strong>Created:</strong> <date-time
                      :value="incident.createTime"
                      format="mediumDate"
                    />
                  </v-flex>
                  <v-flex
                    xs6
                    sm3
                  >
                    <strong>Updated:</strong> <date-time
                      :value="incident.updateTime"
                      format="mediumDate"
                    />
                  </v-flex>
                  <v-flex
                    xs6
                    sm3
                  >
                    <strong>Last Received:</strong> <date-time
                      :value="incident.lastReceiveTime"
                      format="mediumDate"
                    />
                  </v-flex>
                </v-layout>

                <div class="mt-2">
                  <strong class="caption mr-1">Tags:</strong>
                  <span
                    v-for="tag in incident.tags"
                    :key="tag"
                    class="label mr-1"
                  >{{ tag }}</span>
                  <span
                    v-if="!incident.tags || !incident.tags.length"
                    class="caption grey--text"
                  >None</span>
                </div>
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
                <v-combobox
                  v-model="editForm.tags"
                  :items="existingTags"
                  label="Incident Tags"
                  multiple
                  chips
                  deletable-chips
                  small-chips
                />
                <v-btn
                  color="primary"
                  small
                  @click="saveEdit"
                >
                  Save Changes
                </v-btn>
              </div>
            </v-card>

            <!-- Linked Alerts Sub-table -->
            <v-toolbar
              flat
              dense
              color="grey lighten-4"
              class="mb-2"
            >
              <v-toolbar-title class="subheading">
                Linked Alerts ({{ filteredAlerts.length }})
              </v-toolbar-title>
              <v-spacer />
              <v-btn
                v-if="selectedAlerts.length"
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
                REMOVE ({{ selectedAlerts.length }})
              </v-btn>
            </v-toolbar>

            <v-data-table
              v-model="selectedAlerts"
              :headers="alertHeaders"
              :items="filteredAlerts"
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
                  <td>{{ props.item.status | capitalize }}</td>
                  <td>
                    <date-time
                      :value="props.item.lastReceiveTime"
                      format="mediumDate"
                    />
                  </td>
                  <td>{{ props.item.duplicateCount }}</td>
                  <td>{{ props.item.customer || (props.item.attributes && props.item.attributes.location) || '—' }}</td>
                  <td>{{ (props.item.service || []).join(', ') }}</td>
                  <td>
                    <router-link :to="'/alert/' + props.item.id">
                      {{ props.item.resource }}
                    </router-link>
                  </td>
                  <td>{{ props.item.event }}</td>
                  <td>{{ props.item.text }}</td>
                </tr>
              </template>
            </v-data-table>
          </div>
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
                    <date-time
                      :value="entry.updateTime"
                      format="longDate"
                    />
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

    <!-- Add Note Dialog -->
    <v-dialog
      v-model="noteDialog"
      max-width="500px"
    >
      <v-card>
        <v-card-title class="title">
          Add Note
        </v-card-title>
        <v-card-text>
          <v-textarea
            v-model.trim="noteText"
            label="Note"
            rows="3"
            autofocus
          />
        </v-card-text>
        <v-card-actions>
          <v-spacer />
          <v-btn
            flat
            @click="noteDialog = false"
          >
            {{ $t('Cancel') }}
          </v-btn>
          <v-btn
            color="primary"
            :disabled="!noteText"
            @click="submitNote"
          >
            Save Note
          </v-btn>
        </v-card-actions>
      </v-card>
    </v-dialog>
  </div>
</template>

<script>
import moment from 'moment'
import DateTime from '@/components/lib/DateTime.vue'
import IncidentIcon from '@/components/lib/IncidentIcon.vue'

export default {
  name: 'IncidentDetail',
  components: {
    DateTime,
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
    editForm: { title: '', severity: 'indeterminate', assignee: null, tags: [] },
    severities: ['critical', 'major', 'minor', 'warning', 'indeterminate', 'normal', 'ok', 'cleared'],
    selectedAlerts: [],
    noteDialog: false,
    noteText: '',
    noteBannerDismissed: false,
    timeRange: null,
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
    ]
  }),
  computed: {
    incident() {
      return this.$store.state.incidents.incident || {}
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
      const hoursMap = { '1h': 1, '6h': 6, '24h': 24 }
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
    },
    existingTags() {
      const set = new Set(['sa', 'nsa'])
      ;(this.$store.getters['incidents/getTags'] || []).forEach(t => set.add(t))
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
          assignee: this.incident.assignee || null,
          tags: (this.incident.tags || []).slice()
        }
      }
    },
    saveEdit() {
      this.$store.dispatch('incidents/updateIncident', [this.incident.id, this.editForm]).then(() => {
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
      this.$store.dispatch('incidents/addNote', [this.incident.id, this.noteText]).then(() => {
        this.noteText = ''
        this.noteDialog = false
        this.loadIncident()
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
    confirmDelete() {
      if (!confirm('Delete this incident and unlink all alerts?')) return
      this.$store.dispatch('incidents/deleteIncident', this.incident.id).then(() => {
        this.$router.push('/incidents')
      })
    },
    copyCode() {
      if (navigator.clipboard) {
        navigator.clipboard.writeText(this.incident.incidentCode)
      }
      this.$store.dispatch('notifications/success', `Copied ${this.incident.incidentCode}`)
    }
  }
}
</script>

<style scoped>
.incident-code-badge {
  font-family: monospace;
  font-size: 12px;
  font-weight: 700;
  color: #1565c0;
  background: #e3f2fd;
  padding: 2px 6px;
  border-radius: 3px;
}
.font-mono {
  font-family: monospace;
}
.status-open { background-color: #f5824a; }
.status-ack { background-color: #f9a825; color: #1a1a1a; }
.status-shelved { background-color: #1976d2; }
.status-closed { background-color: #2e7d32; }
</style>
