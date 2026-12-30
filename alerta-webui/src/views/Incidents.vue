<template>
  <div class="incidents-page pa-3">
    <v-card
      flat
      class="elevation-1"
    >
      <!-- Clean flat Excitel top bar: ADD INCIDENT left, Incident Owner + filter funnel right -->
      <v-toolbar
        flat
        dense
        color="white"
        class="incidents-topbar px-2"
      >
        <v-btn
          color="primary"
          small
          class="ma-0"
          @click="openCreateDialog"
        >
          {{ $t('AddIncident') }}
        </v-btn>
        <v-spacer />
        <v-autocomplete
          v-model="selectedOwner"
          :items="ownerItems"
          item-text="text"
          item-value="value"
          placeholder="Incident Owner"
          clearable
          hide-details
          single-line
          class="owner-filter mr-2"
          @change="applyOwnerFilter"
        />
        <v-btn
          icon
          small
          title="Refresh"
          @click="fetchIncidents"
        >
          <v-icon>refresh</v-icon>
        </v-btn>
        <v-btn
          icon
          small
          title="Filters"
          @click="filterDrawer = !filterDrawer"
        >
          <v-icon>filter_list</v-icon>
        </v-btn>
      </v-toolbar>

      <v-divider />

      <v-data-table
        :headers="headers"
        :items="incidents"
        :loading="isLoading"
        :pagination.sync="pagination"
        :total-items="total"
        :rows-per-page-items="[10, 25, 50, 100]"
        item-key="id"
        class="incidents-table"
      >
        <template #items="{ item }">
          <!-- Row line 1: Status | Severity | Last Received | Duration | Last Updated | Title | Alerts | Assignee | Actions -->
          <tr
            :class="['incident-row', { 'has-subrow': hasSubrow(item) }]"
            @click="openDetail(item.id)"
          >
            <td class="text-no-wrap">
              <span :class="['label', 'status-' + item.status]">{{ item.status | capitalize }}</span>
            </td>
            <td class="text-no-wrap">
              <span :class="['label', 'label-' + (item.severity || 'indeterminate').toLowerCase()]">{{ item.severity | capitalize }}</span>
            </td>
            <td class="text-no-wrap">
              {{ relativeTime(item.lastReceiveTime) }}
            </td>
            <td class="text-no-wrap font-mono">
              {{ liveDuration(item) }}
            </td>
            <td class="text-no-wrap">
              {{ relativeTime(item.updateTime) }}
            </td>
            <td class="incident-title-cell">
              <span class="font-weight-medium">{{ item.title }}</span>
              <v-chip
                v-if="item.attributes && item.attributes.allAlertsClosed"
                small
                color="green lighten-4"
                text-color="green darken-3"
                class="ml-2 my-0"
              >
                All alerts closed
              </v-chip>
            </td>
            <td class="text-no-wrap">
              <v-btn
                flat
                small
                color="primary"
                class="ma-0 px-2 text-lowercase"
                @click.stop="openAlertsQuickView(item)"
              >
                {{ item.alertCount }} {{ item.alertCount === 1 ? 'alert' : 'alerts' }}
              </v-btn>
            </td>
            <td class="assignee-cell">
              <span
                class="assignee-ellipsis"
                :title="item.assignee || 'Unassigned'"
              >
                {{ item.assignee || 'Unassigned' }}
              </span>
            </td>
            <td class="text-no-wrap">
              <v-btn
                v-if="item.status === 'closed'"
                icon
                small
                flat
                title="Reopen"
                class="ma-0"
                @click.stop="quickAction(item, 'open')"
              >
                <v-icon small>
                  refresh
                </v-icon>
              </v-btn>
              <v-btn
                v-else
                icon
                small
                flat
                title="Refresh"
                class="ma-0"
                @click.stop="fetchIncidents"
              >
                <v-icon small>
                  refresh
                </v-icon>
              </v-btn>
              <v-btn
                v-if="item.status === 'ack'"
                icon
                small
                flat
                title="Unack"
                class="ma-0"
                @click.stop="quickAction(item, 'unack')"
              >
                <v-icon small>
                  undo
                </v-icon>
              </v-btn>
              <v-btn
                v-else-if="item.status !== 'closed'"
                icon
                small
                flat
                title="Ack"
                class="ma-0"
                @click.stop="quickAction(item, 'ack')"
              >
                <v-icon small>
                  check
                </v-icon>
              </v-btn>
              <v-btn
                v-if="item.status !== 'closed'"
                icon
                small
                flat
                title="Close"
                class="ma-0"
                @click.stop="openCloseDialog(item)"
              >
                <v-icon small>
                  highlight_off
                </v-icon>
              </v-btn>
            </td>
          </tr>

          <!-- Row line 2: Latest note left (under Status->Last Updated) | Tags right (under Title->Actions) -->
          <tr
            v-if="hasSubrow(item)"
            class="incident-subrow"
            @click="openDetail(item.id)"
          >
            <td
              colspan="5"
              class="subrow-note-cell caption grey--text text--darken-2"
            >
              <template v-if="latestNote(item)">
                <strong>{{ latestNote(item).user }}:</strong> {{ latestNote(item).text }}
                <span class="grey--text">({{ compactAge(latestNote(item).createTime) }})</span>
              </template>
            </td>
            <td
              colspan="4"
              class="subrow-tags-cell"
            >
              <template v-if="item.tags && item.tags.length">
                <span class="caption grey--text text--darken-1 mr-1">Tags:</span>
                <span
                  v-for="tag in item.tags"
                  :key="tag"
                  class="label tag-pill mr-1"
                >{{ tag }}</span>
              </template>
            </td>
          </tr>
        </template>
      </v-data-table>
    </v-card>

    <!-- Right Filter Drawer -->
    <v-navigation-drawer
      v-model="filterDrawer"
      right
      temporary
      fixed
      width="320"
    >
      <v-toolbar
        flat
        dense
      >
        <v-toolbar-title>{{ $t('Filters') }}</v-toolbar-title>
        <v-spacer />
        <v-btn
          icon
          @click="filterDrawer = false"
        >
          <v-icon>close</v-icon>
        </v-btn>
      </v-toolbar>
      <v-divider />
      <div class="pa-3">
        <v-text-field
          v-model="searchText"
          :label="$t('Search')"
          prepend-inner-icon="search"
          clearable
          @input="debouncedSearch"
        />

        <div class="caption grey--text mb-1">
          {{ $t('Status') }}
        </div>
        <v-chip
          v-for="st in allStatuses"
          :key="st"
          :color="filterStatuses.includes(st) ? 'primary' : ''"
          :text-color="filterStatuses.includes(st) ? 'white' : ''"
          small
          class="mr-1 mb-1"
          @click="toggleStatusChip(st)"
        >
          {{ st | capitalize }}
        </v-chip>

        <div class="caption grey--text mt-3 mb-1">
          {{ $t('DateTime') }}
        </div>
        <v-btn-toggle
          v-model="datePreset"
          mandatory
          class="d-flex flex-wrap mb-2"
          @change="applyDatePreset"
        >
          <v-btn
            flat
            small
            value="latest"
          >
            Latest
          </v-btn>
          <v-btn
            flat
            small
            value="1h"
          >
            1h
          </v-btn>
          <v-btn
            flat
            small
            value="6h"
          >
            6h
          </v-btn>
          <v-btn
            flat
            small
            value="24h"
          >
            24h
          </v-btn>
          <v-btn
            flat
            small
            value="7d"
          >
            7d
          </v-btn>
          <v-btn
            flat
            small
            value="custom"
          >
            Custom
          </v-btn>
        </v-btn-toggle>

        <div v-if="datePreset === 'custom'">
          <v-text-field
            v-model="customFrom"
            type="datetime-local"
            label="From"
          />
          <v-text-field
            v-model="customTo"
            type="datetime-local"
            label="To"
          />
          <v-btn
            small
            color="primary"
            @click="applyCustomDates"
          >
            {{ $t('Apply') }}
          </v-btn>
        </div>

        <v-btn
          block
          flat
          class="mt-3"
          @click="resetFilters"
        >
          {{ $t('Reset') }}
        </v-btn>
      </div>
    </v-navigation-drawer>

    <!-- Create Incident Dialog -->
    <v-dialog
      v-model="createDialog"
      max-width="580px"
    >
      <v-card>
        <v-card-title class="title primary white--text py-2 px-3">
          <incident-icon
            :size="20"
            class="mr-2"
          />
          {{ $t('AddIncident') }}
        </v-card-title>
        <v-card-text class="pt-3">
          <v-text-field
            v-model.trim="newInc.title"
            :label="$t('Title')"
            required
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
                v-model="newInc.severity"
                :items="severities"
                :label="$t('Severity')"
              />
            </v-flex>
            <v-flex
              xs12
              sm6
              pl-sm-2
            >
              <v-combobox
                v-model="newInc.assignee"
                :items="assigneeNames"
                :label="$t('Assignee')"
                clearable
              />
            </v-flex>
          </v-layout>
          <v-combobox
            v-model="newInc.tags"
            :items="existingTags"
            :label="$t('IncidentTags')"
            multiple
            chips
            deletable-chips
            small-chips
          />
          <v-textarea
            v-model.trim="newInc.note"
            :label="$t('InitialNote')"
            rows="2"
          />
        </v-card-text>
        <v-card-actions>
          <v-spacer />
          <v-btn
            flat
            @click="createDialog = false"
          >
            {{ $t('Cancel') }}
          </v-btn>
          <v-btn
            color="primary"
            :disabled="!newInc.title"
            @click="submitCreate"
          >
            {{ $t('Save') }}
          </v-btn>
        </v-card-actions>
      </v-card>
    </v-dialog>

    <!-- Close Incident Dialog -->
    <v-dialog
      v-model="closeDialog"
      max-width="480px"
    >
      <v-card>
        <v-card-title class="title">
          {{ $t('Close') }} Incident
        </v-card-title>
        <v-card-text>
          <v-textarea
            v-model.trim="closeText"
            label="Resolution note (optional)"
            rows="2"
          />
          <v-checkbox
            v-model="closeAlertsAlso"
            label="Also close all linked alerts"
            hide-details
          />
        </v-card-text>
        <v-card-actions>
          <v-spacer />
          <v-btn
            flat
            @click="closeDialog = false"
          >
            {{ $t('Cancel') }}
          </v-btn>
          <v-btn
            color="success"
            @click="confirmClose"
          >
            {{ $t('Close') }}
          </v-btn>
        </v-card-actions>
      </v-card>
    </v-dialog>

    <!-- Linked Alerts Quick-View Dialog -->
    <v-dialog
      v-model="alertsDialog"
      max-width="860px"
    >
      <v-card>
        <v-card-title class="title">
          Linked Alerts — {{ quickIncident.title }}
          <v-spacer />
          <v-btn
            icon
            @click="alertsDialog = false"
          >
            <v-icon>close</v-icon>
          </v-btn>
        </v-card-title>
        <v-card-text>
          <v-data-table
            :headers="quickAlertHeaders"
            :items="quickIncidentAlerts"
            :loading="loadingQuickAlerts"
            hide-actions
          >
            <template #items="{ item }">
              <tr>
                <td>
                  <span :class="['label', 'label-' + item.severity.toLowerCase()]">{{ item.severity | capitalize }}</span>
                </td>
                <td>{{ item.status | capitalize }}</td>
                <td>
                  <router-link :to="'/alert/' + item.id">
                    {{ item.resource }}
                  </router-link>
                </td>
                <td>{{ item.event }}</td>
                <td>{{ item.text }}</td>
              </tr>
            </template>
          </v-data-table>
        </v-card-text>
      </v-card>
    </v-dialog>
  </div>
</template>

<script>
import debounce from 'lodash/debounce'
import moment from 'moment'
import IncidentIcon from '@/components/lib/IncidentIcon.vue'
import IncidentsApi from '@/services/api/incident.service'

export default {
  name: 'Incidents',
  components: {
    IncidentIcon
  },
  data: () => ({
    filterDrawer: false,
    searchText: '',
    filterStatuses: ['open', 'ack'],
    allStatuses: ['open', 'ack', 'shelved', 'closed'],
    selectedOwner: null,
    datePreset: 'latest',
    customFrom: '',
    customTo: '',
    nowTick: Date.now(),
    ticker: null,
    createDialog: false,
    newInc: { title: '', severity: 'critical', assignee: null, tags: [], note: '' },
    severities: ['critical', 'major', 'minor', 'warning', 'indeterminate', 'normal', 'ok', 'cleared'],
    closeDialog: false,
    closeTarget: null,
    closeText: '',
    closeAlertsAlso: true,
    alertsDialog: false,
    quickIncident: {},
    quickIncidentAlerts: [],
    loadingQuickAlerts: false,
    headers: [
      { text: 'Status', value: 'status' },
      { text: 'Severity', value: 'severity' },
      { text: 'Last Received', value: 'lastReceiveTime' },
      { text: 'Duration', value: 'createTime', sortable: false },
      { text: 'Last Updated', value: 'updateTime' },
      { text: 'Title', value: 'title' },
      { text: 'Alerts', value: 'alertCount' },
      { text: 'Assignee', value: 'assignee' },
      { text: 'Actions', value: 'actions', sortable: false }
    ],
    quickAlertHeaders: [
      { text: 'Severity', value: 'severity', sortable: false },
      { text: 'Status', value: 'status', sortable: false },
      { text: 'Resource', value: 'resource', sortable: false },
      { text: 'Event', value: 'event', sortable: false },
      { text: 'Description', value: 'text', sortable: false }
    ]
  }),
  computed: {
    incidents() {
      return this.$store.state.incidents.incidents || []
    },
    total() {
      return this.$store.state.incidents.total || 0
    },
    isLoading() {
      return this.$store.state.incidents.isLoading
    },
    pagination: {
      get() {
        return this.$store.state.incidents.pagination
      },
      set(val) {
        this.$store.dispatch('incidents/setPagination', val)
        this.fetchIncidents()
      }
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
    ownerItems() {
      return [
        { text: 'All', value: '' },
        { text: 'Unassigned', value: '__unassigned__' },
        ...this.assigneeNames.map(n => ({ text: n, value: n }))
      ]
    },
    existingTags() {
      const set = new Set(['sa', 'nsa'])
      ;(this.$store.getters['incidents/getTags'] || []).forEach(t => set.add(t))
      return Array.from(set).sort()
    }
  },
  created() {
    this.restoreFromHash()
    this.debouncedSearch = debounce(() => {
      this.$store.dispatch('incidents/setFilter', { text: this.searchText || null })
      this.syncHash()
      this.fetchIncidents()
    }, 300)
  },
  mounted() {
    this.fetchIncidents()
    this.ticker = setInterval(() => {
      this.nowTick = Date.now()
    }, 1000)
  },
  beforeDestroy() {
    if (this.ticker) clearInterval(this.ticker)
  },
  methods: {
    restoreFromHash() {
      const raw = (this.$route.hash || '').replace(/^#/, '')
      if (!raw) return
      const params = new URLSearchParams(raw)
      if (params.has('q')) this.searchText = params.get('q')
      if (params.has('status')) this.filterStatuses = params.get('status').split(',').filter(Boolean)
      if (params.has('assignee')) this.selectedOwner = params.get('assignee')
      if (params.has('range')) this.datePreset = params.get('range')
      this.$store.dispatch('incidents/setFilter', {
        text: this.searchText || null,
        status: this.filterStatuses,
        assignee: this.selectedOwner || null
      })
    },
    syncHash() {
      const params = new URLSearchParams()
      if (this.searchText) params.set('q', this.searchText)
      if (this.filterStatuses.length) params.set('status', this.filterStatuses.join(','))
      if (this.selectedOwner) params.set('assignee', this.selectedOwner)
      if (this.datePreset && this.datePreset !== 'latest') params.set('range', this.datePreset)
      const h = params.toString() ? '#' + params.toString() : ''
      if (this.$route.hash !== h) {
        this.$router.replace({ hash: h }).catch(() => {})
      }
    },
    fetchIncidents() {
      this.$store.dispatch('incidents/getIncidents')
    },
    applyOwnerFilter(val) {
      this.$store.dispatch('incidents/setFilter', { assignee: val || null })
      this.syncHash()
      this.fetchIncidents()
    },
    toggleStatusChip(st) {
      const idx = this.filterStatuses.indexOf(st)
      if (idx >= 0) this.filterStatuses.splice(idx, 1)
      else this.filterStatuses.push(st)
      this.$store.dispatch('incidents/setFilter', { status: this.filterStatuses.slice() })
      this.syncHash()
      this.fetchIncidents()
    },
    applyDatePreset(preset) {
      const map = { '1h': 1, '6h': 6, '24h': 24, '7d': 168 }
      if (preset === 'latest') {
        this.$store.dispatch('incidents/setFilter', { dateRange: [null, null] })
        this.syncHash()
        this.fetchIncidents()
      } else if (map[preset]) {
        const from = moment.utc().subtract(map[preset], 'hours').toISOString()
        this.$store.dispatch('incidents/setFilter', { dateRange: [from, null] })
        this.syncHash()
        this.fetchIncidents()
      }
    },
    applyCustomDates() {
      const from = this.customFrom ? moment(this.customFrom).utc().toISOString() : null
      const to = this.customTo ? moment(this.customTo).utc().toISOString() : null
      this.$store.dispatch('incidents/setFilter', { dateRange: [from, to] })
      this.fetchIncidents()
    },
    resetFilters() {
      this.searchText = ''
      this.filterStatuses = ['open', 'ack']
      this.selectedOwner = null
      this.datePreset = 'latest'
      this.$store.dispatch('incidents/setFilter', {
        text: null,
        status: ['open', 'ack'],
        assignee: null,
        dateRange: [null, null]
      })
      this.syncHash()
      this.fetchIncidents()
    },
    hasSubrow(item) {
      return Boolean(this.latestNote(item) || (item.tags && item.tags.length))
    },
    latestNote(item) {
      const notes = item.notes || []
      return notes.length ? notes[notes.length - 1] : null
    },
    relativeTime(iso) {
      if (!iso) return '—'
      return moment.utc(iso).from(moment.utc(this.nowTick))
    },
    compactAge(iso) {
      if (!iso) return ''
      const sec = Math.max(0, Math.floor((this.nowTick - moment.utc(iso).valueOf()) / 1000))
      if (sec < 60) return `${sec} sec. ago`
      if (sec < 3600) return `${Math.floor(sec / 60)} min. ago`
      if (sec < 86400) return `${Math.floor(sec / 3600)} hr. ago`
      const d = Math.floor(sec / 86400)
      return d === 1 ? '1 day ago' : `${d} days ago`
    },
    liveDuration(item) {
      const start = moment.utc(item.createTime).valueOf()
      const totalSec = Math.max(0, Math.floor((this.nowTick - start) / 1000))
      const h = String(Math.floor(totalSec / 3600)).padStart(2, '0')
      const m = String(Math.floor((totalSec % 3600) / 60)).padStart(2, '0')
      const s = String(totalSec % 60).padStart(2, '0')
      return `${h}:${m}:${s}`
    },
    openDetail(id) {
      this.$router.push(`/incidents/${String(id).replace(/\/+$/, '')}`)
    },
    openCreateDialog() {
      this.newInc = {
        title: '',
        severity: 'critical',
        assignee: this.$store.getters['auth/getUsername'] || null,
        tags: [],
        note: ''
      }
      this.createDialog = true
    },
    submitCreate() {
      this.$store
        .dispatch('incidents/createIncident', this.newInc)
        .then(res => {
          this.createDialog = false
          this.$store.dispatch('notifications/showSnackbar', {
            type: 'success',
            text: `Created incident ${res.incident.incidentCode}`,
            action: 'OPEN',
            to: `/incidents/${res.incident.id}`,
            timeout: 5000
          })
        })
    },
    quickAction(item, action) {
      this.$store
        .dispatch('incidents/actionIncident', [item.id, { action }])
        .then(() => this.fetchIncidents())
    },
    openCloseDialog(item) {
      this.closeTarget = item
      this.closeText = ''
      this.closeAlertsAlso = true
      this.closeDialog = true
    },
    confirmClose() {
      if (!this.closeTarget) return
      this.$store
        .dispatch('incidents/actionIncident', [
          this.closeTarget.id,
          { action: 'close', text: this.closeText, closeAlerts: this.closeAlertsAlso }
        ])
        .then(() => {
          this.closeDialog = false
          this.fetchIncidents()
        })
    },
    openAlertsQuickView(item) {
      this.quickIncident = item
      this.quickIncidentAlerts = []
      this.alertsDialog = true
      this.loadingQuickAlerts = true
      IncidentsApi.getIncident(item.id)
        .then(res => {
          this.quickIncidentAlerts = (res.incident && res.incident.alerts) || []
        })
        .finally(() => {
          this.loadingQuickAlerts = false
        })
    }
  }
}
</script>

<style scoped>
.owner-filter {
  max-width: 240px;
}
.incident-row {
  cursor: pointer;
}
.incident-row.has-subrow td {
  border-bottom: none !important;
}
.incident-subrow {
  cursor: pointer;
  background-color: #fafafa;
}
.incident-subrow td {
  height: auto !important;
  padding: 2px 12px 8px 12px !important;
  border-top: none !important;
  border-bottom: 1px solid #e0e0e0 !important;
}
.subrow-note-cell {
  white-space: normal !important;
  line-height: 1.3;
}
.subrow-tags-cell {
  white-space: normal !important;
}
.incident-title-cell {
  min-width: 240px;
  white-space: normal !important;
}
.assignee-cell {
  max-width: 150px;
}
.assignee-ellipsis {
  display: inline-block;
  max-width: 140px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  vertical-align: middle;
}
.tag-pill {
  background-color: #607d8b;
  color: #fff;
}
.font-mono {
  font-family: monospace;
}
.status-open { background-color: #f5824a; }
.status-ack { background-color: #f9a825; color: #1a1a1a; }
.status-shelved { background-color: #1976d2; }
.status-closed { background-color: #2e7d32; }
</style>
