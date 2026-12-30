<template>
  <v-dialog
    :value="value"
    max-width="640px"
    persistent
    @input="$emit('input', $event)"
  >
    <v-card>
      <v-card-title class="headline primary white--text py-2 px-3">
        <incident-icon
          :size="22"
          class="mr-2"
        />
        <span>{{ $t('AddToIncident') }} ({{ alerts.length }} {{ $t('selected') }})</span>
        <v-spacer />
        <v-btn
          icon
          dark
          @click="close"
        >
          <v-icon>close</v-icon>
        </v-btn>
      </v-card-title>

      <v-tabs
        v-model="activeTab"
        grow
        color="grey lighten-4"
        slider-color="primary"
      >
        <v-tab>{{ $t('CreateNewIncident') }}</v-tab>
        <v-tab>{{ $t('AddToExistingIncident') }}</v-tab>
      </v-tabs>

      <v-card-text class="pt-3">
        <v-alert
          v-if="errorMessage"
          type="error"
          :value="true"
          class="mb-3"
        >
          {{ errorMessage }}
        </v-alert>

        <div v-if="activeTab === 0">
          <v-text-field
            v-model.trim="title"
            :label="$t('Title')"
            required
            outline
            autofocus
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
                v-model="severity"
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
                v-model="assignee"
                :items="assigneeOptions"
                :label="$t('Assignee')"
                clearable
              />
            </v-flex>
          </v-layout>

          <div class="mb-3">
            <v-text-field
              v-model="tagInput"
              :label="$t('IncidentTags')"
              hint="Type a tag and press Enter"
              persistent-hint
              @keydown.enter.prevent="addTag"
            />
            <div
              v-if="tags.length"
              class="mt-1"
            >
              <v-chip
                v-for="tag in tags"
                :key="tag"
                small
                close
                class="mr-1 mb-1"
                @input="removeTag(tag)"
              >
                {{ tag }}
              </v-chip>
            </div>
          </div>

          <v-textarea
            v-model.trim="note"
            :label="$t('InitialNote')"
            rows="2"
            auto-grow
          />
        </div>

        <div v-else>
          <v-autocomplete
            v-model="selectedIncidentId"
            :items="activeIncidentOptions"
            item-text="label"
            item-value="id"
            :label="$t('SelectIncident')"
            :loading="loadingIncidents"
            clearable
            prepend-inner-icon="search"
          >
            <template #item="{ item }">
              <v-list-tile-content>
                <v-list-tile-title>
                  <strong class="mr-2">{{ item.incidentCode }}</strong>
                  {{ item.title }}
                </v-list-tile-title>
                <v-list-tile-sub-title>
                  {{ item.status.toUpperCase() }} • {{ item.severity }} • {{ item.alertCount }} alert(s)
                  <span v-if="item.assignee"> • {{ item.assignee }}</span>
                </v-list-tile-sub-title>
              </v-list-tile-content>
            </template>
          </v-autocomplete>
        </div>
      </v-card-text>

      <v-divider />
      <v-card-actions class="px-3 py-2">
        <v-spacer />
        <v-btn
          flat
          @click="close"
        >
          {{ $t('Cancel') }}
        </v-btn>
        <v-btn
          color="primary"
          :loading="submitting"
          :disabled="activeTab === 1 && !selectedIncidentId"
          @click="submit"
        >
          {{ activeTab === 0 ? $t('CreateIncident') : $t('LinkToIncident') }}
        </v-btn>
      </v-card-actions>
    </v-card>
  </v-dialog>
</template>

<script>
import IncidentIcon from '@/components/lib/IncidentIcon.vue'
import IncidentsApi from '@/services/api/incident.service'

export default {
  name: 'IncidentAssignDialog',
  components: {
    IncidentIcon
  },
  props: {
    value: {
      type: Boolean,
      default: false
    },
    alerts: {
      type: Array,
      default: () => []
    }
  },
  data: () => ({
    activeTab: 0,
    title: '',
    severity: 'critical',
    assignee: null,
    tags: [],
    tagInput: '',
    note: '',
    selectedIncidentId: null,
    activeIncidents: [],
    loadingIncidents: false,
    submitting: false,
    errorMessage: '',
    severities: ['critical', 'major', 'minor', 'warning', 'indeterminate', 'normal', 'ok', 'cleared']
  }),
  computed: {
    assigneeOptions() {
      const names = new Set(this.$store.getters['incidents/getAssignees'] || [])
      const users = (this.$store.state.users && this.$store.state.users.users) || []
      users.forEach(u => {
        if (u.name) names.add(u.name)
        else if (u.login) names.add(u.login)
      })
      return Array.from(names).sort()
    },
    activeIncidentOptions() {
      return this.activeIncidents.map(i => ({
        ...i,
        label: `[${i.incidentCode}] ${i.title} (${i.status}, ${i.alertCount} alerts)`
      }))
    }
  },
  watch: {
    value(open) {
      if (open) {
        this.initForm()
        this.fetchActiveIncidents()
      }
    }
  },
  methods: {
    initForm() {
      this.errorMessage = ''
      this.activeTab = 0
      this.tags = []
      this.tagInput = ''
      this.note = ''
      this.selectedIncidentId = null
      const primary = this.alerts[0]
      if (primary) {
        this.title = `${primary.resource}: ${primary.text || primary.event}`
        this.severity = primary.severity || 'indeterminate'
      } else {
        this.title = ''
        this.severity = 'indeterminate'
      }
      this.assignee = this.$store.getters['auth/getUsername'] || null
    },
    fetchActiveIncidents() {
      this.loadingIncidents = true
      IncidentsApi.getIncidents({ status: ['open', 'ack'], 'page-size': 100 })
        .then(res => {
          this.activeIncidents = res.incidents || []
        })
        .catch(() => {
          this.activeIncidents = []
        })
        .finally(() => {
          this.loadingIncidents = false
        })
    },
    addTag() {
      const parts = String(this.tagInput || '')
        .split(',')
        .map(t => t.trim())
        .filter(Boolean)
      parts.forEach(tag => {
        if (!this.tags.includes(tag)) {
          this.tags.push(tag)
        }
      })
      this.tagInput = ''
    },
    removeTag(tag) {
      this.tags = this.tags.filter(t => t !== tag)
    },
    close() {
      this.$emit('input', false)
    },
    submit() {
      this.errorMessage = ''
      if (this.activeTab === 0 && this.tagInput && this.tagInput.trim()) {
        this.addTag()
      }
      const alertIds = this.alerts.map(a => a.id)
      if (!alertIds.length) {
        this.errorMessage = 'Please select at least one alert.'
        return
      }

      const payload =
        this.activeTab === 1
          ? { alertIds, incidentId: this.selectedIncidentId }
          : {
            alertIds,
            title: this.title,
            severity: this.severity,
            assignee: this.assignee || null,
            tags: this.tags,
            note: this.note
          }

      if (this.activeTab === 0 && !payload.title) {
        this.errorMessage = 'Title is required.'
        return
      }

      this.submitting = true
      this.$store
        .dispatch('incidents/assignAlertsToIncident', payload)
        .then(res => {
          const inc = res.incident || {}
          this.$store.dispatch('notifications/showSnackbar', {
            type: 'success',
            text: `Linked ${res.linked || alertIds.length} alert(s) to incident ${inc.incidentCode || ''}`,
            action: 'OPEN',
            to: `/incidents/${inc.id}`,
            timeout: 6000
          })
          this.$store.dispatch('alerts/updateSelected', [])
          this.$store.dispatch('alerts/getAlerts')
          this.close()
        })
        .catch(err => {
          this.errorMessage = (err && (err.message || err.toString())) || 'Failed to assign alerts to incident.'
        })
        .finally(() => {
          this.submitting = false
        })
    }
  }
}
</script>
