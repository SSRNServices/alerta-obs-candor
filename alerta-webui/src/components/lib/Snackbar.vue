<template>
  <v-snackbar
    v-model="show"
    auto-height
    :color="snackbar.type"
    :timeout="snackbar.timeout"
  >
    {{ snackbar.text | capitalize }}
    <v-btn
      flat
      @click="onAction"
    >
      {{ snackbar.action }}
    </v-btn>
  </v-snackbar>
</template>

<script>
export default {
  data: () => ({
    show: false
  }),
  computed: {
    snackbar() {
      return this.$store.state.notifications.snackbars[0] || {}
    }
  },
  watch: {
    snackbar() {
      if (this.$store.getters['notifications/hasSnackbar']) {
        this.$nextTick(() => (this.show = true))
      }
    },
    show(val) {
      val || this.close()
    }
  },
  methods: {
    onAction() {
      const target = this.snackbar.to
      this.close()
      if (target) {
        this.$router.push(target)
      }
    },
    close() {
      this.show = false
      this.$store.dispatch('notifications/closeSnackbar')
    }
  }
}
</script>

<style></style>
