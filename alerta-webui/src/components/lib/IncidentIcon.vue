<template>
  <svg
    :width="size"
    :height="size"
    viewBox="0 0 24 24"
    fill="none"
    stroke="currentColor"
    stroke-width="1.75"
    stroke-linecap="square"
    stroke-linejoin="miter"
    class="incident-icon-svg"
    aria-hidden="true"
  >
    <rect
      x="3"
      y="3"
      width="18"
      height="18"
      rx="0.8"
    />
    <line
      x1="12"
      y1="1.1"
      x2="12"
      y2="3"
    />
    <line
      x1="12"
      y1="21"
      x2="12"
      y2="22.9"
    />
    <line
      x1="1.1"
      y1="12"
      x2="3"
      y2="12"
    />
    <line
      x1="21"
      y1="12"
      x2="22.9"
      y2="12"
    />
    <line
      x1="3"
      y1="3"
      x2="1.6"
      y2="1.6"
    />
    <line
      x1="21"
      y1="3"
      x2="22.4"
      y2="1.6"
    />
    <line
      x1="3"
      y1="21"
      x2="1.6"
      y2="22.4"
    />
    <line
      x1="21"
      y1="21"
      x2="22.4"
      y2="22.4"
    />
    <rect
      x="6.5"
      y="6.5"
      width="7.2"
      height="7.2"
      rx="0.4"
    />
    <rect
      x="10.3"
      y="10.3"
      width="7.2"
      height="7.2"
      rx="0.4"
    />
  </svg>
</template>

<script>
export default {
  name: 'IncidentIcon',
  props: {
    size: {
      type: [Number, String],
      default: 20
    }
  }
}
</script>

<style scoped>
.incident-icon-svg {
  display: inline-block;
  vertical-align: middle;
  flex-shrink: 0;
}
</style>
