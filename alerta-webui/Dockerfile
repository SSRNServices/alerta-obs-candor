# Multi-stage build for customized alerta-webui v8.9.0 with first-class Incidents UI
FROM node:24-alpine AS build-stage
RUN apk add --no-cache git
WORKDIR /app

# Clone upstream alerta-webui v8.9.0 and install dependencies
RUN git clone --depth 1 --branch v8.9.0 https://github.com/alerta/alerta-webui.git . \
    && npm install

# Overlay our customized Incident files (does NOT touch Dashboard.vue)
COPY alerta-webui/src/ /app/src/

# Build production Vue/Vuetify bundle
RUN npm run build

# Production Nginx stage
FROM nginx:stable-alpine AS production-stage
COPY --from=build-stage /app/dist /usr/share/nginx/html
COPY nginx/default.conf /etc/nginx/conf.d/default.conf
COPY config/custom.css /etc/nginx/custom.css

EXPOSE 80

HEALTHCHECK --interval=15s --timeout=5s --retries=5 --start-period=10s \
    CMD wget -qO- http://127.0.0.1/api/config >/dev/null 2>&1 || exit 1

CMD ["nginx", "-g", "daemon off;"]
