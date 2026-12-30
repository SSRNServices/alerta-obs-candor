FROM nginx:alpine

# Custom Observium Alerta Web UI overlay image (serves Excitel-style Incidents SPA + Alerta proxy)
COPY nginx/default.conf /etc/nginx/conf.d/default.conf
COPY config/custom.css /etc/nginx/custom.css
COPY ui/assets/incidents.css /usr/share/nginx/html/assets/incidents.css
COPY ui/assets/incidents.js /usr/share/nginx/html/assets/incidents.js

EXPOSE 80

HEALTHCHECK --interval=15s --timeout=5s --retries=5 --start-period=10s \
    CMD wget -qO- http://127.0.0.1/api/config >/dev/null 2>&1 || exit 1
