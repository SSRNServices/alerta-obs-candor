FROM alerta/alerta-web:latest

# Copy patched Incident system files to a temporary staging directory
COPY alerta-server/alerta/ /tmp/alerta-overlay/

# Dynamically locate the virtualenv Python that actually owns `alerta` (alerta/alerta-web uses /venv/bin/python3),
# overlay all Incident files into its site-packages/alerta directory, verify schema.sql & imports, and clean up.
RUN set -eu; \
    PY=""; \
    for candidate in /venv/bin/python3 /venv/bin/python /app/venv/bin/python3 /opt/venv/bin/python3 "$(command -v python3 || true)"; do \
        if [ -n "$candidate" ] && [ -x "$candidate" ] && "$candidate" -c "import alerta" >/dev/null 2>&1; then \
            PY="$candidate"; \
            break; \
        fi; \
    done; \
    if [ -z "$PY" ]; then \
        FOUND_INIT="$(find / -path '*/site-packages/alerta/__init__.py' 2>/dev/null | head -n 1 || true)"; \
        if [ -z "$FOUND_INIT" ]; then \
            echo "ERROR: Could not locate installed alerta package in image" >&2; \
            exit 1; \
        fi; \
        ALERTA_DIR="$(dirname "$FOUND_INIT")"; \
        VENV_BIN="$(dirname "$(dirname "$(dirname "$(dirname "$ALERTA_DIR")")")")/bin/python3"; \
        if [ -x "$VENV_BIN" ]; then PY="$VENV_BIN"; else PY="python3"; fi; \
    else \
        ALERTA_DIR="$("$PY" -c "import os, alerta; print(os.path.dirname(alerta.__file__))")"; \
    fi; \
    echo "Using Python: $PY"; \
    echo "Patching alerta package at: $ALERTA_DIR"; \
    cp -a /tmp/alerta-overlay/. "$ALERTA_DIR/"; \
    rm -rf /tmp/alerta-overlay; \
    test -f "$ALERTA_DIR/sql/schema.sql"; \
    grep -q "CREATE TABLE IF NOT EXISTS incidents" "$ALERTA_DIR/sql/schema.sql"; \
    "$PY" -c "import alerta.models.incident, alerta.views.incidents; print('Incident backend imports OK')"
