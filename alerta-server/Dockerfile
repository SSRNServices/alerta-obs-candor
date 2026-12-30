FROM alerta/alerta-web:latest

# Copy patched Incident system files directly into the installed alerta package
COPY alerta-server/alerta/ /tmp/alerta-overlay/
RUN python3 -c "import os, shutil, alerta; dst = os.path.dirname(alerta.__file__); shutil.copytree('/tmp/alerta-overlay', dst, dirs_exist_ok=True); print('Patched alerta at:', dst)" \
    && rm -rf /tmp/alerta-overlay \
    && python3 -c "import alerta.models.incident, alerta.views.incidents; print('Incident backend imports OK')"

# Copy custom compiled WebUI dist built from alerta-webui/ (mounted/built via multi-stage if needed)
