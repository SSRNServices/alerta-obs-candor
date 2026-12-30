from flask import current_app, g, jsonify, request
from flask_cors import cross_origin

from alerta.app import qb
from alerta.auth.decorators import permission
from alerta.exceptions import ApiError
from alerta.models.alert import Alert
from alerta.models.enums import Scope
from alerta.models.incident import Incident
from alerta.utils.paging import Page
from alerta.utils.response import absolute_url, jsonp

from . import api


def _actor():
    return getattr(g, 'login', None) or 'system'


@api.route('/incident', methods=['OPTIONS', 'POST'])
@cross_origin()
@permission(Scope.write_incidents)
@jsonp
def create_incident():
    data = request.get_json(silent=True) or {}
    try:
        incident = Incident.parse(data)
    except ValueError as e:
        raise ApiError(str(e), 400)

    initial_note = data.get('note') or data.get('text') or ''
    incident = incident.create(user=_actor(), initial_note=initial_note)

    alert_ids = data.get('alertIds') or []
    if alert_ids:
        if not isinstance(alert_ids, list):
            raise ApiError('alertIds must be a list', 400)
        _, incident = incident.link_alerts([str(a) for a in alert_ids if a], user=_actor())

    if incident:
        return (
            jsonify(status='ok', id=incident.id, incident=incident.serialize),
            201,
            {'Location': absolute_url(f'/incident/{incident.id}')},
        )
    raise ApiError('insert of incident failed', 500)


@api.route('/incidents', methods=['OPTIONS', 'GET'])
@cross_origin()
@permission(Scope.read_incidents)
@jsonp
def list_incidents():
    query = qb.incidents.from_params(request.args, customers=g.get('customers', None))
    total = Incident.count(query)
    paging = Page.from_params(request.args, total)
    incidents = Incident.find_all(query, page=paging.page, page_size=paging.page_size)
    status_counts = Incident.get_counts_by_status(query)
    severity_counts = Incident.get_counts_by_severity(query)

    return jsonify(
        status='ok',
        incidents=[i.serialize for i in incidents],
        total=total,
        page=paging.page,
        pageSize=paging.page_size,
        pages=paging.pages,
        more=paging.has_more,
        statusCounts=status_counts,
        severityCounts=severity_counts,
    )


@api.route('/incident/<incident_id>', methods=['OPTIONS', 'GET'])
@cross_origin()
@permission(Scope.read_incidents)
@jsonp
def get_incident(incident_id):
    incident = Incident.find_by_id(incident_id)
    if not incident:
        raise ApiError('not found', 404)

    alerts = incident.get_alerts()
    body = incident.serialize
    body['alerts'] = [a.serialize for a in alerts]
    return jsonify(status='ok', total=1, incident=body)


@api.route('/incident/<incident_id>', methods=['OPTIONS', 'PUT'])
@cross_origin()
@permission(Scope.write_incidents)
@jsonp
def update_incident(incident_id):
    incident = Incident.find_by_id(incident_id)
    if not incident:
        raise ApiError('not found', 404)

    data = request.get_json(silent=True) or {}
    if 'tags' in data:
        incoming_tags = data.pop('tags')
        if incoming_tags is not None:
            if not isinstance(incoming_tags, list):
                raise ApiError('Incident tags cannot be modified after creation', 400)
            normalized_incoming = sorted({str(t).strip() for t in incoming_tags if str(t).strip()})
            normalized_existing = sorted({str(t).strip() for t in (incident.tags or []) if str(t).strip()})
            if normalized_incoming != normalized_existing:
                raise ApiError('Incident tags cannot be modified after creation', 400)
    try:
        updated = incident.update(data, user=_actor())
    except ValueError as e:
        raise ApiError(str(e), 400)

    return jsonify(status='ok', incident=updated.serialize)


@api.route('/incident/<incident_id>/action', methods=['OPTIONS', 'POST'])
@cross_origin()
@permission(Scope.write_incidents)
@jsonp
def incident_action(incident_id):
    incident = Incident.find_by_id(incident_id)
    if not incident:
        raise ApiError('not found', 404)

    data = request.get_json(silent=True) or {}
    action = data.get('action')
    if not action:
        raise ApiError("must supply 'action' as json data", 400)

    text = data.get('text') or ''
    timeout = data.get('timeout', 7200)
    try:
        timeout = int(timeout) if timeout is not None else 7200
    except (ValueError, TypeError):
        timeout = 7200
    close_alerts = bool(data.get('closeAlerts', True))
    sync_alerts = bool(data.get('syncAlerts', True))

    try:
        updated = incident.action(
            action=action,
            text=text,
            timeout=timeout,
            close_alerts=close_alerts,
            sync_alerts=sync_alerts,
            user=_actor(),
        )
    except ValueError as e:
        raise ApiError(str(e), 400)

    return jsonify(status='ok', incident=updated.serialize)


@api.route('/incident/<incident_id>/alerts', methods=['OPTIONS', 'POST'])
@cross_origin()
@permission(Scope.write_incidents)
@jsonp
def link_alerts(incident_id):
    incident = Incident.find_by_id(incident_id)
    if not incident:
        raise ApiError('not found', 404)

    data = request.get_json(silent=True) or {}
    alert_ids = data.get('alertIds') or []
    if not isinstance(alert_ids, list) or not alert_ids:
        raise ApiError("must supply non-empty 'alertIds' list", 400)

    linked, updated = incident.link_alerts([str(a) for a in alert_ids if a], user=_actor())
    return jsonify(status='ok', linked=linked, incident=updated.serialize)


@api.route('/incident/<incident_id>/alerts/<alert_id>', methods=['OPTIONS', 'DELETE'])
@cross_origin()
@permission(Scope.write_incidents)
@jsonp
def unlink_alert(incident_id, alert_id):
    incident = Incident.find_by_id(incident_id)
    if not incident:
        raise ApiError('not found', 404)

    removed, updated = incident.unlink_alert(alert_id, user=_actor())
    if not removed:
        raise ApiError('alert not linked to incident', 404)
    return jsonify(status='ok', incident=updated.serialize)


@api.route('/incident/<incident_id>/alerts/remove', methods=['OPTIONS', 'POST'])
@cross_origin()
@permission(Scope.write_incidents)
@jsonp
def bulk_unlink_alerts(incident_id):
    incident = Incident.find_by_id(incident_id)
    if not incident:
        raise ApiError('not found', 404)

    data = request.get_json(silent=True) or {}
    alert_ids = data.get('alertIds') or []
    if not isinstance(alert_ids, list) or not alert_ids:
        raise ApiError("must supply non-empty 'alertIds' list", 400)

    removed, updated = incident.unlink_alerts([str(a) for a in alert_ids if a], user=_actor())
    return jsonify(status='ok', removed=removed, incident=updated.serialize)


@api.route('/incident/<incident_id>/note', methods=['OPTIONS', 'POST'])
@cross_origin()
@permission(Scope.write_incidents)
@jsonp
def add_incident_note(incident_id):
    incident = Incident.find_by_id(incident_id)
    if not incident:
        raise ApiError('not found', 404)

    data = request.get_json(silent=True) or {}
    text = (data.get('text') or data.get('note') or '').strip()
    if not text:
        raise ApiError("must supply 'text' or 'note'", 400)

    note, updated = incident.add_note(text, user=_actor())
    return jsonify(status='ok', id=note['id'], note=note, incident=updated.serialize), 201


@api.route('/incident/<incident_id>/note/<note_id>', methods=['OPTIONS', 'DELETE'])
@cross_origin()
@permission(Scope.write_incidents)
@jsonp
def delete_incident_note(incident_id, note_id):
    incident = Incident.find_by_id(incident_id)
    if not incident:
        raise ApiError('not found', 404)

    deleted, updated = incident.delete_note(note_id, user=_actor())
    if not deleted:
        raise ApiError('note not found', 404)
    return jsonify(status='ok', incident=updated.serialize)


@api.route('/incident/<incident_id>', methods=['OPTIONS', 'DELETE'])
@cross_origin()
@permission(Scope.delete_incidents)
@jsonp
def delete_incident(incident_id):
    incident = Incident.find_by_id(incident_id)
    if not incident:
        raise ApiError('not found', 404)

    if incident.delete():
        return jsonify(status='ok', id=incident.id)
    raise ApiError('delete failed', 500)


@api.route('/alerts/incident', methods=['OPTIONS', 'PUT'])
@cross_origin()
@permission(Scope.write_incidents)
@jsonp
def assign_alerts_to_incident():
    data = request.get_json(silent=True) or {}
    alert_ids = data.get('alertIds') or []
    if not isinstance(alert_ids, list) or not alert_ids:
        raise ApiError("must supply non-empty 'alertIds' list", 400)
    alert_ids = [str(a) for a in alert_ids if a]

    incident_id = data.get('incidentId')
    if incident_id:
        incident = Incident.find_by_id(incident_id)
        if not incident:
            raise ApiError('incident not found', 404)
        linked, updated = incident.link_alerts(alert_ids, user=_actor())
        return jsonify(status='ok', id=updated.id, linked=linked, incident=updated.serialize), 200

    # Create a new incident from selected alerts
    first_alert = None
    customers = g.get('customers', None)
    for aid in alert_ids:
        try:
            first_alert = Alert.find_by_id(aid, customers)
            if first_alert:
                break
        except Exception:
            continue

    default_title = ''
    default_severity = 'indeterminate'
    if first_alert:
        default_title = f'{first_alert.resource}: {first_alert.text or first_alert.event}'
        default_severity = first_alert.severity or 'indeterminate'

    payload = {
        'title': (data.get('title') or '').strip() or default_title or 'New Incident',
        'severity': data.get('severity') or default_severity,
        'status': data.get('status') or 'open',
        'assignee': data.get('assignee'),
        'tags': data.get('tags') or [],
        'attributes': data.get('attributes') or {},
    }
    try:
        incident = Incident.parse(payload)
    except ValueError as e:
        raise ApiError(str(e), 400)

    initial_note = data.get('note') or data.get('text') or ''
    incident = incident.create(user=_actor(), initial_note=initial_note)
    linked, updated = incident.link_alerts(alert_ids, user=_actor())

    return (
        jsonify(status='ok', id=updated.id, linked=linked, incident=updated.serialize),
        201,
        {'Location': absolute_url(f'/incident/{updated.id}')},
    )
