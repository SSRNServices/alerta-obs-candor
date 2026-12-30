from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple, Union
from uuid import UUID, uuid4

from flask import g, has_request_context

from alerta.app import db
from alerta.database.base import Query
from alerta.models.alert import Alert
from alerta.utils.format import DateTime
from alerta.utils.response import absolute_url

JSON = Dict[str, Any]

VALID_SEVERITIES = {'critical', 'major', 'minor', 'warning', 'indeterminate', 'cleared', 'normal', 'ok'}
VALID_STATUSES = {'open', 'ack', 'shelved', 'closed'}
VALID_HISTORY_TYPES = {
    'new', 'update', 'severity', 'status', 'assign', 'tags', 'attributes',
    'open', 'ack', 'unack', 'shelve', 'unshelve', 'close',
    'alerts_linked', 'alert_unlinked', 'note', 'dismiss',
}


def compute_incident_code(incident_id: str) -> str:
    return str(incident_id).replace('-', '').lower()[:8]


def _resolve_actor(user: Optional[str] = None) -> str:
    if user:
        return str(user)
    if has_request_context():
        return getattr(g, 'login', None) or 'system'
    return 'system'


def _validate_uuid(raw_id: Optional[str]) -> str:
    if not raw_id:
        return str(uuid4())
    try:
        return str(UUID(str(raw_id)))
    except (ValueError, TypeError, AttributeError):
        raise ValueError(f'Invalid incident UUID: {raw_id!r}')


def _make_history_entry(
    *,
    change_type: str,
    status: str,
    severity: str,
    assignee: Optional[str],
    text: str,
    user: Optional[str] = None,
    update_time: Optional[datetime] = None,
) -> Dict[str, Any]:
    now = update_time or datetime.utcnow()
    entry_type = change_type if change_type in VALID_HISTORY_TYPES else 'update'
    return {
        'id': str(uuid4()),
        'type': entry_type,
        'status': status,
        'severity': severity,
        'assignee': assignee,
        'text': text or '',
        'user': _resolve_actor(user),
        'updateTime': DateTime.iso8601(now),
    }


def _make_note_entry(*, text: str, user: Optional[str] = None, create_time: Optional[datetime] = None, note_id: Optional[str] = None) -> Dict[str, Any]:
    now = create_time or datetime.utcnow()
    return {
        'id': note_id or str(uuid4()),
        'text': text,
        'user': _resolve_actor(user),
        'createTime': DateTime.iso8601(now),
    }


class Incident:

    def __init__(self, title: str, **kwargs) -> None:
        clean_title = (title or '').strip()
        if not clean_title:
            raise ValueError('Missing mandatory value for "title"')

        incident_id = _validate_uuid(kwargs.get('id'))
        severity = (kwargs.get('severity') or 'indeterminate').strip().lower()
        if severity not in VALID_SEVERITIES:
            raise ValueError(f"Invalid severity '{severity}'. Must be one of: {', '.join(sorted(VALID_SEVERITIES))}")

        status = (kwargs.get('status') or 'open').strip().lower()
        if status not in VALID_STATUSES:
            raise ValueError(f"Invalid status '{status}'. Must be one of: {', '.join(sorted(VALID_STATUSES))}")

        tags = kwargs.get('tags') if kwargs.get('tags') is not None else []
        if not isinstance(tags, list):
            raise ValueError('tags must be a list')

        attributes = kwargs.get('attributes') if kwargs.get('attributes') is not None else {}
        if not isinstance(attributes, dict):
            raise ValueError('attributes must be a JSON object')

        now = datetime.utcnow()
        self.id: str = incident_id
        self.incident_code: str = (kwargs.get('incident_code') or compute_incident_code(incident_id)).lower()
        self.title: str = clean_title
        self.severity: str = severity
        self.status: str = status
        self.assignee: Optional[str] = kwargs.get('assignee')
        self.tags: List[str] = [str(t).strip() for t in tags if str(t).strip()]
        self.attributes: Dict[str, Any] = dict(attributes)
        self.create_time: datetime = kwargs.get('create_time') or now
        self.update_time: datetime = kwargs.get('update_time') or now
        self.last_receive_time: datetime = kwargs.get('last_receive_time') or now
        self.alert_count: int = int(kwargs.get('alert_count') or 0)
        self.history: List[Dict[str, Any]] = list(kwargs.get('history') or [])
        self.notes: List[Dict[str, Any]] = list(kwargs.get('notes') or [])

    @classmethod
    def parse(cls, json_data: JSON) -> 'Incident':
        if not isinstance(json_data, dict):
            raise ValueError('Request body must be a JSON object')
        if 'tags' in json_data and json_data['tags'] is not None and not isinstance(json_data['tags'], list):
            raise ValueError('tags must be a list')
        if 'attributes' in json_data and json_data['attributes'] is not None and not isinstance(json_data['attributes'], dict):
            raise ValueError('attributes must be a JSON object')

        return Incident(
            id=json_data.get('id'),
            incident_code=json_data.get('incidentCode'),
            title=json_data.get('title', ''),
            severity=json_data.get('severity') or 'indeterminate',
            status=json_data.get('status') or 'open',
            assignee=json_data.get('assignee'),
            tags=json_data.get('tags') or [],
            attributes=json_data.get('attributes') or {},
        )

    @property
    def serialize(self) -> Dict[str, Any]:
        now = datetime.utcnow()
        create_dt = self.create_time
        if create_dt and create_dt.tzinfo is not None:
            create_dt = create_dt.replace(tzinfo=None)
        duration = max(0, int((now - create_dt).total_seconds())) if create_dt else 0

        return {
            'id': self.id,
            'incidentCode': self.incident_code,
            'href': absolute_url('/incident/' + self.id),
            'title': self.title,
            'severity': self.severity,
            'status': self.status,
            'assignee': self.assignee,
            'tags': self.tags,
            'attributes': self.attributes,
            'createTime': DateTime.iso8601(self.create_time) if self.create_time else None,
            'updateTime': DateTime.iso8601(self.update_time) if self.update_time else None,
            'lastReceiveTime': DateTime.iso8601(self.last_receive_time) if self.last_receive_time else None,
            'duration': duration,
            'alertCount': self.alert_count,
            'history': self.history,
            'notes': self.notes,
        }

    def __repr__(self) -> str:
        return f'Incident(id={self.id!r}, code={self.incident_code!r}, title={self.title!r}, severity={self.severity!r}, status={self.status!r})'

    @classmethod
    def from_document(cls, doc: Dict[str, Any]) -> 'Incident':
        return Incident(
            id=str(doc['id']) if doc.get('id') else None,
            incident_code=doc.get('incidentCode') or doc.get('incident_code'),
            title=doc.get('title', ''),
            severity=doc.get('severity') or 'indeterminate',
            status=doc.get('status') or 'open',
            assignee=doc.get('assignee'),
            tags=list(doc.get('tags') or []),
            attributes=dict(doc.get('attributes') or {}),
            create_time=doc.get('createTime') or doc.get('create_time'),
            update_time=doc.get('updateTime') or doc.get('update_time'),
            last_receive_time=doc.get('lastReceiveTime') or doc.get('last_receive_time'),
            alert_count=doc.get('alertCount') or doc.get('alert_count') or 0,
            history=list(doc.get('history') or []),
            notes=list(doc.get('notes') or []),
        )

    @classmethod
    def from_record(cls, rec) -> 'Incident':
        return Incident(
            id=str(rec.id),
            incident_code=getattr(rec, 'incident_code', None),
            title=rec.title,
            severity=rec.severity,
            status=rec.status,
            assignee=rec.assignee,
            tags=list(rec.tags or []),
            attributes=dict(rec.attributes or {}),
            create_time=rec.create_time,
            update_time=rec.update_time,
            last_receive_time=rec.last_receive_time,
            alert_count=getattr(rec, 'alert_count', 0) or 0,
            history=list(rec.history or []),
            notes=list(rec.notes or []),
        )

    @classmethod
    def from_db(cls, r: Union[Dict, Tuple, None]) -> Optional['Incident']:
        if r is None:
            return None
        if isinstance(r, dict):
            return cls.from_document(r)
        return cls.from_record(r)

    def create(self, user: Optional[str] = None, initial_note: Optional[str] = None) -> 'Incident':
        now = datetime.utcnow()
        actor = _resolve_actor(user)
        self.create_time = now
        self.update_time = now
        self.last_receive_time = now
        self.history = [
            _make_history_entry(
                change_type='new',
                status=self.status,
                severity=self.severity,
                assignee=self.assignee,
                text=f'Incident created: {self.title}',
                user=actor,
                update_time=now,
            )
        ]
        self.notes = []
        if initial_note and initial_note.strip():
            note_entry = _make_note_entry(text=initial_note.strip(), user=actor, create_time=now)
            self.notes.append(note_entry)
            self.history.append(
                _make_history_entry(
                    change_type='note',
                    status=self.status,
                    severity=self.severity,
                    assignee=self.assignee,
                    text=initial_note.strip(),
                    user=actor,
                    update_time=now,
                )
            )
        return Incident.from_db(db.create_incident(self))

    @staticmethod
    def find_by_id(incident_id: str) -> Optional['Incident']:
        try:
            normalized = str(UUID(str(incident_id)))
        except (ValueError, TypeError, AttributeError):
            return None
        return Incident.from_db(db.get_incident(normalized))

    @staticmethod
    def find_all(query: Query = None, page: int = 1, page_size: int = 50) -> List['Incident']:
        return [Incident.from_db(rec) for rec in db.get_incidents(query, page=page, page_size=page_size)]

    @staticmethod
    def count(query: Query = None) -> int:
        return db.get_incidents_count(query)

    @staticmethod
    def get_counts_by_status(query: Query = None) -> Dict[str, int]:
        return db.get_incidents_counts_by_status(query)

    @staticmethod
    def get_counts_by_severity(query: Query = None) -> Dict[str, int]:
        return db.get_incidents_counts_by_severity(query)

    def get_alerts(self) -> List[Alert]:
        return [Alert.from_db(rec) for rec in db.get_incident_alerts(self.id)]

    def update(self, data: JSON, user: Optional[str] = None) -> 'Incident':
        now = datetime.utcnow()
        actor = _resolve_actor(user)
        updates: Dict[str, Any] = {}
        new_history: List[Dict[str, Any]] = []

        next_status = self.status
        next_severity = self.severity
        next_assignee = self.assignee

        if 'title' in data and data['title'] is not None:
            new_title = str(data['title']).strip()
            if not new_title:
                raise ValueError('title cannot be empty')
            if new_title != self.title:
                updates['title'] = new_title
                new_history.append(_make_history_entry(
                    change_type='update', status=next_status, severity=next_severity,
                    assignee=next_assignee, text=f'Title updated to: {new_title}', user=actor, update_time=now
                ))

        if 'severity' in data and data['severity'] is not None:
            new_sev = str(data['severity']).strip().lower()
            if new_sev not in VALID_SEVERITIES:
                raise ValueError(f"Invalid severity '{new_sev}'")
            if new_sev != self.severity:
                next_severity = new_sev
                updates['severity'] = new_sev
                new_history.append(_make_history_entry(
                    change_type='severity', status=next_status, severity=next_severity,
                    assignee=next_assignee, text=f'Severity changed from {self.severity} to {new_sev}', user=actor, update_time=now
                ))

        if 'status' in data and data['status'] is not None:
            new_st = str(data['status']).strip().lower()
            if new_st not in VALID_STATUSES:
                raise ValueError(f"Invalid status '{new_st}'")
            if new_st != self.status:
                next_status = new_st
                updates['status'] = new_st
                new_history.append(_make_history_entry(
                    change_type='status', status=next_status, severity=next_severity,
                    assignee=next_assignee, text=f'Status changed from {self.status} to {new_st}', user=actor, update_time=now
                ))

        if 'assignee' in data:
            raw_assignee = data['assignee']
            new_ass = str(raw_assignee).strip() if raw_assignee not in (None, '') else None
            if new_ass != self.assignee:
                next_assignee = new_ass
                updates['assignee'] = new_ass
                new_history.append(_make_history_entry(
                    change_type='assign', status=next_status, severity=next_severity,
                    assignee=next_assignee, text=f"Assigned to {new_ass or 'Unassigned'}", user=actor, update_time=now
                ))

        if 'tags' in data and data['tags'] is not None:
            if not isinstance(data['tags'], list):
                raise ValueError('tags must be a list')
            new_tags = [str(t).strip() for t in data['tags'] if str(t).strip()]
            if new_tags != self.tags:
                updates['tags'] = new_tags
                new_history.append(_make_history_entry(
                    change_type='tags', status=next_status, severity=next_severity,
                    assignee=next_assignee, text=f"Tags updated: {', '.join(new_tags) or '(none)'}", user=actor, update_time=now
                ))

        if 'attributes' in data and data['attributes'] is not None:
            if not isinstance(data['attributes'], dict):
                raise ValueError('attributes must be a JSON object')
            updates['attributes'] = data['attributes']
            new_history.append(_make_history_entry(
                change_type='attributes', status=next_status, severity=next_severity,
                assignee=next_assignee, text='Attributes updated', user=actor, update_time=now
            ))

        if not updates:
            return self

        return Incident.from_db(db.update_incident(self.id, updates, new_history=new_history, update_time=now))

    def _apply_alert_action(self, alert: Alert, action: str, text: str, timeout: int) -> None:
        try:
            alert.from_action(action, text=text, timeout=timeout)
        except Exception:
            fallback_status = {'ack': 'ack', 'unack': 'open', 'shelve': 'shelved', 'unshelve': 'open', 'close': 'closed'}.get(action)
            if fallback_status:
                alert.set_status(fallback_status, text=text, timeout=timeout)

    def action(
        self,
        action: str,
        text: str = '',
        timeout: int = 7200,
        close_alerts: bool = True,
        sync_alerts: bool = True,
        user: Optional[str] = None,
    ) -> 'Incident':
        act = (action or '').strip().lower()
        if act not in {'open', 'ack', 'unack', 'shelve', 'unshelve', 'close'}:
            raise ValueError(f"Invalid incident action '{action}'")

        now = datetime.utcnow()
        actor = _resolve_actor(user)
        target_status_map = {
            'open': 'open',
            'ack': 'ack',
            'unack': 'open',
            'shelve': 'shelved',
            'unshelve': 'open',
            'close': 'closed',
        }
        target_status = target_status_map[act]
        updates: Dict[str, Any] = {'status': target_status}
        if act == 'close' and close_alerts:
            updates['severity'] = 'normal'

        msg = text.strip() if text else f'Incident action: {act}'
        hist = [_make_history_entry(
            change_type=act,
            status=target_status,
            severity=updates.get('severity', self.severity),
            assignee=self.assignee,
            text=msg,
            user=actor,
            update_time=now,
        )]
        db.update_incident(self.id, updates, new_history=hist, update_time=now)

        # Propagate lifecycle actions to linked alerts
        if act == 'close' and close_alerts:
            for alert in self.get_alerts():
                if alert.status != 'closed':
                    self._apply_alert_action(alert, 'close', text=msg, timeout=timeout)
        elif act == 'ack' and sync_alerts:
            for alert in self.get_alerts():
                if alert.status == 'open':
                    self._apply_alert_action(alert, 'ack', text=msg, timeout=timeout)
        elif act == 'unack' and sync_alerts:
            for alert in self.get_alerts():
                if alert.status == 'ack':
                    self._apply_alert_action(alert, 'unack', text=msg, timeout=timeout)
        elif act == 'shelve' and sync_alerts:
            for alert in self.get_alerts():
                if alert.status in {'open', 'ack'}:
                    self._apply_alert_action(alert, 'shelve', text=msg, timeout=timeout)
        elif act == 'unshelve' and sync_alerts:
            for alert in self.get_alerts():
                if alert.status == 'shelved':
                    self._apply_alert_action(alert, 'unshelve', text=msg, timeout=timeout)
        # 'open' intentionally reopens incident status without automatically reopening closed alerts

        # Always re-fetch so bidirectional sync side effects are reflected in response
        return Incident.find_by_id(self.id) or self

    def link_alerts(self, alert_ids: List[str], user: Optional[str] = None) -> Tuple[int, 'Incident']:
        actor = _resolve_actor(user)
        now = datetime.utcnow()
        linked_count = db.link_alerts_to_incident(self.id, self.title, self.incident_code, alert_ids)
        if linked_count > 0:
            db.recalc_incident_last_receive_time(self.id)
            hist = [_make_history_entry(
                change_type='alerts_linked',
                status=self.status,
                severity=self.severity,
                assignee=self.assignee,
                text=f'Linked {linked_count} alert(s) to incident',
                user=actor,
                update_time=now,
            )]
            db.update_incident(self.id, {}, new_history=hist, update_time=now)
            db.sync_incident_on_alert_status(self.id)
        return linked_count, (Incident.find_by_id(self.id) or self)

    def unlink_alert(self, alert_id: str, user: Optional[str] = None) -> Tuple[bool, 'Incident']:
        removed_count, updated = self.unlink_alerts([alert_id], user=user)
        return (removed_count > 0), updated

    def unlink_alerts(self, alert_ids: List[str], user: Optional[str] = None) -> Tuple[int, 'Incident']:
        actor = _resolve_actor(user)
        now = datetime.utcnow()
        removed = db.unlink_alerts_from_incident(self.id, alert_ids)
        if removed > 0:
            db.recalc_incident_last_receive_time(self.id)
            hist = [_make_history_entry(
                change_type='alert_unlinked',
                status=self.status,
                severity=self.severity,
                assignee=self.assignee,
                text=f'Unlinked {removed} alert(s) from incident',
                user=actor,
                update_time=now,
            )]
            db.update_incident(self.id, {}, new_history=hist, update_time=now)
            db.sync_incident_on_alert_status(self.id)
        return removed, (Incident.find_by_id(self.id) or self)

    def add_note(self, text: str, user: Optional[str] = None) -> Tuple[Dict[str, Any], 'Incident']:
        clean_text = (text or '').strip()
        if not clean_text:
            raise ValueError('Note text cannot be empty')
        now = datetime.utcnow()
        actor = _resolve_actor(user)

        # Guard against rapid duplicate submissions (e.g. double-click / retry within 2 seconds)
        if self.notes:
            last_note = self.notes[-1]
            if (
                str(last_note.get('text') or '').strip() == clean_text
                and str(last_note.get('user') or '') == actor
                and last_note.get('createTime')
            ):
                try:
                    last_dt = DateTime.parse(last_note['createTime'])
                    if last_dt is not None:
                        last_naive = last_dt.replace(tzinfo=None)
                        if abs((now - last_naive).total_seconds()) < 2.0:
                            return last_note, self
                except Exception:
                    pass

        note_entry = _make_note_entry(text=clean_text, user=actor, create_time=now)
        hist_entry = _make_history_entry(
            change_type='note',
            status=self.status,
            severity=self.severity,
            assignee=self.assignee,
            text=clean_text,
            user=actor,
            update_time=now,
        )
        updated = db.update_incident(
            self.id,
            {},
            new_history=[hist_entry],
            new_notes=[note_entry],
            update_time=now,
        )
        return note_entry, (Incident.from_db(updated) or self)

    def delete_note(self, note_id: str, user: Optional[str] = None) -> Tuple[bool, 'Incident']:
        now = datetime.utcnow()
        actor = _resolve_actor(user)
        remaining = [n for n in self.notes if str(n.get('id')) != str(note_id)]
        if len(remaining) == len(self.notes):
            return False, self
        hist_entry = _make_history_entry(
            change_type='dismiss',
            status=self.status,
            severity=self.severity,
            assignee=self.assignee,
            text=f'Note {note_id} dismissed',
            user=actor,
            update_time=now,
        )
        updated = db.update_incident(
            self.id,
            {'notes': remaining},
            new_history=[hist_entry],
            update_time=now,
        )
        return True, (Incident.from_db(updated) or self)

    def delete(self) -> bool:
        return bool(db.delete_incident(self.id))
