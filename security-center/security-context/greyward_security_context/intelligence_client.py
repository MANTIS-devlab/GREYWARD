"""Fixed read-only provider; unavailable evidence stays unavailable."""
import json
def snapshot(filters=None):
    try:
        import dbus
        import dbus.mainloop
        bus=dbus.SystemBus(private=True, mainloop=dbus.mainloop.NULL_MAIN_LOOP)
        bus.set_exit_on_disconnect(False)
        try:
            proxy=dbus.Interface(bus.get_object('systems.mantis.greyward.Intelligence1','/systems/mantis/greyward/Intelligence1',introspect=False),'systems.mantis.greyward.Intelligence1')
            value=json.loads(str(proxy.GetSnapshot(json.dumps(filters or {}),timeout=3)))
            if value.get('schema')!='greyward.intelligence/v1':raise ValueError('Unsupported intelligence schema')
            return value
        finally:bus.close()
    except Exception:
        return {'schema':'greyward.intelligence/v1','sensor':{'state':'UNAVAILABLE','detail':'The local behavioral evidence provider is unavailable.'},'events':[],'incidents':[]}


def review_file(filters, receipt):
    """Join only an explicit case selection, never enumerate files on refresh."""
    if set(filters) != {'file_event'}:
        return snapshot(filters)
    value = snapshot(filters)
    events = value.get('events', [])
    if len(events) != 1 or events[0].get('event_id') != filters['file_event']:
        return value
    link = events[0].get('file_link')
    if not isinstance(link, dict) or not str(link.get('path', '')).startswith('/home/'):
        return value
    try:
        info = json.loads(receipt(link['path']))
        current = info.get('validity') == 'VALID' and info.get('state') in ('THREAT', 'CLEAN')
        value['file_review'] = {
            'state': info['state'] if current else 'UNKNOWN',
            'validity': info.get('validity', 'UNKNOWN'),
            'scanned_at': info.get('scanned_at'),
        }
    except Exception:
        value['file_review'] = {'state': 'UNKNOWN', 'validity': 'UNAVAILABLE'}
    return value
