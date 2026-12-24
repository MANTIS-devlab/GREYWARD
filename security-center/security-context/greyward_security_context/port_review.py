"""Unprivileged review. The only argument is an opaque current request ID."""
import concurrent.futures
import grp
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import tempfile

from .notice_copy import local
from .port_events import QBIT, block_title, recent

APP_ID = 'org.qbittorrent.qBittorrent'


def available_port(exclude=None):
    # Probe the same port for both transports, without starting a listener.
    for _ in range(8):
        try:
            with socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp:
                tcp.bind(('0.0.0.0', 0))
                number = tcp.getsockname()[1]
                udp.bind(('0.0.0.0', number))
                if 1024 <= number <= 65535 and number != exclude:
                    return number
        except OSError:
            continue
    raise ValueError(local('No available port could be verified. Try again later.', "Aucun port disponible n’a pu être vérifié. Réessayez plus tard."))


def profile():
    return Path.home()/'.var/app'/APP_ID/'config/qBittorrent/qBittorrent.conf'


def read_profile(file):
    # No caller-controlled path. Refuse redirected or shared configuration.
    if file.resolve(strict=True) != file:
        raise ValueError(local('The qBittorrent profile is redirected. Change the port in its settings.', "Le profil qBittorrent est redirigé. Modifiez le port dans les paramètres de l’application."))
    with os.fdopen(os.open(file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
        info = os.fstat(stream.fileno())
        if (info.st_uid != os.getuid() or not stat.S_ISREG(info.st_mode)
                or info.st_nlink != 1 or info.st_mode & 0o022):
            raise ValueError(local('Check the ownership of the qBittorrent profile.', "Vérifiez le propriétaire et les droits du profil qBittorrent."))
        data = stream.read(1024 * 1024 + 1)
        if len(data) > 1024 * 1024 or b'\x00' in data:
            raise ValueError(local('Unrecognized qBittorrent profile.', "Profil qBittorrent non reconnu."))
        return data


def changed_profile(data, old, new):
    # Preserve the interface, VPN, port forwarding settings and all other bytes.
    lines = data.splitlines(keepends=True)
    section = None
    positions = []
    for index, line in enumerate(lines):
        if line.startswith(b'['):
            section = line.strip()
        if section == b'[BitTorrent]' and line.startswith(b'Session\\Port='):
            positions.append(index)
    expected = b'Session\\Port=' + str(old).encode()
    if len(positions) != 1 or lines[positions[0]].rstrip(b'\r\n') != expected:
        raise ValueError(local('The listening port has changed. Check qBittorrent settings.', "Le port d’écoute a changé. Vérifiez les paramètres de qBittorrent."))
    lines[positions[0]] = lines[positions[0]].replace(expected, b'Session\\Port=' + str(new).encode())
    return b''.join(lines)


def switch_port(row, new):
    if (row['kind'] != 'bind' or row['path'] != QBIT or not recent([row], os.getuid())
            or not 1024 <= new <= 65535 or new == row['port']):
        raise ValueError(local('This request has expired or changed.', "Cette demande a expiré ou a changé."))
    running = subprocess.run(['/usr/bin/flatpak', 'ps', '--columns=application'],
                             check=True, capture_output=True, timeout=4, text=True)
    if APP_ID in running.stdout:
        raise ValueError(local('Quit qBittorrent completely, then try again here.', "Quittez complètement qBittorrent, puis réessayez ici."))
    file = profile()
    original = read_profile(file)
    changed = changed_profile(original, row['port'], new)
    with socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp:
        tcp.bind(('0.0.0.0', new))
        udp.bind(('0.0.0.0', new))
        fd, tmp = tempfile.mkstemp(dir=file.parent)
        try:
            with os.fdopen(fd, 'wb') as stream:
                stream.write(changed)
                stream.flush()
                os.fsync(stream.fileno())
            if read_profile(file) != original:
                raise ValueError(local('Settings changed. Review the current port again.', "Les paramètres ont changé. Vérifiez à nouveau le port."))
            os.replace(tmp, file)
            directory = os.open(file.parent, os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            Path(tmp).unlink(missing_ok=True)
    if read_profile(file) != changed:
        raise ValueError(local('Could not confirm the new port. Check qBittorrent settings.', "Le nouveau port n’a pas pu être confirmé. Vérifiez les paramètres de qBittorrent."))
    return local(f'Port {new} saved. Reopen qBittorrent to use it. No firewall rules changed.', f"Port {new} enregistré. Rouvrez qBittorrent pour l’utiliser. Les règles du pare-feu restent inchangées.")


def current(ref):
    from .intelligence_client import snapshot
    listeners = snapshot({'view':'port_requests'}).get('listeners', [])
    for row in recent(listeners, os.getuid()):
        if row.get('ref') == ref:
            return row
    from .user_bus import network_summary
    rows = network_summary().get('port_requests', [])
    for row in recent(rows, os.getuid()):
        if row.get('ref') == ref:
            return row
    raise ValueError(local('This request expired or is no longer available. Retry the action in the app.', "Demande expirée ou indisponible. Réessayez dans l’application."))


def allow(row):
    from .user_bus import _network_rules_call as call
    if current(row['ref']).get('generation') != row.get('generation') or not row.get('generation'):
        raise ValueError(local('The application changed. Retry the connection.', "L’application a changé. Relancez la connexion."))
    listing = call('GetRules', '{"provider":"application"}')
    if not listing.get('ok') or not listing.get('capabilities', {}).get('edit'):
        raise ValueError(local('An administrator and an available network policy service are required.', "Un administrateur et un service de stratégie réseau disponible sont nécessaires."))
    preview = call('Preview', json.dumps({'provider':'application', 'revision':listing['revision'],
                  'commands':[{'operation':'allow_port', 'ref':row['ref']}]}))
    if not preview.get('ok'):
        raise ValueError(preview.get('detail') or local('The block changed. Retry the connection.', "Le blocage a changé. Relancez la connexion."))
    change = preview['changes'][0]['rule']
    token = json.dumps({'transaction':preview['transaction']})
    if not (change['path'] == row['path'] and change['uid'] == os.getuid()
            and change['lifetime'] == '15m' and change['action'] == 'allow'
            and change['ports'] == [[row['port'], row['port']]]
            and change['protocols'] == [row['protocol']]
            and change['host_generation'] == row['generation']
            and change['destinations'] == [{'kind':'ip','value':row['ip']}]):
        call('Cancel', token)
        raise ValueError(local('The reviewed scope changed. No permission was requested.', "La portée de la règle a changé. Aucune autorisation n’a été demandée."))
    saved = call('Apply', token, 120)
    if not saved.get('ok') or saved.get('state') != 'SAVED':
        raise ValueError(saved.get('detail') or local('Permission not confirmed. Check Network security.', "Autorisation non confirmée. Vérifiez la rubrique Sécurité réseau."))
    return local('Temporary rule saved. Retry the connection. You can revoke it under Network security.', "Règle temporaire enregistrée. Relancez la connexion. Vous pouvez retirer cette règle dans Sécurité réseau.")


def main(args):
    if os.getuid() == 0 or len(args) != 1 or not re.fullmatch('port-[a-f0-9]{32}', args[0]):
        raise SystemExit(64)
    import gi
    gi.require_version('Gtk','4.0')
    from gi.repository import Gtk, GLib
    from .notification_router import open_route
    app = Gtk.Application(application_id='systems.mantis.greyward.portreview.r' + args[0][5:])
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)

    def launch(app):
        if app.get_active_window():
            app.get_active_window().present()
            return
        window = Gtk.ApplicationWindow(application=app, title=local('GREYWARD · Network access', "GREYWARD · Accès réseau"))
        window.set_default_size(488, -1)
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=14)
        for edge in ('start','end','top','bottom'):
            getattr(box,'set_margin_'+edge)(24)
        window.set_child(box)

        def label(style):
            widget = Gtk.Label(xalign=0, wrap=True, max_width_chars=55)
            widget.set_wrap_mode(2)
            widget.add_css_class(style)
            box.append(widget)
            return widget

        label('dim-label').set_text(local('GREYWARD   /   NETWORK ACCESS', "GREYWARD   /   ACCÈS RÉSEAU"))
        title = label('title-2')
        title.set_text(local('Checking the blocked request…', "Vérification de la demande bloquée…"))
        detail = label('body')
        subject = label('monospace')
        subject.set_selectable(True)
        status = label('dim-label')
        buttons = Gtk.Box(spacing=10, halign=Gtk.Align.END)
        box.append(buttons)

        def button(text, callback):
            widget = Gtk.Button(label=text)
            widget.connect('clicked', lambda *_: callback())
            buttons.append(widget)
            return widget

        close = button(local('Keep blocked', "Garder bloqué"), window.close)
        window.set_default_widget(close)
        button(local('Network security', "Sécurité réseau"), lambda: open_route('network'))

        def run(task, done):
            buttons.set_sensitive(False)
            def complete(future):
                buttons.set_sensitive(True)
                if done is show:
                    title.set_text(local('Request unavailable', "Demande indisponible"))
                    close.set_label(local('Close', "Fermer"))
                try:
                    done(future.result())
                except ValueError as exc:
                    status.set_text(str(exc)[:320])
                except Exception:
                    status.set_text(local('Could not verify the result. Check the app and Network security before retrying.', "Résultat non confirmé. Vérifiez l’application et la rubrique Sécurité réseau avant de réessayer."))
                return False
            pool.submit(task).add_done_callback(lambda future: GLib.idle_add(complete, future))

        def show(row):
            close.set_label(local('Keep blocked', "Garder bloqué"))
            bind = row['kind'] == 'bind'
            title.set_text(block_title(bind))
            endpoint = '' if bind else '    ' + row['ip']
            subject.set_text(f"{row['path']}\n{row['protocol'].upper()} {row['port']}{endpoint}")
            def finish(message):
                status.set_text(message)
                confirm.set_visible(False)
                close.set_label(local('Close', "Fermer"))
            if bind:
                detail.set_text(local('SELinux denied a local listening port. Opening the firewall would not resolve this block.', "SELinux a refusé l’ouverture d’un port d’écoute local. Modifier le pare-feu ne résoudrait pas ce blocage."))
                try:
                    number = available_port(exclude=row['port'])
                except ValueError as exc:
                    status.set_text(str(exc))
                    return
                if row['path'] == QBIT:
                    status.set_text(local(f'Quit qBittorrent first. Only the listening port in its Flatpak profile will change to {number}.', f"Quittez d’abord qBittorrent. Seul le port d’écoute du profil Flatpak passera à {number}."))
                    confirm = button(local(f'Use port {number}', f"Utiliser le port {number}"), lambda: run(lambda: switch_port(current(row['ref']), number), finish))
                else:
                    status.set_text(local(f'Try {number} in the app’s listening port settings. If the port is fixed, an administrator must review its confinement policy.', f"Essayez le port {number} dans les paramètres d’écoute de l’application. Si ce port est imposé, un administrateur doit examiner les règles de confinement."))
                    button(local('Copy port', "Copier le port"), lambda: window.get_clipboard().set(str(number)))
            elif row.get('generation') and grp.getgrnam('wheel').gr_gid not in {os.getgid(), *os.getgroups()}:
                detail.set_text(local('An administrator must review this block. Share the application path, IP address and port shown above with them.', "Ce blocage nécessite un administrateur. Transmettez-lui le chemin de l’application, l’adresse IP et le port affichés ci-dessus."))
            elif row.get('generation'):
                detail.set_text(local('Allow this executable to retry this IP, protocol and port for 15 minutes on your account? This takes priority over a personal block. Administrator approval is required.', "Autoriser cet exécutable à se reconnecter à cette adresse IP avec ce protocole et ce port pendant 15 minutes pour votre compte ? Cette règle prime sur un blocage personnel. Un administrateur doit confirmer."))
                confirm = button(local('Allow for 15 min', "Autoriser 15 min"), lambda: run(lambda: allow(row), finish))
            else:
                detail.set_text(local('An existing protection rule applies or the application identity could not be verified. Check the block in Network security.', "Une règle de protection s’applique ou l’identité de l’application n’a pas pu être vérifiée. Consultez la rubrique Sécurité réseau."))
        window.present()
        run(lambda: current(args[0]), show)
    app.connect('activate', launch)
    app.run([])
    pool.shutdown(wait=False)
