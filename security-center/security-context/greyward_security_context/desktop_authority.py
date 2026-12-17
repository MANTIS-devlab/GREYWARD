"""One seat and fresh Polkit challenge per reviewed network operation."""
import grp
import pwd

import dbus

from greyward_security_context.network_rules import PolicyError


class DesktopAuthority:
    def peer(self, sender, admin=False):
        if not sender:
            raise PolicyError('Authenticated D-Bus sender is required.')
        uid = int(self.bus.get_unix_user(sender))
        if admin and uid != 0:
            user = pwd.getpwuid(uid)
            wheel = grp.getgrnam('wheel')
            if user.pw_gid != wheel.gr_gid and user.pw_name not in wheel.gr_mem:
                raise PolicyError('An administrator account is required.')
        return uid

    def authenticate(self, sender, uid, token, action, details, check):
        if self.peer(sender, True) != uid:
            raise PolicyError('The originating caller changed.')
        # Root already owns the underlying policy and is the explicit technical
        # maintenance authority. Desktop callers never inherit this path.
        if uid == 0:
            return
        # A worker's synchronous connection must not attach disconnect watches
        # to the service's GLib main context or terminate its process on close.
        bus = dbus.SystemBus(private=True, mainloop=dbus.mainloop.NULL_MAIN_LOOP)
        bus.set_exit_on_disconnect(False)
        try:
            login = dbus.Interface(bus.get_object('org.freedesktop.login1', '/org/freedesktop/login1'), 'org.freedesktop.login1.Manager')
            user_path = login.GetUser(dbus.UInt32(uid), timeout=5)
            props = dbus.Interface(bus.get_object('org.freedesktop.login1', user_path), 'org.freedesktop.DBus.Properties')
            def active_seat():
                if str(props.Get('org.freedesktop.login1.User', 'State', timeout=5)) != 'active':
                    raise PolicyError('An active local administrator session is required.')
                display = props.Get('org.freedesktop.login1.User', 'Display', timeout=5)
                if not display[0]:
                    raise PolicyError('A local desktop session is required.')
                session = dbus.Interface(bus.get_object('org.freedesktop.login1', display[1]), 'org.freedesktop.DBus.Properties')
                facts = session.GetAll('org.freedesktop.login1.Session', timeout=5)
                seat = facts.get('Seat') or ('', '')
                if (facts.get('Remote', True) or facts.get('LockedHint', True)
                        or not facts.get('Active') or not seat[0]
                        or (facts.get('User') or (-1,))[0] != uid):
                    raise PolicyError('An active, unlocked local desktop session is required.')
                return tuple(display), tuple(seat)

            reviewed_seat = active_seat()
            authority = dbus.Interface(bus.get_object('org.freedesktop.PolicyKit1', '/org/freedesktop/PolicyKit1/Authority'), 'org.freedesktop.PolicyKit1.Authority')
            self.authorizations[token] = authority
            subject = ('system-bus-name', {'name': dbus.String(sender, variant_level=1)})
            authorized, challenge, result_details = authority.CheckAuthorization(
                subject, action, details, dbus.UInt32(1), token, timeout=100)
            if not authorized or challenge or result_details.get('polkit.temporary_authorization_id'):
                raise PolicyError('Fresh authentication was cancelled or refused.')
            if self.peer(sender, True) != uid:
                raise PolicyError('The originating caller exited or changed.')
            check()
            if active_seat() != reviewed_seat:
                raise PolicyError('The desktop session changed. Review the request again.')
        finally:
            self.authorizations.pop(token, None)
            bus.close()
