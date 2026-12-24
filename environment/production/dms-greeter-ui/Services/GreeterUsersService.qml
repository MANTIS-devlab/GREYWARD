pragma Singleton

import QtQuick
import Quickshell
import qs.Common

Singleton {
    id: root

    readonly property string greetCfgDir: Quickshell.env("DMS_GREET_CFG_DIR") || "/var/cache/dms-greeter"
    readonly property string usersCacheDir: greetCfgDir + "/users"

    property var users: []
    property var usernames: []
    property var profileImageMap: ({})
    property bool loaded: false

    Component.onCompleted: _loadUsers()

    function displayName(username) {
        const u = _findUser(username);
        if (!u)
            return username || "";
        const gecos = (u.gecos || "").trim();
        return gecos.length > 0 ? gecos : username;
    }

    function optionLabel(username) {
        const label = displayName(username);
        return label !== username ? label : username;
    }

    function hasSyncedTheme(username) {
        if (!username)
            return false;
        return syncedThemePaths[username] === true;
    }

    property var syncedThemePaths: ({})

    function userCacheDir(username) {
        if (!username)
            return "";
        return usersCacheDir + "/" + username;
    }

    function homeDir(username) {
        const u = _findUser(username);
        return u ? (u.home || "") : "";
    }

    function syncedSettingsPath(username) {
        const dir = userCacheDir(username);
        return dir ? dir + "/settings.json" : "";
    }

    function _findUser(name) {
        for (let i = 0; i < users.length; i++) {
            if (users[i].username === name)
                return users[i];
        }
        return null;
    }

    function _loadUsers() {
        Proc.runCommand("greeterUsersService-loadUsers", ["sh", "-c", "getent passwd | awk -F: '$3>=1000 && $3<60000 && $1!=\"nobody\" && $7!~/(nologin|false)$/ && $6!=\"/var/empty\" {print $1\":\"$3\":\"$5\":\"$6\":\"$7}'"], (output, exitCode) => {
            const lines = (output || "").trim().split("\n").filter(l => l.length > 0);
            const list = [];
            const names = [];
            for (let i = 0; i < lines.length; i++) {
                const parts = lines[i].split(":");
                if (parts.length < 5)
                    continue;
                const username = parts[0];
                list.push({
                    username,
                    uid: parseInt(parts[1], 10),
                    gecos: (parts[2] || "").split(",")[0],
                    home: parts[3] || "",
                    shell: parts[4] || ""
                });
                names.push(username);
            }
            list.sort((a, b) => a.username.localeCompare(b.username));
            names.sort((a, b) => a.localeCompare(b));
            root.users = list;
            root.usernames = names;
            root.loaded = true;
            _loadProfiles(list);
        }, 0);
    }

    function profileImageSource(username) {
        const path = username && profileImageMap[username];
        if (typeof path !== "string" || !path.startsWith("/"))
            return "";
        return "file://" + path.split("/").map(part => encodeURIComponent(part)).join("/");
    }

    function _loadProfiles(accounts) {
        if (!accounts.length)
            return;
        // Keep account data in argv. A slow home must not delay local themes.
        const themes = ["sh", "-c", 'base=$1; shift; for user do if [ -f "$base/$user/settings.json" ]; then printf "%s\\n" "$user"; fi; done', "themes", usersCacheDir];
        const icons = ["sh", "-c", `
            base=$1; shift
            while [ "$#" -ge 2 ]; do
                user=$1; home=$2; shift 2
                dir=$base/$user
                for file in "$dir/profile.jpg" "$dir/profile.jpeg" "$dir/profile.png" "$dir/profile.webp" "/var/lib/AccountsService/icons/$user" "$home/.face" "$home/.face.icon"; do
                    if [ -f "$file" ] && [ -r "$file" ]; then
                        printf '%s:%s\\n' "$user" "$file"
                        break
                    fi
                done
            done
        `, "icons", usersCacheDir];
        for (const account of accounts) {
            themes.push(account.username);
            icons.push(account.username, account.home);
        }
        Proc.runCommand("greeterUsersService-syncedThemes", themes, (output, exitCode) => {
            const map = Object.create(null);
            for (const name of (output || "").split("\n"))
                if (name)
                    map[name] = true;
            root.syncedThemePaths = map;
        }, 0);
        Proc.runCommand("greeterUsersService-profileIcons", icons, (output, exitCode) => {
            const map = Object.create(null);
            for (const line of (output || "").split("\n")) {
                const end = line.indexOf(":");
                if (end > 0)
                    map[line.substring(0, end)] = line.substring(end + 1);
            }
            root.profileImageMap = map;
        }, 0);
    }
}
