import QtQuick
import QtQuick.Layouts
import Quickshell
import qs.Common
import qs.DCommon.Widgets
import "StatePalette.js" as Palette

// The taskbar, dashboard and verified DMS popup share a single action surface.
Rectangle {
    id: notice
    property var entry: ({})
    property var provider: null
    property bool fresh: false
    property bool popup: false
    signal closeRequested()
    readonly property bool light: Theme.isLightMode
    readonly property bool alert: entry.severity === "CRITICAL"
    readonly property bool clean: entry.scan_status === "CLEAN"
    readonly property string channel: entry.kind ?? ""
    readonly property bool decision: entry.severity === "ACTION"
    readonly property bool caution: entry.severity === "WARNING"
    readonly property color ink: alert || clean || caution ? Palette.color(alert ? "critical" : clean ? "positive" : "warning", light) : light ? "#344856" : "#D0DCE2"
    readonly property color paper: light ? "#F6F6F5" : "#1C1E20"
    readonly property color primary: light ? "#17191C" : "#F6F6F4"
    readonly property color secondary: light ? "#485156" : "#C0C5C9"
    readonly property bool french: Qt.locale().name.startsWith("fr")
    function local(en, fr) { return french ? fr : en; }
    // Only localize facts the provider explicitly categorized. Never rewrite a
    // device name, a finding, an error message or an arbitrary upstream title.
    readonly property var fileText: {
        if (!french || !entry.scan_subject) return null;
        const name = entry.scan_subject;
        if (channel === "malware" && entry.scan_status === "THREAT")
            return ["Menace détectée", name + " nécessite un examen dans Sécurité des fichiers."];
        if (channel !== "file-review") return null;
        switch (String(entry.id).split(":")[0]) {
        case "vault": return ["Fichier en quarantaine", name + " est isolé. Ne restaurez ce fichier que si vous lui faites confiance."];
        case "restored": return ["Copie restaurée pour examen", name + " reste non fiable. Retrouvez la copie dans Sécurité des fichiers."];
        case "exception": return ["Exception temporaire", name + " est autorisé pendant 24 h au maximum, jusqu’au prochain redémarrage."];
        }
        return null;
    }
    readonly property var sensorText: {
        if (!french || channel !== "sensor-start" || !["camera","microphone"].includes(entry.sensor)) return null;
        const app = entry.application && entry.application !== "Unidentified application" ? entry.application : "Une application";
        return entry.sensor === "camera" ? ["Caméra activée", app + " utilise votre caméra."] :
                                          ["Microphone activé", app + " utilise votre microphone."];
    }
    readonly property var localized: fileText ?? sensorText
    readonly property var labels: ({
        dismiss_incident:channel === "port-request" ? local("Keep blocked","Maintenir le blocage") : local("Dismiss","Fermer"), scan_options:local("Scan…","Analyser…"),
        open:channel === "port-request" ? local("Review access","Examiner l’accès") : local("Review", "Examiner"), cancel:local("Cancel","Annuler"),
        trust_once:local("Trust once","Autoriser une fois"), trust_always:local("Trust always","Toujours autoriser"),
        allow_day:local("Allow for 24 h","Autoriser 24 h"), quarantine:local("Quarantine","Isoler"),
        scan_system:local("Scan system","Analyser le système"), restore:local("Restore for review","Restaurer pour examen"),
        revoke:local("Undo exception","Retirer l’exception"), clear_clipboard:local("Clear clipboard","Vider le presse-papiers")
    })
    readonly property string section: ({
        usb:local("Device access","Périphériques"), malware:local("File security","Fichiers"),
        "scan-result":local("File scan","Analyse"), "file-review":local("File security","Fichiers"),
        "port-request":local("Network access","Accès réseau"),
        "application-security":local("App protection","Applications"), network:local("Network","Réseau"),
        behavioral:local("Threat analysis","Menaces"), clipboard:local("Privacy","Confidentialité"),
        "update-notice":local("Updates","Mises à jour"), "sensor-start":local("Privacy","Confidentialité"),
        recovery:local("Recovery","Récupération")
    })[channel] ?? "Protection"
    readonly property string glyph: ({
        "usb":"usb", "malware":"bug_report", "file-review":"policy", "scan-result":clean ? "verified" : "document_scanner",
        "port-request":"lan", "behavioral":"radar", "network":"lan", "application-security":"lock", "clipboard":"content_paste",
        "sensor-start":entry.sensor === "camera" ? "videocam" : "mic", "update-notice":"system_update",
        "recovery":"restore", "provider":entry.route === "network" ? "lan" : "shield"
    })[channel] ?? "security"
    readonly property string applicationIcon: {
        const name = String(entry.application || "").split("/").pop().replace(/\.desktop$/, "");
        if (!/^[\w. +@-]{1,100}$/.test(name)) return "";
        const desktop = DesktopEntries.heuristicLookup(name);
        const icon = desktop?.icon || name.toLowerCase();
        return /^[\w.+@-]{1,160}$/.test(icon) ? Quickshell.iconPath(icon, true) : "";
    }
    readonly property bool reviewing: ["PENDING", "VERIFYING", "INDETERMINATE"].includes(entry.operation)
    readonly property bool eligible: fresh && !entry.stale && !reviewing
    readonly property bool incident: channel === "behavioral" && !!provider?.incidentKey?.(entry)
    readonly property var actions: {
        if (channel === "port-request") return [{id:"open"}, {id:"dismiss_incident"}];
        if (incident) return [{id:"open"}, {id:"scan_options"}, {id:"dismiss_incident"}];
        const list = eligible ? (entry.responses ?? []).concat(entry.actions ?? []).filter(a => a.id !== "dismiss") : [];
        if (entry.route && !list.some(a => a.id === "open")) list.push({id:"open", label:qsTr("Review")});
        return list;
    }
    readonly property var confirmationText: ({
        allow_day:local("Allow only these exact contents for 24 hours or until restart? A changed file will need a new review.","Autoriser ce contenu exact pendant 24 h ou jusqu’au redémarrage ? Toute modification exigera un nouvel examen."),
        quarantine:local("Remove the original and keep a protected copy in quarantine?","Retirer le fichier d’origine et garder une copie en quarantaine ?"),
        restore:local("This file may still be dangerous. Create a separate copy for review without opening or trusting it?","Ce fichier peut rester dangereux. Créer une copie séparée sans l’ouvrir ni l’autoriser ?"),
        scan_system:local("Scan local system files now? This can take some time.","Analyser les fichiers du système maintenant ? Cette opération peut prendre du temps."),
        trust_always:local("Allow every interface of this device now and on future connections?","Autoriser toutes les interfaces de ce périphérique maintenant et à chaque connexion ?"),
        trust_once:local("Allow every interface of this device until it disconnects?","Autoriser toutes les interfaces de ce périphérique jusqu’à sa déconnexion ?")
    })
    function submit(action) {
        confirming = null;
        const client = provider, item = entry;
        // Closing the native popup may unload this delegate synchronously.
        if (popup && ["open","scan_options","dismiss_incident"].includes(action.id)) closeRequested();
        client?.runAction(item, action);
    }
    property var confirming: null
    readonly property string identity: JSON.stringify([entry.id, entry.connection_ref, entry.review_ref, entry.actions, entry.responses])
    onIdentityChanged: confirming = null
    onEligibleChanged: if (!eligible) confirming = null
    readonly property string feedback: provider?.actionTarget === entry.id ? provider?.actionMessage ?? "" : ""
    readonly property bool motion: !Theme.springMotionDisabled && Theme.notificationAnimationBaseDuration > 0
    readonly property int inset: popup ? 18 : 14
    radius: popup ? 15 : 12
    color: paper
    border.color: Qt.alpha(primary, .18)
    implicitHeight: body.implicitHeight + 2 * inset
    Accessible.role: Accessible.Grouping
    Accessible.name: section + ". " + (entry.title || "")
    Timer { id: guard; interval: 450 }
    // The provider lease, not an arbitrary reading timer, invalidates decisions.
    HoverHandler { id: hover }
    readonly property bool interacting: hover.hovered || confirming !== null ||
        (provider?.actionPending && provider.actionTarget === entry.id) || commands.activeFocus
    Rectangle {
        anchors.fill: parent; anchors.margins: 1; radius: parent.radius
        gradient: Gradient {
            GradientStop { position: 0; color: Qt.alpha(notice.primary, notice.light ? .028 : .071) }
            GradientStop { position: .57; color: Qt.alpha(notice.primary, .013) }
            GradientStop { position: 1; color: Qt.alpha(notice.primary, .005) }
        }
        border.color: Qt.alpha(notice.primary, .045)
    }
    component Label: Text {
        color: notice.primary; font.family: Theme.fontFamily; textFormat: Text.PlainText
        font.pixelSize: 14; wrapMode: Text.Wrap
        Layout.fillWidth: true; Layout.minimumWidth: 0
    }
    component Command: Rectangle {
        required property string label
        property bool highlight: false
        property bool closeButton: false
        signal activated()
        implicitHeight: closeButton ? 26 : Math.max(36, caption.implicitHeight + 14)
        implicitWidth: closeButton ? 26 : Math.min(commands.width, caption.implicitWidth + 26)
        radius: closeButton ? 13 : 7
        color: highlight ? (hit.containsMouse ? notice.primary : notice.ink) : Qt.alpha(notice.primary, hit.containsMouse ? .14 : closeButton ? 0 : .055)
        border.color: activeFocus ? notice.primary : Qt.alpha(notice.primary, hit.containsMouse ? .42 : closeButton ? 0 : .15)
        border.width: activeFocus ? 2 : 1
        opacity: !enabled ? .48 : hit.pressed ? .68 : 1
        scale: hit.pressed && notice.motion ? .97 : 1
        Behavior on color { enabled: notice.motion; ColorAnimation { duration: 110 } }
        Behavior on scale { enabled: notice.motion; NumberAnimation { duration: 90 } }
        activeFocusOnTab: true
        Accessible.role: Accessible.Button; Accessible.name: label
        Accessible.onPressAction: if (enabled) activated()
        Keys.onReturnPressed: event => { if (!event.isAutoRepeat) activated(); }
        Keys.onSpacePressed: event => { if (!event.isAutoRepeat) activated(); }
        Text {
            id: caption
            visible: !parent.closeButton; anchors.centerIn: parent
            width: parent.width - 22; horizontalAlignment: Text.AlignHCenter; wrapMode: Text.Wrap
            font.family: Theme.fontFamily; font.pixelSize: 13; font.weight: Font.DemiBold
            textFormat: Text.PlainText; text: parent.closeButton ? "" : parent.label
            color: parent.highlight ? notice.paper : notice.primary
        }
        DIcon { anchors.centerIn: parent; visible: parent.closeButton; name: "close"; size: 16; color: notice.secondary }
        MouseArea { id: hit; anchors.fill: parent; hoverEnabled: true; cursorShape: Qt.PointingHandCursor; onClicked: parent.activated() }
    }
    ColumnLayout {
        id: body
        width: Math.max(1,parent.width - notice.inset * 2)
        x: notice.inset; y: notice.inset; spacing: 11
        RowLayout {
            Layout.fillWidth: true; spacing: 8
            Image { source: "file:///usr/share/icons/hicolor/scalable/apps/greyward-security-status.svg"; sourceSize: Qt.size(44,44); Layout.preferredWidth: 18; Layout.preferredHeight: 18 }
            Label {
                text: "GREYWARD"; color: notice.primary; font.weight: Font.DemiBold
                font.letterSpacing: 1; font.pixelSize: 11; Layout.fillWidth: false
            }
            Rectangle { width: 1; height: 12; color: Qt.alpha(notice.primary,.20) }
            Label { text: notice.section; font.pixelSize: 13; color: notice.secondary }
            Command {
                closeButton: true; label: notice.local("Dismiss notification","Fermer la notification")
                visible: notice.popup
                onActivated: {
                    if (notice.incident) notice.submit({id:"dismiss_incident"});
                    else notice.closeRequested();
                }
            }
        }
        RowLayout {
            Layout.fillWidth: true; spacing: 14
            Item {
                Layout.preferredWidth: notice.popup ? 42 : 34; Layout.preferredHeight: Layout.preferredWidth
                visible: body.width >= 278; Layout.alignment: Qt.AlignTop
                Image {
                    id: emblem; anchors.fill: parent; fillMode: Image.PreserveAspectFit
                    sourceSize: Qt.size(96,96); source: notice.applicationIcon
                }
                DIcon { anchors.centerIn: parent; visible: emblem.status !== Image.Ready; name: notice.glyph; size: 31; color: notice.ink }
                Rectangle {
                    visible: emblem.status === Image.Ready
                    anchors.right: parent.right; anchors.bottom: parent.bottom; anchors.margins: -4
                    width: 21; height: 21; radius: 11; color: notice.paper; border.color: Qt.alpha(notice.primary,.24)
                    DIcon { anchors.centerIn: parent; name: notice.glyph; color: notice.ink; size: 14 }
                }
                scale: hover.hovered ? 1.035 : 1
                Behavior on scale { enabled: notice.motion; NumberAnimation { duration: 155; easing.type: Easing.OutCubic } }
            }
            ColumnLayout {
                Layout.fillWidth: true; spacing: 4
                Label {
                    visible: text !== ""; font.pixelSize: 12; font.weight: Font.DemiBold; color: notice.ink
                    text: !notice.fresh || notice.entry.stale ? notice.local("Status unverified","État non vérifié")
                          : notice.reviewing ? notice.local("Checking…","Vérification…")
                          : notice.alert ? notice.local("Critical","Critique")
                          : notice.decision ? notice.local("Decision required","Décision requise") : ""
                }
                Label {
                    text: notice.localized?.[0] ?? notice.entry.title ?? ""; font.pixelSize: notice.popup ? 18 : 16
                    font.weight: Font.DemiBold; maximumLineCount: 3; elide: Text.ElideRight
                }
                Label { text: notice.localized?.[1] ?? notice.entry.detail ?? ""; color: notice.secondary; lineHeight: 1.14 }
                Label { visible: text !== ""; text: notice.entry.finding ?? ""; color: notice.ink; font.pixelSize: 12 }
            }
        }
        Label {
            visible: text !== ""; color: notice.primary
            text: notice.confirming ? notice.confirmationText[notice.confirming.id] : notice.popup ? notice.feedback : ""
        }
        Rectangle { Layout.fillWidth: true; height: 1; color: Qt.alpha(notice.primary, .10); visible: commands.visible }
        Flow {
            id: commands; Layout.fillWidth: true; Layout.preferredHeight: implicitHeight
            spacing: 8; visible: notice.actions.length > 0
            Repeater {
                model: notice.confirming ? [{id:"cancel",label:qsTr("Cancel")}, notice.confirming] : notice.actions
                Command {
                    required property var modelData
                    required property int index
                    label: notice.confirming && index === 1 ? notice.local("Confirm","Confirmer") : notice.labels[modelData.id] ?? modelData.label
                    highlight: notice.confirming ? index === 1 : (modelData.id === "quarantine" || (modelData.id === "open" && !notice.alert))
                    enabled: ["open","cancel","scan_options","dismiss_incident"].includes(modelData.id) || (notice.eligible && !guard.running && !(notice.provider?.actionPending ?? true))
                    onActivated: {
                        const action = modelData;
                        if (action.id === "cancel") { notice.confirming = null; return; }
                        if (!notice.confirming && notice.confirmationText[action.id]) {
                            guard.restart(); notice.confirming = action; return;
                        }
                        notice.submit(action);
                    }
                }
            }
        }
    }
}
