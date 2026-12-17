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
    readonly property color ink: alert || clean || caution ? Palette.color(alert ? "critical" : clean ? "positive" : "warning", light) : light ? "#14667D" : "#8ADFE8"
    readonly property color paper: light ? "#F4F7FA" : "#10171F"
    readonly property color primary: light ? "#112636" : "#F2F7FC"
    readonly property color secondary: light ? "#435869" : "#B2C2D0"
    readonly property string section: ({
        "usb":qsTr("Device access"), "malware":qsTr("File security"), "scan-result":qsTr("File scan"),
        "file-review":qsTr("File security"), "application-security":qsTr("App protection"),
        "network":qsTr("Network"), "behavioral":qsTr("Threat analysis"), "clipboard":qsTr("Privacy"),
        "update-notice":qsTr("Updates"), "sensor-start":qsTr("Privacy"), "recovery":qsTr("Recovery")
    })[channel] ?? qsTr("Protection")
    readonly property string glyph: ({
        "usb":"usb", "malware":"bug_report", "file-review":"policy", "scan-result":clean ? "verified" : "document_scanner",
        "behavioral":"radar", "network":"lan", "application-security":"lock", "clipboard":"content_paste",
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
    readonly property var actions: {
        const list = eligible ? (entry.responses ?? []).concat(entry.actions ?? []).filter(a => a.id !== "dismiss") : [];
        if (entry.route && !list.some(a => a.id === "open")) list.push({id:"open", label:qsTr("Review")});
        return list;
    }
    readonly property var confirmationText: ({
        "allow_day":qsTr("Allow these exact file contents for up to 24 hours, or until restart. Only continue if you trust this file."),
        "quarantine":qsTr("Move the detected file into isolation? You can review it in File Security."),
        "trust_always":qsTr("Remember this device and allow all its interfaces on future connections?"),
        "trust_once":qsTr("Allow all interfaces of this device for this connection?")
    })
    function submit(action) {
        confirming = null;
        provider?.runAction(entry, action);
        if (action.id === "open" && popup) closeRequested();
    }
    property var confirming: null
    readonly property string identity: JSON.stringify([entry.id, entry.connection_ref, entry.review_ref, entry.actions, entry.responses])
    onIdentityChanged: confirming = null
    onEligibleChanged: if (!eligible) confirming = null
    readonly property string feedback: provider?.actionTarget === entry.id ? provider?.actionMessage ?? "" : ""
    readonly property bool motion: !Theme.springMotionDisabled && Theme.notificationAnimationBaseDuration > 0
    readonly property int inset: popup ? 20 : 15
    radius: popup ? 20 : 15
    color: paper
    border.color: Qt.alpha(ink, .36)
    implicitHeight: body.implicitHeight + 2 * inset
    Accessible.role: Accessible.Grouping
    Accessible.name: section + ". " + (entry.title || "")
    Timer { id: guard; interval: 450 }
    Timer { id: expiry; interval: 15000; onTriggered: notice.confirming = null }
    Rectangle {
        anchors.fill: parent; anchors.margins: 1; radius: parent.radius
        gradient: Gradient {
            orientation: Gradient.Horizontal
            GradientStop { position: 0; color: Qt.alpha(notice.ink, .10) }
            GradientStop { position: .72; color: Qt.alpha(notice.ink, .012) }
        }
    }
    Rectangle {
        x: notice.inset; y: 1; width: Math.min(94, parent.width * .28); height: 2; radius: 1; color: notice.ink
        transformOrigin: Item.Left
        NumberAnimation on scale { running: notice.popup && notice.motion; from: .1; to: 1; duration: 300; easing.type: Easing.OutCubic }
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
        radius: closeButton ? 13 : 10
        color: highlight ? notice.ink : Qt.alpha(notice.ink, hit.containsMouse ? .18 : .065)
        border.color: activeFocus ? notice.primary : Qt.alpha(notice.ink, hit.containsMouse ? .65 : .24)
        border.width: activeFocus ? 2 : 1
        opacity: !enabled ? .48 : hit.pressed ? .68 : 1
        scale: hit.pressed && notice.motion ? .97 : 1
        Behavior on color { enabled: notice.motion; ColorAnimation { duration: 110 } }
        Behavior on scale { enabled: notice.motion; NumberAnimation { duration: 90 } }
        activeFocusOnTab: true
        Accessible.role: Accessible.Button; Accessible.name: label
        Accessible.onPressAction: if (enabled) activated()
        Keys.onReturnPressed: activated()
        Keys.onSpacePressed: activated()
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
        width: parent.width - notice.inset * 2
        x: notice.inset; y: notice.inset; spacing: 12
        RowLayout {
            Layout.fillWidth: true; spacing: 9
            Image { source: "file:///usr/share/icons/hicolor/scalable/apps/greyward-security-status.svg"; sourceSize: Qt.size(44,44); Layout.preferredWidth: 20; Layout.preferredHeight: 20 }
            Label {
                text: "GREYWARD   /   " + notice.section.toUpperCase()
                color: notice.ink; font.weight: Font.Bold; font.letterSpacing: 1.15; font.pixelSize: 11
            }
            Command { closeButton: true; label: qsTr("Dismiss notification"); visible: notice.popup; onActivated: notice.closeRequested() }
        }
        RowLayout {
            Layout.fillWidth: true; spacing: 16
            Rectangle {
                Layout.preferredWidth: notice.popup ? 62 : 48; Layout.preferredHeight: Layout.preferredWidth
                visible: body.width >= 290
                Layout.alignment: Qt.AlignTop
                radius: 16; color: Qt.alpha(notice.ink, .09); border.color: Qt.alpha(notice.ink, .24)
                Image {
                    id: emblem; anchors.centerIn: parent
                    width: parent.width * .75; height: width; fillMode: Image.PreserveAspectFit
                    sourceSize: Qt.size(96,96)
                    source: notice.applicationIcon || (notice.entry.scan_status ? "file:///usr/share/greyward-security-center/scan-notifications/greyward-scan-" + (notice.clean ? "clean" : notice.alert ? "threat" : notice.caution ? "review" : "neutral") + ".svg" : "")
                }
                DIcon { anchors.centerIn: parent; visible: emblem.status !== Image.Ready; name: notice.glyph; size: 32; color: notice.ink }
                Rectangle {
                    visible: notice.applicationIcon !== "" && emblem.status === Image.Ready
                    anchors.right: parent.right; anchors.bottom: parent.bottom; anchors.margins: -5
                    width: 25; height: 25; radius: 13; color: notice.ink; border.color: notice.paper; border.width: 2
                    DIcon { anchors.centerIn: parent; name: notice.glyph; color: notice.paper; size: 15 }
                }
            }
            ColumnLayout {
                Layout.fillWidth: true; spacing: 4
                Label {
                    visible: text !== ""; font.pixelSize: 11; font.letterSpacing: 1; font.weight: Font.Bold; color: notice.ink
                    text: !notice.fresh || notice.entry.stale ? qsTr("CHECK STATUS") : notice.alert ? qsTr("CRITICAL") : notice.reviewing ? qsTr("VERIFYING") : notice.decision ? qsTr("DECISION REQUIRED") : notice.caution ? qsTr("ATTENTION") : ""
                }
                Label {
                    text: notice.entry.title ?? ""; font.pixelSize: notice.popup ? 21 : 17
                    font.weight: Font.DemiBold; maximumLineCount: 3; elide: Text.ElideRight
                }
                Label { text: notice.entry.detail ?? ""; color: notice.secondary; lineHeight: 1.15 }
                Label { visible: text !== ""; text: notice.entry.finding ?? ""; color: notice.ink; font.pixelSize: 12 }
            }
        }
        Label {
            visible: text !== ""; color: notice.secondary
            text: notice.confirming ? notice.confirmationText[notice.confirming.id] : notice.popup ? notice.feedback : ""
        }
        Flow {
            id: commands; Layout.fillWidth: true; Layout.preferredHeight: implicitHeight
            spacing: 8; visible: notice.actions.length > 0
            Repeater {
                model: notice.confirming ? [{id:"cancel",label:qsTr("Cancel")}, notice.confirming] : notice.actions
                Command {
                    required property var modelData
                    required property int index
                    label: notice.confirming && index === 1 ? qsTr("Confirm") : modelData.label
                    highlight: index === 0 && !["allow_day","trust_always"].includes(modelData.id)
                    enabled: ["open","cancel"].includes(modelData.id) || (notice.eligible && !guard.running && !(notice.provider?.actionPending ?? true))
                    onActivated: {
                        const action = modelData;
                        if (action.id === "cancel") { notice.confirming = null; return; }
                        if (!notice.confirming && notice.confirmationText[action.id]) {
                            guard.restart(); expiry.restart(); notice.confirming = action; return;
                        }
                        notice.submit(action);
                    }
                }
            }
        }
    }
}
