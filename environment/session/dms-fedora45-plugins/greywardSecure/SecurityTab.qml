import QtQuick
import QtQuick.Layouts
import qs.Common
import qs.DCommon.Widgets
import qs.Modules.Plugins
import "StatusModel.js" as Status
import "StatePalette.js" as Palette

DashTabComponent {
    id: root
    readonly property var provider: pluginService?.pluginDaemonInstances?.greywardSecure ?? null
    readonly property bool fresh: provider?.freshnessLeaseValid ?? false
    readonly property var presentation: provider?.presentation ?? ({})
    readonly property var notices: fresh ? presentation.notification_items ?? [] : []
    readonly property var activities: fresh ? presentation.activity ?? [] : []
    readonly property string signalState: Status.card("protection", presentation, fresh, !!provider).signal
    readonly property color ink: signalState === "unknown" ? Theme.surfaceVariantText : Palette.color(signalState, Theme.isLightMode)
    onLiveChanged: { if (live) provider?.refreshSummary(); }

    SecurityViewport {
        anchors.fill: parent
        body: content
        ColumnLayout {
            id: content
            width: parent.width
            spacing: Theme.spacingL
            RowLayout {
                Layout.fillWidth: true; spacing: 12
                SecuritySeal { accent: root.ink; implicitWidth: 48 }
                StyledText {
                    text: qsTr("Security"); Layout.fillWidth: true
                    font.pixelSize: Theme.fontSizeXLarge; font.weight: Font.DemiBold
                }
                DButton {
                    text: content.width >= 476 ? qsTr("Open Security Center") : ""
                    iconName: "open_in_new"; Accessible.name: qsTr("Open Security Center")
                    busy: root.provider?.launchPending ?? false
                    enabled: !!root.provider && !busy
                    onClicked: root.provider?.openSecurityCenter()
                }
            }
            StyledText {
                visible: text !== ""; text: root.provider?.launchMessage ?? ""
                textFormat: Text.PlainText; Layout.fillWidth: true; wrapMode: Text.Wrap
            }
            StyledText {
                visible: root.notices.length > 1
                text: qsTr("Needs your attention")
                font.pixelSize: Theme.fontSizeMedium; font.weight: Font.DemiBold
            }
            Repeater {
                model: root.notices
                SecurityNotice {
                    required property var modelData
                    entry: modelData; provider: root.provider; fresh: root.fresh
                    Layout.fillWidth: true
                }
            }
            StyledText {
                Layout.fillWidth: true; visible: text !== ""
                text: root.provider?.actionMessage ?? ""; textFormat: Text.PlainText
                wrapMode: Text.Wrap
            }
            GridLayout {
                Layout.fillWidth: true
                columns: width >= 735 ? 3 : 1
                columnSpacing: Theme.spacingM; rowSpacing: Theme.spacingM
                Repeater {
                    model: ["protection", "network", "updates"]
                    StatusCard {
                        required property string modelData
                        section: modelData; pluginService: root.pluginService; live: root.live
                        Layout.fillWidth: true; Layout.minimumWidth: 0
                        Layout.preferredWidth: 285
                        Layout.preferredHeight: root.width >= 735 ? 232 : 204
                    }
                }
            }
            StyledText {
                visible: root.activities.length > 0
                text: qsTr("Live activity")
                font.pixelSize: Theme.fontSizeMedium; font.weight: Font.DemiBold
            }
            Repeater {
                model: root.activities
                RowLayout {
                    required property var modelData
                    Layout.fillWidth: true; spacing: 12
                    DIcon { name: modelData.icon; size: 20; color: Theme.primary }
                    ColumnLayout {
                        Layout.fillWidth: true; Layout.minimumWidth: 0; spacing: 3
                        StyledText {
                            text: modelData.title; textFormat: Text.PlainText; font.weight: Font.DemiBold
                            Layout.fillWidth: true; wrapMode: Text.Wrap
                        }
                        StyledText {
                            text: modelData.detail; textFormat: Text.PlainText; color: Theme.surfaceVariantText
                            Layout.fillWidth: true; wrapMode: Text.Wrap
                        }
                    }
                    DButton {
                        text: qsTr("View")
                        Accessible.name: qsTr("View %1").arg(modelData.title)
                        onClicked: root.provider?.openRoute(modelData.route)
                    }
                }
            }
            Flow {
                Layout.fillWidth: true
                Layout.preferredHeight: implicitHeight
                spacing: Theme.spacingS
                Repeater {
                    model: [
                        {name:qsTr("Protected Data"), icon:"lock", page:"protected-data"},
                        {name:qsTr("Files & scans"), icon:"document_scanner", page:"files"},
                        {name:qsTr("Security History"), icon:"history", page:"history"}
                    ]
                    DButton {
                        required property var modelData
                        text: modelData.name; iconName: modelData.icon
                        backgroundColor: Theme.surfaceContainerHigh; textColor: Theme.surfaceText
                        enabled: !!root.provider
                        onClicked: root.provider?.openRoute(modelData.page)
                    }
                }
            }
        }
    }
}
