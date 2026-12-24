pragma ComponentBehavior: Bound

import QtQuick
import Quickshell
import Quickshell.Wayland
import qs.Common

Variants {
    model: Quickshell.screens

    PanelWindow {
        id: root

        property var modelData

        screen: modelData
        anchors {
            left: true
            right: true
            top: true
            bottom: true
        }
        exclusionMode: ExclusionMode.Normal
        WlrLayershell.layer: WlrLayer.Overlay
        WlrLayershell.keyboardFocus: WlrKeyboardFocus.Exclusive
        color: "transparent"

        GreeterContent {
            anchors.fill: parent
            // PanelWindow.screen may initially resolve to the default output
            // on every monitor. The variant already owns the exact screen.
            screenName: root.modelData?.name ?? ""
            isPrimaryScreen: !!root.modelData && root.modelData === Quickshell.screens[0]
        }
    }
}
