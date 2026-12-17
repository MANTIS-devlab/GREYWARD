import QtQuick
import Quickshell
import qs.Common
import qs.DCommon.Widgets

// The six edges echo the encrypted boot prompt. No idle animation.
Item {
    id: seal
    required property color accent
    property string glyph: ""
    implicitWidth: 62
    implicitHeight: implicitWidth
    Accessible.ignored: true
    Repeater {
        model: 6
        Item {
            required property int index
            anchors.fill: parent
            rotation: index * 60
            Rectangle {
                anchors.right: parent.right
                anchors.rightMargin: parent.width * 0.06
                anchors.verticalCenter: parent.verticalCenter
                height: parent.height * 0.415
                width: 2; radius: 1
                color: seal.accent
                opacity: 0.38 + Math.abs(parent.index - 3) * 0.15
                antialiasing: true
            }
        }
    }
    DIcon {
        anchors.centerIn: parent
        visible: seal.glyph !== ""
        name: seal.glyph || "security"
        size: Math.round(seal.width * 0.53)
        color: seal.accent
    }
    Image {
        visible: seal.glyph === ""
        anchors.centerIn: parent
        width: Math.round(parent.width * 0.70); height: width
        sourceSize: Qt.size(width * 2, height * 2)
        source: !visible ? "" : Quickshell.iconPath("greyward-security-status")
    }
}
