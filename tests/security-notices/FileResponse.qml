import QtTest
import QtQuick
import Quickshell
import qs.Common
import qs.Services
import qs.DCommon.Common as DC
import qs.Modules.Notifications.Popup
import "PLUGINS/Preview/greywardSecure" as Security
ShellRoot {
    id: root
    Security.SecurityClient { id: client }
    Component.onCompleted: {
        DC.Style.theme = Theme; DC.Style.settings = SettingsData; DC.I18n.backend = I18n;
        PluginService.pluginDaemonInstances = {greywardSecure:client};
    }
    Timer { interval: 180; running: true; onTriggered: {
        SettingsData.customThemeFile = Qt.resolvedUrl("obsidian.json").toString().replace("file://","");
        Theme.switchTheme("custom",false,false);
    }}
    NotificationPopupManager { id: alerts; modelData: Quickshell.screens[0] }
    Timer { interval: 1200; running: true; repeat:true; onTriggered:{
        client.refreshSummary();
        console.warn("LIVE",client.initialized);
    }}
    function findButton(parent, text) {
        if (!parent || !parent.visible) return null;
        if (parent.label === text && parent.activated) return parent;
        for (const child of (parent.children || [])) {
            const found = findButton(child, text);
            if (found) return found;
        }
        return null;
    }
    function click(label) {
        for (const w of alerts.popupWindows) {
            const btn = findButton(w.contentItem, label);
            if (!btn) continue;
            console.warn("CLICK", label,btn.enabled);
            testCase.mouseClick(btn,btn.width/2,btn.height/2,Qt.LeftButton);
            return;
        }
        console.warn("MISSING",label);
    }
    TestCase { id:testCase; when:false }
    Timer { interval:4300; running:true; onTriggered:root.click("Allow for 24 h") }
    Timer { interval:5400; running:true; onTriggered:root.click("Confirm") }
    Timer { interval:20000; running:true; onTriggered:console.warn("RESULT",client.actionMessage) }
    Timer { interval:8300; running:true; onTriggered:root.click("Undo exception") }
    Timer { interval:11000; running:true; onTriggered:root.click("Quarantine") }
    Timer { interval:12300; running:true; onTriggered:root.click("Confirm") }
    Timer { interval:14600; running:true; onTriggered:root.click("Restore for review") }
    Timer { interval:15700; running:true; onTriggered:root.click("Cancel") }
    Timer { interval:16800; running:true; onTriggered:root.click("Restore for review") }
    Timer { interval:18000; running:true; onTriggered:root.click("Confirm") }
}
