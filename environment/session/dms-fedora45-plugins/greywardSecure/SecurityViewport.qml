import QtQuick
import qs.Common
import qs.DCommon.Widgets

// The dashboard reveals the outer plugin. Its inner scroll area and the
// bar flyout must also keep keyboard focus within their own bounds.
DFlickable {
    id: view
    required property Item body
    contentWidth: width
    contentHeight: body.implicitHeight
    clip: true
    fadeEdges: false
    readonly property Item focused: Window.activeFocusItem
    onFocusedChanged: {
        if (!focused) return;
        let item = focused;
        while (item && item !== body) item = item.parent;
        if (!item) return;
        const top = focused.mapToItem(body, 0, 0).y;
        revealRange(top - Theme.spacingS, top + focused.height + Theme.spacingS);
    }
}
