import QtQuick
import QtQuick.Effects
import QtQuick.Layouts
import Qt.labs.folderlistmodel
import Quickshell
import Quickshell.Hyprland
import Quickshell.Io
import Quickshell.Services.Greetd
import qs.Common
import qs.Services
import qs.Widgets
import qs.DankCommon.Session
import "../../DankCommon/Common/LayoutCodes.js" as LayoutCodes

Item {
    id: root

    function encodeFileUrl(path) {
        if (!path)
            return "";
        return "file://" + path.split('/').map(s => encodeURIComponent(s)).join('/');
    }

    function desktopIdFromPath(path) {
        if (!path)
            return "";
        const parts = path.split("/");
        const id = parts.length > 0 ? parts[parts.length - 1] : path;
        return id || "";
    }

    readonly property string xdgDataDirs: Quickshell.env("XDG_DATA_DIRS")
    property string screenName: ""
    property string hyprlandCurrentLayout: ""
    property string hyprlandKeyboard: ""
    property int hyprlandLayoutCount: 0
    required property bool isPrimaryScreen

    property bool weatherInitialized: false
    readonly property string authFeedbackMessage: currentAuthMessage()
    readonly property bool greeterPamHasFprint: GreeterState.hasFingerprint
    readonly property bool greeterPamHasU2f: GreeterState.hasSecurityKey
    readonly property bool greeterPamHasHowdy: GreeterState.hasFaceAuth
    onGreeterExternalAuthAvailableChanged: {
        if (greeterExternalAuthAvailable && isPrimaryScreen)
            Qt.callLater(root.maybeAutoStartExternalAuth);
    }
    readonly property bool greeterExternalAuthAvailable: (greeterPamHasFprint && GreetdSettings.greeterEnableFprint) || (greeterPamHasU2f && GreetdSettings.greeterEnableU2f) || greeterPamHasHowdy
    readonly property bool greeterPamHasExternalAuth: greeterPamHasFprint || greeterPamHasU2f || greeterPamHasHowdy
    readonly property bool externalAuthInProgress: GreeterState.awaitingExternalAuth || (Greetd.state !== GreetdState.Inactive && GreeterState.passwordSubmitRequested && greeterPamHasExternalAuth && !GreeterState.pendingPasswordResponse)
    readonly property string externalAuthStatusMessage: {
        if (!externalAuthInProgress)
            return "";
        if (greeterPamHasFprint && greeterPamHasU2f)
            return I18n.tr("Awaiting fingerprint or security key authentication");
        if (greeterPamHasFprint)
            return I18n.tr("Awaiting fingerprint authentication");
        if (greeterPamHasHowdy)
            return I18n.tr("Awaiting face authentication");
        return I18n.tr("Awaiting security key authentication");
    }
    readonly property string authDisplayMessage: authFeedbackMessage || externalAuthStatusMessage
    readonly property bool autoLoginAvailable: GreetdSettings.rememberLastUser && GreetdSettings.rememberLastSession
    readonly property bool multipleUsersAvailable: GreeterUsersService.loaded && GreeterUsersService.users.length > 1
    // Single-user systems get the picker too when auto-login is available, so the
    // auto-login toggle lives inside the dropdown instead of floating on its own.
    readonly property bool pickerAvailable: multipleUsersAvailable || (GreeterUsersService.loaded && GreeterUsersService.users.length === 1 && autoLoginAvailable)
    readonly property bool showUserPicker: pickerAvailable && !GreeterState.showPasswordInput && !manualUsernameEntry
    readonly property bool showAccountSwitchLink: pickerAvailable && manualUsernameEntry && !GreeterState.showPasswordInput && !GreeterState.unlocking
    readonly property int userPickerMaxHeight: Math.min(400, Math.max(120, height * 0.35))
    property bool userListOpen: false
    property bool manualUsernameEntry: false
    property bool skipAutoSelectUser: false
    property string pickerThemeUsername: ""

    function initWeatherService() {
        if (weatherInitialized)
            return;
        if (!GreetdSettings.settingsLoaded)
            return;
        if (!GreetdSettings.lockScreenShowWeather)
            return;
        weatherInitialized = true;
        WeatherService.addRef();
        WeatherService.forceRefresh();
    }

    function isLikelyLockoutMessage(message) {
        const lower = (message || "").toLowerCase();
        return lower.includes("account is locked") || lower.includes("too many") || lower.includes("maximum number of");
    }

    function currentAuthMessage() {
        if (GreeterState.pamState === "session")
            return I18n.tr("Choose an available desktop session");
        if (GreeterState.pamState === "error")
            return I18n.tr("Authentication error - try again");
        if (GreeterState.pamState === "max")
            return I18n.tr("Too many failed attempts - account may be locked");
        // A per-window counter cannot know the account's PAM lockout state.
        if (GreeterState.pamState === "fail")
            return I18n.tr("Authentication failed - try again");
        return "";
    }

    Connections {
        target: GreetdSettings
        function onSettingsLoadedChanged() {
            if (GreetdSettings.settingsLoaded) {
                initWeatherService();
                if (isPrimaryScreen && !GreeterState.showPasswordInput)
                    applyLastSuccessfulUser();
            }
        }

        function onRememberLastUserChanged() {
            if (!isPrimaryScreen)
                return;
            if (!GreetdSettings.rememberLastUser && GreetdMemory.lastSuccessfulUser) {
                GreetdMemory.setLastSuccessfulUser("");
            }
            applyLastSuccessfulUser();
        }

        function onRememberLastSessionChanged() {
            if (!isPrimaryScreen)
                return;
            if (!GreetdSettings.rememberLastSession && (GreetdMemory.lastSessionId || GreetdMemory.lastSessionDesktopId)) {
                GreetdMemory.setLastSession("", "");
            }
        }
    }

    Component.onCompleted: {
        initWeatherService();

        if (isPrimaryScreen && !GreeterState.showPasswordInput)
            applyLastSuccessfulUser();

        if (CompositorService.isHyprland)
            updateHyprlandLayout();
    }

    function applyPickerPreviewTheme() {
        let previewUser = (pickerThemeUsername || "").trim();
        if (!previewUser && GreetdSettings.rememberLastUser)
            previewUser = (GreetdMemory.lastSuccessfulUser || "").trim();
        if (previewUser)
            GreeterUserTheme.applyForUser(previewUser);
        else
            GreeterUserTheme.applyDefault();
    }

    function applyLastSuccessfulUser() {
        if (root.skipAutoSelectUser)
            return;
        if (!GreetdSettings.settingsLoaded || !GreetdSettings.rememberLastUser)
            return;
        const lastUser = GreetdMemory.lastSuccessfulUser;
        if (lastUser && !GreeterState.showPasswordInput && !GreeterState.username) {
            selectUser(lastUser);
        }
    }

    function enterManualUsernameEntry() {
        if (!root.pickerAvailable || GreeterState.showPasswordInput)
            return;
        root.manualUsernameEntry = true;
        root.userListOpen = false;
        GreeterState.username = "";
        GreeterState.usernameInput = "";
        inputField.text = "";
        root.applyPickerPreviewTheme();
        Qt.callLater(() => inputField.forceActiveFocus());
    }

    function returnToUserListFromManualEntry() {
        if (!root.pickerAvailable)
            return;
        root.manualUsernameEntry = false;
        root.userListOpen = true;
        GreeterState.username = "";
        GreeterState.usernameInput = "";
        inputField.text = "";
        root.applyPickerPreviewTheme();
    }

    function returnToUserPicker() {
        if (GreeterState.unlocking)
            return;
        root.manualUsernameEntry = false;
        root.skipAutoSelectUser = true;
        GreeterState.stopPrompt();
        GreeterState.clearFeedback();
        GreeterState.externalAuthAutoStartedForUser = "";
        GreeterState.autoLoginOnSuccess = false;
        if (Greetd.state !== GreetdState.Inactive)
            Greetd.cancelSession();
        const previousUser = GreeterState.username;
        GreeterState.reset();
        inputField.text = "";
        if (previousUser)
            root.pickerThemeUsername = previousUser;
        root.applyPickerPreviewTheme();
        if (root.pickerAvailable) {
            root.userListOpen = true;
        } else {
            // A one-user GREYWARD installation still needs a recovery path
            // when the username was mistyped. Keep the manual username field
            // available even though there is no user picker to return to.
            root.manualUsernameEntry = true;
            root.userListOpen = false;
            Qt.callLater(() => inputField.forceActiveFocus());
        }
    }

    function selectUser(rawValue) {
        const user = (rawValue || "").trim();
        if (!user)
            return;
        root.manualUsernameEntry = false;
        root.skipAutoSelectUser = false;
        submitUsername(user);
    }

    function submitUsername(rawValue) {
        const user = (rawValue || "").trim();
        if (!user)
            return;
        if (GreeterState.username !== user) {
            GreeterState.clearFeedback();
            GreeterState.externalAuthAutoStartedForUser = "";
        }
        root.pickerThemeUsername = user;
        GreeterState.username = user;
        GreeterState.usernameInput = user;
        GreeterState.showPasswordInput = true;
        root.userListOpen = false;
        GreeterState.passwordBuffer = "";
        GreeterState.pendingPasswordResponse = false;
        GreeterState.passwordSubmitRequested = false;
        maybeAutoStartExternalAuth();
    }

    function submitBufferedPassword() {
        GreeterState.stopPrompt();
        GreeterState.waitForPrompt(false);
        // Some PAM stacks expect an explicit empty response to advance U2F/fprint or fail normally.
        Greetd.respond(GreeterState.passwordBuffer || "");
        GreeterState.passwordBuffer = "";
    }

    function startAuthSession(submitPassword) {
        submitPassword = submitPassword === true;
        if (!GreeterState.showPasswordInput || !GreeterState.username)
            return;
        if (GreeterState.unlocking)
            return;
        const hasPasswordBuffer = GreeterState.passwordBuffer && GreeterState.passwordBuffer.length > 0;
        if (Greetd.state !== GreetdState.Inactive) {
            if (GreeterState.pendingPasswordResponse && submitPassword)
                submitBufferedPassword();
            else if (submitPassword)
                GreeterState.passwordSubmitRequested = true;
            return;
        }
        if (!submitPassword && !hasPasswordBuffer && !root.greeterExternalAuthAvailable)
            return;
        GreeterState.pendingPasswordResponse = false;
        GreeterState.passwordSubmitRequested = submitPassword;
        GreeterState.awaitingExternalAuth = !submitPassword && !hasPasswordBuffer && root.greeterExternalAuthAvailable;
        // Let the effective PAM stack finish external authentication.
        const waitingOnPamExternalBeforePassword = submitPassword && root.greeterPamHasExternalAuth;
        GreeterState.waitForPrompt(GreeterState.awaitingExternalAuth || waitingOnPamExternalBeforePassword);
        Greetd.createSession(GreeterState.username);
    }

    function maybeAutoStartExternalAuth() {
        if (!GreeterState.showPasswordInput || !GreeterState.username)
            return;
        if (!root.greeterExternalAuthAvailable)
            return;
        if (GreeterState.unlocking || Greetd.state !== GreetdState.Inactive)
            return;
        if (GreeterState.passwordSubmitRequested)
            return;
        if (GreeterState.passwordBuffer && GreeterState.passwordBuffer.length > 0)
            return;
        if (GreeterState.externalAuthAutoStartedForUser === GreeterState.username)
            return;

        GreeterState.externalAuthAutoStartedForUser = GreeterState.username;
        startAuthSession(false);
    }

    Component.onDestruction: {
        if (weatherInitialized)
            WeatherService.removeRef();
    }

    function updateHyprlandLayout() {
        if (CompositorService.isHyprland) {
            hyprlandLayoutProcess.running = true;
        }
    }

    Process {
        id: greeterAutoLoginPendingProcess
        command: ["sh", "-c", "mkdir -p $(dirname " + JSON.stringify((Quickshell.env("DMS_GREET_CFG_DIR") || "/var/cache/dms-greeter") + "/.local/state/auto-login-sync-pending") + ") && touch " + JSON.stringify((Quickshell.env("DMS_GREET_CFG_DIR") || "/var/cache/dms-greeter") + "/.local/state/auto-login-sync-pending")]
        running: false
    }

    Process {
        id: hyprlandLayoutProcess
        running: false
        command: ["hyprctl", "-j", "devices"]
        stdout: StdioCollector {
            onStreamFinished: {
                try {
                    const data = JSON.parse(text);
                    const mainKeyboard = data.keyboards.find(kb => kb.main === true);
                    if (!mainKeyboard) {
                        hyprlandCurrentLayout = "";
                        hyprlandLayoutCount = 0;
                        return;
                    }
                    hyprlandKeyboard = mainKeyboard.name;
                    if (mainKeyboard.active_keymap) {
                        hyprlandCurrentLayout = LayoutCodes.layoutCode(mainKeyboard.active_keymap);
                    } else {
                        hyprlandCurrentLayout = "";
                    }
                    hyprlandLayoutCount = mainKeyboard.layout ? mainKeyboard.layout.split(",").length : 0;
                } catch (e) {
                    hyprlandCurrentLayout = "";
                    hyprlandLayoutCount = 0;
                }
            }
        }
    }

    Connections {
        target: CompositorService.isHyprland ? Hyprland : null
        enabled: CompositorService.isHyprland

        function onRawEvent(event) {
            if (event.name === "activelayout")
                updateHyprlandLayout();
        }
    }

    Connections {
        target: GreetdMemory
        enabled: isPrimaryScreen
        function onLastSuccessfulUserChanged() {
            applyLastSuccessfulUser();
        }
    }

    Connections {
        target: GreeterUsersService
        function onLoadedChanged() {
            if (GreeterUsersService.loaded && isPrimaryScreen)
                applyPickerPreviewTheme();
        }
        function onSyncedThemePathsChanged() {
            if (!isPrimaryScreen)
                return;
            if (GreeterState.username)
                GreeterUserTheme.applyForUser(GreeterState.username);
            else if (root.showUserPicker || root.userListOpen)
                applyPickerPreviewTheme();
        }
    }

    Connections {
        target: GreeterState
        function onUsernameChanged() {
            if (GreeterState.username) {
                root.pickerThemeUsername = GreeterState.username;
                GreeterUserTheme.applyForUser(GreeterState.username);
            } else if (root.showUserPicker || root.userListOpen) {
                applyPickerPreviewTheme();
            }
        }
        function onShowPasswordInputChanged() {
            if (GreeterState.showPasswordInput)
                root.userListOpen = false;
        }
    }

    onShowUserPickerChanged: {
        if (showUserPicker && !GreeterState.username)
            applyPickerPreviewTheme();
        if (!showUserPicker)
            userListOpen = false;
    }

    Rectangle {
        anchors.fill: parent
        color: GreetdSettings.effectiveWallpaperBackgroundColor
    }

    DankBackdrop {
        anchors.fill: parent
        screenName: root.screenName
        visible: {
            var _ = SessionData.perMonitorWallpaper;
            var __ = SessionData.monitorWallpapers;
            var currentWallpaper = SessionData.getMonitorWallpaper(screenName);
            return !currentWallpaper || currentWallpaper === "" || (currentWallpaper && currentWallpaper.startsWith("#"));
        }
    }

    Image {
        id: wallpaperBackground

        anchors.fill: parent
        source: {
            var _ = SessionData.perMonitorWallpaper;
            var __ = SessionData.monitorWallpapers;
            var currentWallpaper = SessionData.getMonitorWallpaper(screenName);
            return (currentWallpaper && !currentWallpaper.startsWith("#")) ? encodeFileUrl(currentWallpaper) : "";
        }
        fillMode: Theme.getFillMode(GreetdSettings.getEffectiveWallpaperFillMode())
        smooth: true
        asynchronous: false
        cache: true
        visible: source !== ""
        layer.enabled: true

        layer.effect: MultiEffect {
            autoPaddingEnabled: false
            blurEnabled: true
            blur: 0.8
            blurMax: 32
            blurMultiplier: 1
        }

        Behavior on opacity {
            NumberAnimation {
                duration: Theme.mediumDuration
                easing.type: Theme.standardEasing
            }
        }
    }

    Rectangle {
        anchors.fill: parent
        color: "black"
        opacity: 0.4
    }

    SystemClock {
        id: systemClock
        precision: SystemClock.Seconds
    }

    Rectangle {
        anchors.fill: parent
        color: "transparent"

        MouseArea {
            anchors.fill: parent
            enabled: root.userListOpen
            visible: root.userListOpen
            onClicked: root.userListOpen = false
        }

        Column {
            id: greeterMainColumn

            anchors.horizontalCenter: parent.horizontalCenter
            anchors.verticalCenter: parent.verticalCenter
            spacing: Theme.spacingM
            width: 380

            Item {
                id: clockContainer

                width: parent.width
                height: clockText.implicitHeight

                Row {
                    id: clockText

                    anchors.horizontalCenter: parent.horizontalCenter
                    anchors.top: parent.top
                    spacing: 0

                    property string fullTimeStr: {
                        const format = GreetdSettings.getEffectiveTimeFormat();
                        return systemClock.date.toLocaleTimeString(I18n.locale(), format);
                    }
                    property var timeParts: fullTimeStr.split(':')
                    property string hours: timeParts[0] || ""
                    property string minutes: timeParts[1] || ""
                    property string secondsWithAmPm: timeParts.length > 2 ? timeParts[2] : ""
                    property string seconds: secondsWithAmPm.replace(/\s*(AM|PM|am|pm)$/i, '')
                    property string ampm: {
                        const match = fullTimeStr.match(/\s*(AM|PM|am|pm)$/i);
                        return match ? match[0].trim() : "";
                    }
                    property bool hasSeconds: timeParts.length > 2

                    StyledText {
                        width: 75
                        text: clockText.hours.length > 1 ? clockText.hours[0] : ""
                        font.pixelSize: 120
                        font.weight: Font.Light
                        color: "white"
                        horizontalAlignment: Text.AlignHCenter
                    }

                    StyledText {
                        width: 75
                        text: clockText.hours.length > 1 ? clockText.hours[1] : clockText.hours.length > 0 ? clockText.hours[0] : ""
                        font.pixelSize: 120
                        font.weight: Font.Light
                        color: "white"
                        horizontalAlignment: Text.AlignHCenter
                    }

                    StyledText {
                        text: ":"
                        font.pixelSize: 120
                        font.weight: Font.Light
                        color: "white"
                    }

                    StyledText {
                        width: 75
                        text: clockText.minutes.length > 0 ? clockText.minutes[0] : ""
                        font.pixelSize: 120
                        font.weight: Font.Light
                        color: "white"
                        horizontalAlignment: Text.AlignHCenter
                    }

                    StyledText {
                        width: 75
                        text: clockText.minutes.length > 1 ? clockText.minutes[1] : ""
                        font.pixelSize: 120
                        font.weight: Font.Light
                        color: "white"
                        horizontalAlignment: Text.AlignHCenter
                    }

                    StyledText {
                        text: clockText.hasSeconds ? ":" : ""
                        font.pixelSize: 120
                        font.weight: Font.Light
                        color: "white"
                        visible: clockText.hasSeconds
                    }

                    StyledText {
                        width: 75
                        text: clockText.hasSeconds && clockText.seconds.length > 0 ? clockText.seconds[0] : ""
                        font.pixelSize: 120
                        font.weight: Font.Light
                        color: "white"
                        horizontalAlignment: Text.AlignHCenter
                        visible: clockText.hasSeconds
                    }

                    StyledText {
                        width: 75
                        text: clockText.hasSeconds && clockText.seconds.length > 1 ? clockText.seconds[1] : ""
                        font.pixelSize: 120
                        font.weight: Font.Light
                        color: "white"
                        horizontalAlignment: Text.AlignHCenter
                        visible: clockText.hasSeconds
                    }

                    StyledText {
                        width: 20
                        text: " "
                        font.pixelSize: 120
                        font.weight: Font.Light
                        color: "white"
                        visible: clockText.ampm !== ""
                    }

                    StyledText {
                        text: clockText.ampm
                        font.pixelSize: 120
                        font.weight: Font.Light
                        color: "white"
                        visible: clockText.ampm !== ""
                    }
                }
            }

            StyledText {
                id: dateText

                anchors.horizontalCenter: parent.horizontalCenter
                text: systemClock.date.toLocaleDateString(I18n.locale(), GreetdSettings.getEffectiveLockDateFormat())
                font.pixelSize: Theme.fontSizeXLarge
                color: "white"
                opacity: 0.9
            }

            ColumnLayout {
                id: authColumn

                width: parent.width
                spacing: Theme.spacingM

                RowLayout {
                    spacing: Theme.spacingL
                    Layout.fillWidth: true

                    Item {
                        Layout.preferredWidth: 60
                        Layout.preferredHeight: 60
                        visible: GreetdSettings.lockScreenShowProfileImage || root.pickerAvailable

                        DankCircularImage {
                            anchors.fill: parent
                            imageSource: GreeterUsersService.profileImageSource(GreeterState.username || root.pickerThemeUsername)
                            fallbackIcon: "material:person"
                        }

                        Rectangle {
                            anchors.fill: parent
                            radius: width / 2
                            color: "transparent"
                            border.color: Theme.primary
                            border.width: (avatarPickerArea.containsMouse || root.userListOpen) && !GreeterState.showPasswordInput ? 2 : 0
                            visible: root.pickerAvailable
                            Behavior on border.width {
                                NumberAnimation {
                                    duration: Theme.shortDuration
                                    easing.type: Theme.standardEasing
                                }
                            }
                        }

                        // Switch-user affordance: hover scrim over the selected user's avatar.
                        Rectangle {
                            anchors.fill: parent
                            radius: width / 2
                            color: Qt.rgba(0, 0, 0, 0.55)
                            opacity: (root.pickerAvailable && GreeterState.showPasswordInput && avatarPickerArea.containsMouse) ? 1 : 0
                            visible: opacity > 0

                            Behavior on opacity {
                                NumberAnimation {
                                    duration: Theme.shortDuration
                                    easing.type: Theme.standardEasing
                                }
                            }

                            DankIcon {
                                anchors.centerIn: parent
                                name: "switch_account"
                                size: 24
                                color: "white"
                            }
                        }

                        MouseArea {
                            id: avatarPickerArea

                            anchors.fill: parent
                            visible: root.pickerAvailable
                            hoverEnabled: true
                            cursorShape: Qt.PointingHandCursor
                            onClicked: {
                                if (GreeterState.showPasswordInput)
                                    root.returnToUserPicker();
                                else if (root.manualUsernameEntry)
                                    root.returnToUserListFromManualEntry();
                                else
                                    root.userListOpen = !root.userListOpen;
                            }
                        }
                    }

                    Rectangle {
                        property bool showPassword: false

                        Layout.fillWidth: true
                        Layout.preferredHeight: root.showUserPicker && root.userListOpen ? Math.max(60, userPicker.implicitHeight + Theme.spacingM * 2) : 60

                        clip: true
                        radius: Theme.cornerRadius
                        color: Theme.withAlpha(Theme.surfaceContainer, 0.9)
                        border.color: inputField.activeFocus ? Theme.primary : Qt.rgba(1, 1, 1, 0.3)
                        border.width: inputField.activeFocus ? 2 : 1

                        GreeterUserPicker {
                            id: userPicker

                            anchors.left: parent.left
                            anchors.right: parent.right
                            anchors.verticalCenter: root.userListOpen ? undefined : parent.verticalCenter
                            anchors.top: root.userListOpen ? parent.top : undefined
                            anchors.margins: Theme.spacingM
                            maxExpandedHeight: root.userPickerMaxHeight
                            visible: root.showUserPicker && !GreeterState.showPasswordInput
                            expanded: root.userListOpen
                            autoLoginVisible: root.autoLoginAvailable
                            autoLoginChecked: GreeterState.autoLoginOnSuccess
                            manualEntryVisible: true
                            onUserSelected: username => root.selectUser(username)
                            onToggleRequested: root.userListOpen = !root.userListOpen
                            onAutoLoginToggled: GreeterState.autoLoginOnSuccess = !GreeterState.autoLoginOnSuccess
                            onManualEntryRequested: root.enterManualUsernameEntry()
                        }

                        DankIcon {
                            id: lockIcon

                            anchors.left: parent.left
                            anchors.leftMargin: Theme.spacingM
                            anchors.verticalCenter: parent.verticalCenter
                            name: GreeterState.showPasswordInput ? "lock" : "person"
                            size: 20
                            color: inputField.activeFocus ? Theme.primary : Theme.surfaceVariantText
                            visible: !root.showUserPicker
                        }

                        TextInput {
                            id: inputField

                            property bool syncingFromState: false
                            readonly property string sharedText: GreeterState.showPasswordInput ? GreeterState.passwordBuffer : GreeterState.usernameInput

                            // Another display or the login service may have changed
                            // the field. Do not feed that change back as a local edit.
                            function syncInput() {
                                if (text === sharedText)
                                    return;
                                parent.showPassword = false;
                                syncingFromState = true;
                                text = sharedText;
                                cursorPosition = text.length;
                                syncingFromState = false;
                            }
                            onSharedTextChanged: syncInput()

                            anchors.fill: parent
                            anchors.leftMargin: lockIcon.width + Theme.spacingM * 2
                            anchors.rightMargin: {
                                let margin = Theme.spacingM;
                                if (GreeterState.showPasswordInput && revealButton.visible) {
                                    margin += revealButton.width;
                                }
                                if (externalAuthButton.visible) {
                                    margin += externalAuthButton.width;
                                }
                                if (virtualKeyboardButton.visible) {
                                    margin += virtualKeyboardButton.width;
                                }
                                if (enterButton.visible) {
                                    margin += enterButton.width + 2;
                                }
                                return margin;
                            }
                            enabled: !root.showUserPicker || GreeterState.showPasswordInput
                            opacity: 0
                            focus: !root.showUserPicker || GreeterState.showPasswordInput
                            echoMode: GreeterState.showPasswordInput ? (parent.showPassword ? TextInput.Normal : TextInput.Password) : TextInput.Normal

                            // Contract the on-screen Keyboard drives its target through.
                            function insertText(value) {
                                if (value)
                                    insert(cursorPosition, value);
                            }

                            function backspace() {
                                if (cursorPosition > 0)
                                    remove(cursorPosition - 1, cursorPosition);
                            }

                            onTextChanged: {
                                if (syncingFromState)
                                    return;
                                if (GreeterState.showPasswordInput) {
                                    GreeterState.passwordBuffer = text;
                                    if (!text || text.length === 0)
                                        GreeterState.passwordSubmitRequested = false;
                                } else {
                                    GreeterState.usernameInput = text;
                                }
                            }
                            onAccepted: {
                                if (GreeterState.showPasswordInput) {
                                    root.startAuthSession(true);
                                } else {
                                    if (text.trim()) {
                                        root.submitUsername(text);
                                        syncingFromState = true;
                                        text = "";
                                        syncingFromState = false;
                                    }
                                }
                            }

                            Component.onCompleted: {
                                syncInput();
                                if (isPrimaryScreen && !powerMenu.isVisible)
                                    forceActiveFocus();
                            }
                            onVisibleChanged: {
                                if (visible && isPrimaryScreen && !powerMenu.isVisible)
                                    forceActiveFocus();
                            }
                        }

                        KeyboardController {
                            id: keyboard_controller
                            target: inputField
                            rootObject: root
                        }

                        StyledText {
                            id: placeholder

                            anchors.left: lockIcon.right
                            anchors.leftMargin: Theme.spacingM
                            anchors.right: (GreeterState.showPasswordInput && revealButton.visible ? revealButton.left : (externalAuthButton.visible ? externalAuthButton.left : (virtualKeyboardButton.visible ? virtualKeyboardButton.left : (enterButton.visible ? enterButton.left : parent.right))))
                            anchors.rightMargin: 2
                            anchors.verticalCenter: parent.verticalCenter
                            text: {
                                if (GreeterState.unlocking) {
                                    return I18n.tr("Logging in...");
                                }
                                if (Greetd.state !== GreetdState.Inactive && !GreeterState.awaitingExternalAuth && !GreeterState.pendingPasswordResponse) {
                                    return I18n.tr("Authenticating...");
                                }
                                if (GreeterState.showPasswordInput) {
                                    return I18n.tr("Password...");
                                }
                                if (root.showUserPicker) {
                                    return "";
                                }
                                return I18n.tr("Username...");
                            }
                            color: (GreeterState.unlocking || (Greetd.state !== GreetdState.Inactive && !GreeterState.awaitingExternalAuth && !GreeterState.pendingPasswordResponse)) ? Theme.primary : Theme.outline
                            font.pixelSize: Theme.fontSizeMedium
                            opacity: (GreeterState.showPasswordInput ? GreeterState.passwordBuffer.length === 0 : (root.showUserPicker ? false : GreeterState.usernameInput.length === 0)) ? 1 : 0

                            Behavior on opacity {
                                NumberAnimation {
                                    duration: Theme.mediumDuration
                                    easing.type: Theme.standardEasing
                                }
                            }

                            Behavior on color {
                                ColorAnimation {
                                    duration: Theme.shortDuration
                                    easing.type: Theme.standardEasing
                                }
                            }
                        }

                        StyledText {
                            anchors.left: lockIcon.right
                            anchors.leftMargin: Theme.spacingM
                            anchors.right: (GreeterState.showPasswordInput && revealButton.visible ? revealButton.left : (externalAuthButton.visible ? externalAuthButton.left : (virtualKeyboardButton.visible ? virtualKeyboardButton.left : (enterButton.visible ? enterButton.left : parent.right))))
                            anchors.rightMargin: 2
                            anchors.verticalCenter: parent.verticalCenter
                            text: {
                                if (GreeterState.showPasswordInput) {
                                    if (parent.showPassword) {
                                        return GreeterState.passwordBuffer;
                                    }
                                    return "•".repeat(GreeterState.passwordBuffer.length);
                                }
                                return GreeterState.usernameInput;
                            }
                            color: Theme.surfaceText
                            font.pixelSize: (GreeterState.showPasswordInput && !parent.showPassword) ? Theme.fontSizeLarge : Theme.fontSizeMedium
                            opacity: (GreeterState.showPasswordInput ? GreeterState.passwordBuffer.length > 0 : (root.showUserPicker ? false : GreeterState.usernameInput.length > 0)) ? 1 : 0
                            clip: true
                            elide: Text.ElideNone
                            horizontalAlignment: implicitWidth > width ? Text.AlignRight : Text.AlignLeft

                            Behavior on opacity {
                                NumberAnimation {
                                    duration: Theme.mediumDuration
                                    easing.type: Theme.standardEasing
                                }
                            }
                        }

                        DankActionButton {
                            id: revealButton

                            anchors.right: externalAuthButton.visible ? externalAuthButton.left : (virtualKeyboardButton.visible ? virtualKeyboardButton.left : (enterButton.visible ? enterButton.left : parent.right))
                            anchors.rightMargin: 0
                            anchors.verticalCenter: parent.verticalCenter
                            iconName: parent.showPassword ? "visibility_off" : "visibility"
                            buttonSize: 32
                            visible: GreeterState.showPasswordInput && GreeterState.passwordBuffer.length > 0 && (Greetd.state === GreetdState.Inactive || GreeterState.awaitingExternalAuth || GreeterState.pendingPasswordResponse) && !GreeterState.unlocking
                            enabled: visible
                            onVisibleChanged: {
                                if (!visible)
                                    parent.showPassword = false;
                            }
                            onClicked: parent.showPassword = !parent.showPassword
                        }
                        DankActionButton {
                            id: externalAuthButton

                            anchors.right: virtualKeyboardButton.visible ? virtualKeyboardButton.left : (enterButton.visible ? enterButton.left : parent.right)
                            anchors.rightMargin: 0
                            anchors.verticalCenter: parent.verticalCenter
                            iconName: root.greeterPamHasFprint ? "fingerprint" : "key"
                            buttonSize: 32
                            visible: GreeterState.showPasswordInput && root.greeterExternalAuthAvailable && GreeterState.passwordBuffer.length === 0 && (Greetd.state === GreetdState.Inactive || GreeterState.awaitingExternalAuth || GreeterState.pendingPasswordResponse) && !GreeterState.unlocking
                            enabled: visible
                            onClicked: root.startAuthSession(false)
                        }
                        DankActionButton {
                            id: virtualKeyboardButton

                            anchors.right: enterButton.visible ? enterButton.left : parent.right
                            anchors.rightMargin: enterButton.visible ? 0 : Theme.spacingS
                            anchors.verticalCenter: parent.verticalCenter
                            iconName: "keyboard"
                            buttonSize: 32
                            visible: (Greetd.state === GreetdState.Inactive || GreeterState.awaitingExternalAuth || GreeterState.pendingPasswordResponse) && !GreeterState.unlocking && (!root.showUserPicker || GreeterState.showPasswordInput)
                            enabled: visible
                            onClicked: {
                                if (keyboard_controller.isKeyboardActive) {
                                    keyboard_controller.hide();
                                } else {
                                    keyboard_controller.show();
                                }
                            }
                        }

                        DankActionButton {
                            id: enterButton

                            anchors.right: parent.right
                            anchors.rightMargin: 2
                            anchors.verticalCenter: parent.verticalCenter
                            iconName: "keyboard_return"
                            buttonSize: 36
                            visible: (Greetd.state === GreetdState.Inactive || GreeterState.awaitingExternalAuth || GreeterState.pendingPasswordResponse) && !GreeterState.unlocking && (!root.showUserPicker || GreeterState.showPasswordInput)
                            enabled: true
                            onClicked: {
                                if (GreeterState.showPasswordInput) {
                                    root.startAuthSession(true);
                                } else {
                                    if (inputField.text.trim()) {
                                        root.submitUsername(inputField.text);
                                        inputField.text = "";
                                    }
                                }
                            }

                            Behavior on opacity {
                                NumberAnimation {
                                    duration: Theme.shortDuration
                                    easing.type: Theme.standardEasing
                                }
                            }
                        }

                        Behavior on border.color {
                            ColorAnimation {
                                duration: Theme.shortDuration
                                easing.type: Theme.standardEasing
                            }
                        }

                        Behavior on Layout.preferredHeight {
                            NumberAnimation {
                                duration: Theme.mediumDuration
                                easing.type: Theme.standardEasing
                            }
                        }
                    }
                }

                Item {
                    Layout.fillWidth: true
                    Layout.preferredHeight: (root.showAccountSwitchLink || GreeterState.showPasswordInput) ? 42 : 0
                    visible: root.showAccountSwitchLink || GreeterState.showPasswordInput

                    Rectangle {
                        id: accountSwitchButton

                        anchors.horizontalCenter: parent.horizontalCenter
                        anchors.verticalCenter: parent.verticalCenter
                        width: Math.min(parent.width, Math.max(164, accountSwitchLabel.implicitWidth + Theme.spacingL * 2))
                        height: 36
                        radius: Theme.cornerRadius
                        color: accountSwitchMouse.containsMouse
                            ? Theme.withAlpha(Theme.surfaceContainer, 0.95)
                            : Theme.withAlpha(Theme.surfaceContainer, 0.55)
                        border.color: accountSwitchMouse.activeFocus
                            ? Theme.primary
                            : Theme.withAlpha(Theme.primary, 0.48)
                        border.width: accountSwitchMouse.activeFocus ? 2 : 1

                        StyledText {
                            id: accountSwitchLabel

                            anchors.centerIn: parent
                            text: GreeterState.showPasswordInput && !root.pickerAvailable
                                ? I18n.tr("Change username")
                                : I18n.tr("Back to user list", "greeter link to return from manual username entry to user picker")
                            color: Theme.surfaceText
                            font.pixelSize: Theme.fontSizeSmall
                            font.weight: Font.Medium
                        }

                        MouseArea {
                            id: accountSwitchMouse

                            anchors.fill: parent
                            hoverEnabled: true
                            cursorShape: Qt.PointingHandCursor
                            activeFocusOnTab: true
                            Accessible.role: Accessible.Button
                            Accessible.name: accountSwitchLabel.text
                            onClicked: {
                                if (GreeterState.showPasswordInput)
                                    root.returnToUserPicker();
                                else
                                    root.returnToUserListFromManualEntry();
                            }
                            Keys.onReturnPressed: event => {
                                if (GreeterState.showPasswordInput)
                                    root.returnToUserPicker();
                                else
                                    root.returnToUserListFromManualEntry();
                                event.accepted = true;
                            }
                            Keys.onSpacePressed: event => {
                                if (GreeterState.showPasswordInput)
                                    root.returnToUserPicker();
                                else
                                    root.returnToUserListFromManualEntry();
                                event.accepted = true;
                            }
                        }
                    }
                }

                StyledText {
                    Layout.fillWidth: true
                    Layout.preferredHeight: 38
                    Layout.topMargin: -Theme.spacingS
                    Layout.bottomMargin: -Theme.spacingS
                    text: root.authDisplayMessage
                    color: root.authFeedbackMessage !== "" ? Theme.error : Theme.surfaceVariantText
                    font.pixelSize: Theme.fontSizeSmall
                    horizontalAlignment: Text.AlignHCenter
                    wrapMode: Text.WordWrap
                    maximumLineCount: 2
                    opacity: root.authDisplayMessage !== "" ? 1 : 0

                    Behavior on opacity {
                        NumberAnimation {
                            duration: Theme.shortDuration
                            easing.type: Theme.standardEasing
                        }
                    }
                }
            }
        }

        Row {
            anchors.top: parent.top
            anchors.right: parent.right
            anchors.margins: Theme.spacingXL
            spacing: Theme.spacingL

            Item {
                width: keyboardLayoutRow.width
                height: keyboardLayoutRow.height
                anchors.verticalCenter: parent.verticalCenter
                visible: {
                    if (CompositorService.isNiri) {
                        return NiriService.keyboardLayoutNames.length > 1;
                    } else if (CompositorService.isHyprland) {
                        return hyprlandLayoutCount > 1;
                    }
                    return false;
                }

                Row {
                    id: keyboardLayoutRow
                    spacing: Theme.spacingXS

                    Item {
                        width: Theme.iconSize
                        height: Theme.iconSize

                        DankIcon {
                            name: "keyboard"
                            size: Theme.iconSize
                            color: "white"
                            anchors.centerIn: parent
                        }
                    }

                    Item {
                        width: childrenRect.width
                        height: Theme.iconSize

                        StyledText {
                            text: {
                                if (CompositorService.isNiri) {
                                    return LayoutCodes.layoutCode(NiriService.getCurrentKeyboardLayoutName());
                                } else if (CompositorService.isHyprland) {
                                    return hyprlandCurrentLayout;
                                }
                                return "";
                            }
                            font.pixelSize: Theme.fontSizeMedium
                            font.weight: Font.Light
                            color: "white"
                            anchors.verticalCenter: parent.verticalCenter
                        }
                    }
                }

                MouseArea {
                    id: keyboardLayoutArea
                    anchors.fill: parent
                    hoverEnabled: true
                    cursorShape: Qt.PointingHandCursor
                    onClicked: {
                        if (CompositorService.isNiri) {
                            NiriService.cycleKeyboardLayout();
                        } else if (CompositorService.isHyprland) {
                            Quickshell.execDetached(["hyprctl", "switchxkblayout", hyprlandKeyboard, "next"]);
                            updateHyprlandLayout();
                        }
                    }
                }
            }

            Rectangle {
                width: 1
                height: 24
                color: Qt.rgba(255, 255, 255, 0.2)
                anchors.verticalCenter: parent.verticalCenter
                visible: {
                    const keyboardVisible = (CompositorService.isNiri && NiriService.keyboardLayoutNames.length > 1) || (CompositorService.isHyprland && hyprlandLayoutCount > 1);
                    return keyboardVisible && GreetdSettings.lockScreenShowWeather && WeatherService.weather.available;
                }
            }

            Row {
                spacing: Theme.spacingXS
                visible: GreetdSettings.lockScreenShowWeather && WeatherService.weather.available
                anchors.verticalCenter: parent.verticalCenter

                DankIcon {
                    name: WeatherService.getWeatherIcon(WeatherService.weather.wCode)
                    size: Theme.iconSize
                    color: "white"
                    anchors.verticalCenter: parent.verticalCenter
                }

                StyledText {
                    text: (GreetdSettings.useFahrenheit ? WeatherService.weather.tempF : WeatherService.weather.temp) + "°"
                    font.pixelSize: Theme.fontSizeLarge
                    font.weight: Font.Light
                    color: "white"
                    anchors.verticalCenter: parent.verticalCenter
                }
            }

            Rectangle {
                width: 1
                height: 24
                color: Qt.rgba(255, 255, 255, 0.2)
                anchors.verticalCenter: parent.verticalCenter
                visible: GreetdSettings.lockScreenShowWeather && WeatherService.weather.available && (NetworkService.networkStatus !== "disconnected" || BluetoothService.enabled || (AudioService.sink && AudioService.sink.audio) || BatteryService.batteryAvailable)
            }

            Row {
                spacing: Theme.spacingM
                anchors.verticalCenter: parent.verticalCenter
                visible: NetworkService.networkStatus !== "disconnected" || (BluetoothService.available && BluetoothService.enabled) || (AudioService.sink && AudioService.sink.audio)

                DankIcon {
                    name: NetworkService.networkStatus === "ethernet" ? "lan" : NetworkService.wifiSignalIcon
                    size: Theme.iconSize - 2
                    color: NetworkService.networkStatus !== "disconnected" ? "white" : Qt.rgba(255, 255, 255, 0.5)
                    anchors.verticalCenter: parent.verticalCenter
                    visible: NetworkService.networkStatus !== "disconnected"
                }

                DankIcon {
                    name: "bluetooth"
                    size: Theme.iconSize - 2
                    color: "white"
                    anchors.verticalCenter: parent.verticalCenter
                    visible: BluetoothService.available && BluetoothService.enabled
                }

                DankIcon {
                    name: {
                        if (!AudioService.sink?.audio) {
                            return "volume_up";
                        }
                        if (AudioService.sink.audio.muted)
                            return "volume_off";
                        if (AudioService.sink.audio.volume === 0)
                            return "volume_mute";
                        if (AudioService.sink.audio.volume * 100 < 33) {
                            return "volume_down";
                        }
                        return "volume_up";
                    }
                    size: Theme.iconSize - 2
                    color: (AudioService.sink && AudioService.sink.audio && (AudioService.sink.audio.muted || AudioService.sink.audio.volume === 0)) ? Qt.rgba(255, 255, 255, 0.5) : "white"
                    anchors.verticalCenter: parent.verticalCenter
                    visible: AudioService.sink && AudioService.sink.audio
                }
            }

            Rectangle {
                width: 1
                height: 24
                color: Qt.rgba(255, 255, 255, 0.2)
                anchors.verticalCenter: parent.verticalCenter
                visible: BatteryService.batteryAvailable && (NetworkService.networkStatus !== "disconnected" || BluetoothService.enabled || (AudioService.sink && AudioService.sink.audio))
            }

            Row {
                spacing: Theme.spacingXS
                visible: BatteryService.batteryAvailable
                anchors.verticalCenter: parent.verticalCenter

                DankIcon {
                    name: {
                        if (BatteryService.isCharging) {
                            if (BatteryService.batteryLevel >= 90) {
                                return "battery_charging_full";
                            }

                            if (BatteryService.batteryLevel >= 80) {
                                return "battery_charging_90";
                            }

                            if (BatteryService.batteryLevel >= 60) {
                                return "battery_charging_80";
                            }

                            if (BatteryService.batteryLevel >= 50) {
                                return "battery_charging_60";
                            }

                            if (BatteryService.batteryLevel >= 30) {
                                return "battery_charging_50";
                            }

                            if (BatteryService.batteryLevel >= 20) {
                                return "battery_charging_30";
                            }

                            return "battery_charging_20";
                        }
                        if (BatteryService.isPluggedIn) {
                            if (BatteryService.batteryLevel >= 90) {
                                return "battery_charging_full";
                            }

                            if (BatteryService.batteryLevel >= 80) {
                                return "battery_charging_90";
                            }

                            if (BatteryService.batteryLevel >= 60) {
                                return "battery_charging_80";
                            }

                            if (BatteryService.batteryLevel >= 50) {
                                return "battery_charging_60";
                            }

                            if (BatteryService.batteryLevel >= 30) {
                                return "battery_charging_50";
                            }

                            if (BatteryService.batteryLevel >= 20) {
                                return "battery_charging_30";
                            }

                            return "battery_charging_20";
                        }
                        if (BatteryService.batteryLevel >= 95) {
                            return "battery_full";
                        }

                        if (BatteryService.batteryLevel >= 85) {
                            return "battery_6_bar";
                        }

                        if (BatteryService.batteryLevel >= 70) {
                            return "battery_5_bar";
                        }

                        if (BatteryService.batteryLevel >= 55) {
                            return "battery_4_bar";
                        }

                        if (BatteryService.batteryLevel >= 40) {
                            return "battery_3_bar";
                        }

                        if (BatteryService.batteryLevel >= 25) {
                            return "battery_2_bar";
                        }

                        return "battery_1_bar";
                    }
                    size: Theme.iconSize
                    color: {
                        if (BatteryService.isLowBattery && !BatteryService.isCharging) {
                            return Theme.error;
                        }

                        if (BatteryService.isCharging || BatteryService.isPluggedIn) {
                            return Theme.primary;
                        }

                        return "white";
                    }
                    anchors.verticalCenter: parent.verticalCenter
                }

                StyledText {
                    text: BatteryService.batteryLevel + "%"
                    font.pixelSize: Theme.fontSizeLarge
                    font.weight: Font.Light
                    color: "white"
                    anchors.verticalCenter: parent.verticalCenter
                }
            }
        }

        DankActionButton {
            anchors.bottom: parent.bottom
            anchors.left: parent.left
            anchors.margins: Theme.spacingXL
            visible: GreetdSettings.lockScreenShowPowerActions
            iconName: "power_settings_new"
            iconColor: Theme.error
            buttonSize: 40
            onClicked: powerMenu.show()
        }

        Item {
            anchors.bottom: parent.bottom
            anchors.right: parent.right
            anchors.margins: Theme.spacingXL
            width: Math.max(200, currentSessionMetrics.width + 80)
            height: 60

            StyledTextMetrics {
                id: currentSessionMetrics
                text: root.currentSessionName
            }

            property real longestSessionWidth: {
                let maxWidth = 0;
                for (var i = 0; i < sessionMetricsInstantiator.count; i++) {
                    const item = sessionMetricsInstantiator.objectAt(i);
                    if (item && item.width > maxWidth) {
                        maxWidth = item.width;
                    }
                }
                return maxWidth;
            }

            Instantiator {
                id: sessionMetricsInstantiator
                model: GreeterState.sessionList
                delegate: StyledTextMetrics {
                    text: modelData
                }
            }

            DankDropdown {
                id: sessionDropdown
                anchors.fill: parent
                text: ""
                description: ""
                currentValue: root.currentSessionName
                options: GreeterState.sessionList
                enableFuzzySearch: GreeterState.sessionList.length > 5
                popupWidthOffset: 0
                popupWidth: Math.max(250, parent.longestSessionWidth + 100)
                openUpwards: true
                alignPopupRight: true
                onValueChanged: value => {
                    const idx = GreeterState.sessionList.indexOf(value);
                    if (idx < 0)
                        return;
                    GreeterState.manualSessionPath = GreeterState.sessions[idx].path;
                }
            }
        }
    }

    // Desktop files finish loading in arbitrary order. Always derive the
    // displayed label and the launch request from the same complete entry.
    readonly property string defaultSessionPath: "/usr/share/wayland-sessions/greyward-labwc.desktop"
    readonly property var currentSession: {
        const entries = GreeterState.sessions;
        const chosen = GreeterState.manualSessionPath;
        if (chosen)
            return entries.find(item => item.path === chosen) ?? null;
        if (GreetdMemory.memoryReady && GreetdSettings.settingsLoaded && GreetdSettings.rememberLastSession) {
            const saved = GreetdMemory.lastSessionId;
            const id = GreetdMemory.lastSessionDesktopId || desktopIdFromPath(saved);
            const match = entries.find(item => item.path === saved)
                || (!saved && entries.find(item => item.id === id));
            if (match)
                return match;
        }
        return entries.find(item => item.path === defaultSessionPath) ?? null;
    }
    readonly property string currentSessionName: currentSession?.name ?? I18n.tr("Select a session")

    readonly property var sessionDirs: {
        const homeDir = Quickshell.env("HOME") || "";
        const dirs = ["/usr/share/wayland-sessions", "/usr/share/xsessions", "/usr/local/share/wayland-sessions", "/usr/local/share/xsessions"];

        if (homeDir) {
            dirs.push(homeDir + "/.local/share/wayland-sessions");
            dirs.push(homeDir + "/.local/share/xsessions");
        }

        if (xdgDataDirs) {
            xdgDataDirs.split(":").forEach(dir => {
                if (dir) {
                    dirs.push(dir + "/wayland-sessions");
                    dirs.push(dir + "/xsessions");
                }
            });
        }

        return Array.from(new Set(dirs.reverse()));
    }

    property var requestedFiles: ({})

    function _addSession(path, name, exec, desktopNames) {
        if (!name || !exec)
            return;
        const entries = GreeterState.sessions.slice();
        const index = entries.findIndex(item => item.name === name);
        const item = {path, name, exec, desktopNames, id: desktopIdFromPath(path)};
        if (index >= 0) {
            if (path !== defaultSessionPath)
                return;
            entries[index] = item;
        } else {
            entries.push(item);
        }
        entries.sort((a, b) => {
            const priority = Number(b.path === defaultSessionPath) - Number(a.path === defaultSessionPath);
            return priority || a.name.localeCompare(b.name);
        });
        GreeterState.sessions = entries;
    }

    function _parseDesktopFile(content, path) {
        let name = "";
        let exec = "";
        let desktopNames = "";
        const lines = content.split("\n");
        for (let i = 0; i < lines.length; i++) {
            const line = lines[i];
            if (!name && line.startsWith("Name="))
                name = line.substring(5).trim();
            else if (!exec && line.startsWith("Exec="))
                exec = line.substring(5).trim();
            else if (!desktopNames && line.startsWith("DesktopNames="))
                desktopNames = line.substring(13).trim();
        }
        _addSession(path, name, exec, desktopNames);
    }

    function sessionLaunchEnv(sessionDesktopId, desktopNames) {
        const env = ["XDG_SESSION_TYPE=wayland"];
        const desktopSession = (sessionDesktopId || "").replace(/\.desktop$/, "");
        if (desktopSession)
            env.push("XDG_SESSION_DESKTOP=" + desktopSession, "DESKTOP_SESSION=" + desktopSession);
        const currentDesktop = (desktopNames || "").replace(/;/g, ":").replace(/^:+|:+$/g, "");
        if (currentDesktop)
            env.push("XDG_CURRENT_DESKTOP=" + currentDesktop);
        return env;
    }

    function _loadDesktopFile(filePath) {
        if (requestedFiles[filePath])
            return;
        requestedFiles[filePath] = true;
        desktopFileLoader.createObject(root, {
            "filePath": filePath
        });
    }

    Component {
        id: desktopFileLoader

        FileView {
            id: fv
            property string filePath: ""
            path: filePath

            onLoaded: {
                root._parseDesktopFile(text(), filePath);
                fv.destroy();
            }

            onLoadFailed: {
                fv.destroy();
            }
        }
    }

    Repeater {
        model: isPrimaryScreen ? sessionDirs : []

        Item {
            required property string modelData

            FolderListModel {
                folder: encodeFileUrl(modelData)
                nameFilters: ["*.desktop"]
                showDirs: false
                showDotAndDotDot: false

                onStatusChanged: {
                    if (status !== FolderListModel.Ready)
                        return;
                    for (let i = 0; i < count; i++) {
                        let fp = get(i, "filePath");
                        if (fp.startsWith("file://"))
                            fp = fp.substring(7);
                        root._loadDesktopFile(fp);
                    }
                }
            }
        }
    }

    Connections {
        target: Greetd
        enabled: isPrimaryScreen

        function onAuthMessage(message, error, responseRequired, echoResponse) {
            if (responseRequired) {
                GreeterState.awaitingExternalAuth = false;
                GreeterState.pendingPasswordResponse = true;
                // An external method may fall back while the user is still
                // typing. Only an explicit submission may answer this prompt.
                if (GreeterState.passwordSubmitRequested)
                    root.submitBufferedPassword();
                else
                    GreeterState.pausePrompt();
                return;
            }
            GreeterState.pendingPasswordResponse = false;
            if (!GreeterState.passwordSubmitRequested)
                GreeterState.awaitingExternalAuth = root.greeterExternalAuthAvailable;
            GreeterState.waitForPrompt(GreeterState.awaitingExternalAuth || (GreeterState.passwordSubmitRequested && root.greeterPamHasExternalAuth));
            Greetd.respond("");
        }

        function onStateChanged() {
            if (Greetd.state === GreetdState.Inactive)
                GreeterState.stopPrompt();
        }

        function onReadyToLaunch() {
            GreeterState.stopPrompt();
            GreeterState.passwordBuffer = "";
            GreeterState.clearFeedback();
            const selected = root.currentSession;
            if (!selected) {
                GreeterState.fail("session");
                return;
            }

            GreeterState.unlocking = true;
            if (GreetdSettings.rememberLastSession) {
                GreetdMemory.setLastSession(selected.path, selected.id);
            } else if (GreetdMemory.lastSessionId || GreetdMemory.lastSessionDesktopId) {
                GreetdMemory.setLastSession("", "");
            }
            if (GreetdSettings.rememberLastUser) {
                GreetdMemory.setLastSuccessfulUser(GreeterState.username);
            } else if (GreetdMemory.lastSuccessfulUser) {
                GreetdMemory.setLastSuccessfulUser("");
            }
            if (GreeterState.autoLoginOnSuccess)
                greeterAutoLoginPendingProcess.running = true;
            const env = sessionLaunchEnv(selected.id, selected.desktopNames).concat(["DMS_GREETER_AUTH_TIME=" + Math.floor(Date.now() / 1000)]);
            if (Quickshell.env("DMS_VOID") === "1")
                env.push("LIBSEAT_BACKEND=logind");
            GreeterState.scheduleLaunch(selected.exec, env);
        }

        function onAuthFailure(message) {
            GreeterState.fail(root.isLikelyLockoutMessage(message) ? "max" : "fail");
        }

        function onError(error) {
            GreeterState.fail("error");
        }
    }

    LockPowerMenu {
        id: powerMenu
        showLogout: false
        powerActionConfirmOverride: GreetdSettings.powerActionConfirm
        powerActionHoldDurationOverride: GreetdSettings.powerActionHoldDuration
        powerMenuActionsOverride: GreetdSettings.powerMenuActions
        powerMenuDefaultActionOverride: GreetdSettings.powerMenuDefaultAction
        powerMenuGridLayoutOverride: GreetdSettings.powerMenuGridLayout
        requiredActions: ["poweroff"]
        onClosed: {
            if (isPrimaryScreen && inputField && inputField.forceActiveFocus) {
                Qt.callLater(() => inputField.forceActiveFocus());
            }
        }
    }
}
