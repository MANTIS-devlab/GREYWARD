pragma Singleton
pragma ComponentBehavior: Bound
import QtQuick
import Quickshell
import Quickshell.Services.Greetd
import Quickshell.Io
import qs.Common

Singleton {
    id: root

    // One read per seat, for presentation only. greetd owns authentication.
    // Follow the direct auth includes we know, never unrelated PAM stacks.
    property var loginEntries: []
    property var authFiles: ({})
    readonly property var includes: {
        const names = ["system-auth", "password-auth", "postlogin", "common-auth",
                       "system-login", "system-local-login", "common-auth-pc", "login"];
        return names.filter(name => loginEntries.some(line =>
            line === "@include " + name || line === "auth include " + name || line === "auth substack " + name));
    }

    component PamFile: FileView {
        required property string stackName
        property bool vendor: false
        path: (vendor ? "/usr/lib" : "/etc") + "/pam.d/" + stackName
        printErrors: false
        onLoaded: root.recordStack(stackName, text())
        onLoadFailed: error => {
            if (!vendor && error === FileViewError.FileNotFound)
                vendor = true;
        }
    }

    PamFile { stackName: "greetd" }

    Instantiator {
        model: root.includes
        delegate: PamFile {
            required property string modelData
            stackName: modelData
        }
    }

    function recordStack(name, text) {
        const entries = text.split("\n").map(line => line.split("#")[0].trim().replace(/\s+/g, " ").replace(/^-auth /, "auth "))
            .filter(line => line.startsWith("auth ") || line.startsWith("@include "));
        if (name === "greetd")
            loginEntries = entries;
        authFiles = Object.assign({}, authFiles, { [name]: entries });
    }

    function hasModule(module) {
        return Object.values(authFiles).some(lines => lines.some(line => {
            const match = /^auth (?:\[[^\]]+\]|\S+) (?:\S+\/)?([^/ ]+)(?: |$)/.exec(line);
            return match && match[1] === module;
        }));
    }

    readonly property bool hasSecurityKey: hasModule("pam_u2f.so")
    readonly property bool hasFaceAuth: hasModule("pam_howdy.so")
    readonly property bool fingerprintStack: hasModule("pam_fprintd.so")
    property bool hasFingerprint: false
    onFingerprintStackChanged: {
        if (!fingerprintStack)
            return;
        // Only query a configured reader. Preserve PAM hints if the bus is unavailable.
        Proc.runCommand("greeterFingerprint", ["sh", "-c",
            "exec gdbus call --system --timeout 2 --dest net.reactivated.Fprint --object-path /net/reactivated/Fprint/Manager --method net.reactivated.Fprint.Manager.GetDevices"],
            (output, status) => { root.hasFingerprint = status !== 0 || output.includes("objectpath"); }, 0, 3000);
    }

    property string passwordBuffer: ""
    property string username: ""
    property string usernameInput: ""
    property bool showPasswordInput: false
    property string pamState: ""
    property bool unlocking: false

    property var sessions: []
    readonly property var sessionList: sessions.map(item => item.name)
    property string manualSessionPath: ""

    // One conversation per seat, even when the initiating screen goes away.
    property string externalAuthAutoStartedForUser: ""
    property bool autoLoginOnSuccess: false
    property bool awaitingExternalAuth: false
    property bool pendingPasswordResponse: false
    property bool passwordSubmitRequested: false

    function waitForPrompt(external) {
        authTimeout.interval = external ? 30000 : 10000;
        authTimeout.restart();
    }

    function pausePrompt() {
        authTimeout.stop();
    }

    function stopPrompt() {
        authTimeout.stop();
        pendingPasswordResponse = false;
        passwordSubmitRequested = false;
        awaitingExternalAuth = false;
    }

    function clearFeedback() {
        placeholderDelay.stop();
        pamState = "";
    }

    function fail(reason) {
        stopPrompt();
        launchTimeout.stop();
        memoryFlushTimer.stop();
        memoryFlushTimer.command = "";
        memoryFlushTimer.environment = [];
        unlocking = false;
        passwordBuffer = "";
        pamState = reason;
        placeholderDelay.restart();
        Greetd.cancelSession();
    }

    function scheduleLaunch(command, environment) {
        memoryFlushTimer.command = command;
        memoryFlushTimer.environment = environment;
        launchTimeout.restart();
        memoryFlushTimer.restart();
    }

    Timer {
        id: memoryFlushTimer
        property string command: ""
        property var environment: []
        interval: 120
        onTriggered: {
            if (!root.unlocking || !command)
                return;
            const sessionCommand = command;
            const launchEnv = environment;
            command = "";
            environment = [];
            const sessionArgs = sessionCommand.trim().split(/\s+/);
            const needsVoidDbusSession = Quickshell.env("DMS_VOID") === "1" && !Quickshell.env("DBUS_SESSION_BUS_ADDRESS") && sessionArgs[0] !== "dbus-run-session";
            const launchArgs = needsVoidDbusSession ? ["dbus-run-session"].concat(sessionArgs) : sessionArgs;
            Greetd.launch(launchArgs, launchEnv);
        }
    }

    Timer {
        id: authTimeout
        onTriggered: {
            if (!root.unlocking && Greetd.state !== GreetdState.Inactive)
                root.fail("error");
        }
    }

    Timer {
        id: launchTimeout
        interval: 8000
        onTriggered: {
            if (root.unlocking)
                root.fail("error");
        }
    }

    Timer {
        id: placeholderDelay
        interval: 4000
        onTriggered: root.clearFeedback()
    }

    function reset() {
        showPasswordInput = false;
        username = "";
        usernameInput = "";
        passwordBuffer = "";
        pamState = "";
    }
}
