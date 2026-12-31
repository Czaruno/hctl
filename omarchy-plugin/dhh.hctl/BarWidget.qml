import QtQuick
import Quickshell
import Quickshell.Io
import qs.Commons
import qs.Commons as Commons
import qs.Ui

BarWidget {
  id: root
  moduleName: "dhh.hctl"
  implicitWidth: button.implicitWidth
  implicitHeight: button.implicitHeight

  property bool popupOpen: false
  property bool hasAlert: false
  property bool alertIsTest: false
  property string lastAlertId: ""
  property string lastRawJson: ""
  property string alertHouse: ""
  property string alertHouseSlug: ""
  property string alertName: ""
  property string alertMessage: ""
  property string alertTimestamp: ""
  property string snapshotPath: ""
  property string actionLabel: ""
  property var actionArgs: []
  property string defaultCameraSlug: "front-doorbell"
  property string defaultCameraLabel: "Front Door"
  property string cameraSlug: defaultCameraSlug
  property string statusLine: ""
  property int imageNonce: 0
  property int snapGen: 0

  readonly property string cacheDir: {
    var hctlDir = String(Quickshell.env("HCTL_CACHE_DIR") || "").trim()
    if (hctlDir !== "") return hctlDir.replace(/\/+$/, "")
    var xdg = String(Quickshell.env("XDG_CACHE_HOME") || "").trim()
    if (xdg !== "") return xdg.replace(/\/+$/, "") + "/hctl"
    return (Quickshell.env("HOME") || "") + "/.cache/hctl"
  }
  readonly property string alertFilePath: cacheDir + "/alert.json"

  function close() {
    popupOpen = false
  }

  function safeSlug(val, fallback) {
    var s = String(val || "").trim()
    return /^[a-zA-Z0-9._-]+$/.test(s) ? s : fallback
  }

  function plainText(val, maxLen) {
    var s = String(val || "").replace(/[<>]/g, "").trim()
    return maxLen > 0 ? s.slice(0, maxLen) : s
  }

  function safeSnapshot(val) {
    var s = String(val || "").trim()
    if (s === "" || s.indexOf("..") !== -1) return ""
    if (!s.endsWith(".jpg") && !s.endsWith(".jpeg") && !s.endsWith(".png")) return ""
    if (root.cacheDir !== "" && !s.startsWith(root.cacheDir + "/")) return ""
    return s
  }

  function validateActionArgs(arr) {
    if (!Array.isArray(arr)) return []
    if (arr.length === 4 && arr[0] === "lutron" && arr[1] === "cco" && arr[2] === "trigger") {
      var target = root.safeSlug(arr[3], "")
      return target !== "" ? ["lutron", "cco", "trigger", target] : []
    }
    if (arr.length === 3 && arr[0] === "ring" && arr[1] === "open") {
      var opener = root.safeSlug(arr[2], "")
      return opener !== "" ? ["ring", "open", opener] : []
    }
    return []
  }

  function formatTime(iso) {
    if (!iso) return ""
    var d = new Date(iso)
    if (isNaN(d.getTime())) return ""
    return d.toLocaleTimeString(Qt.locale(Commons.I18n.formatLocale), Locale.ShortFormat)
  }

  function loadAlertJson(raw, autoOpen) {
    var txt = String(raw || "").trim()
    if (txt === "" || txt.length > 65536 || txt === root.lastRawJson) return
    root.lastRawJson = txt
    try {
      var obj = JSON.parse(txt)
      if (!obj || typeof obj !== "object") return
      var aid = String(obj.id || "").slice(0, 80)
      var isNew = aid !== "" && aid !== root.lastAlertId
      root.alertHouse = root.plainText(obj.house, 60)
      root.alertHouseSlug = root.safeSlug(obj.house_slug || obj.house, "")
      root.alertName = root.plainText(obj.name, 80)
      root.alertMessage = root.plainText(obj.message, 180)
      root.alertTimestamp = String(obj.ts || "").slice(0, 40)
      root.alertIsTest = obj.test === true
      root.actionLabel = root.plainText(obj.action_label, 60)
      root.actionArgs = root.alertIsTest ? [] : root.validateActionArgs(obj.action_args)

      var snap = root.safeSnapshot(obj.snapshot)
      if (snap !== "") {
        if (snap !== root.snapshotPath || isNew) {
          root.snapshotPath = snap
          root.imageNonce++
        }
      } else if (isNew) {
        // Clear stale snapshot from a previous alert while the new async snapshot loads.
        root.snapshotPath = ""
      }
      if (obj.device) {
        root.cameraSlug = root.safeSlug(obj.device, root.cameraSlug)
      }
      if (isNew) {
        root.snapGen++
        root.lastAlertId = aid
        root.statusLine = ""
        if (autoOpen) {
          root.hasAlert = true
          root.popupOpen = true
        }
      }
    } catch (e) {}
  }

  function buildHctlCmd(args) {
    var cmd = ["hctl"]
    if (root.alertHouseSlug !== "") {
      cmd.push("--house", root.alertHouseSlug)
    }
    return cmd.concat(args)
  }

  function triggerAlertAction() {
    if (gateProcess.running) return
    var valid = root.validateActionArgs(root.actionArgs)
    if (valid.length === 0 || root.alertIsTest) return
    root.statusLine = strings.t("status.opening")
    gateProcess.command = root.buildHctlCmd(valid)
    gateProcess.running = true
  }

  function fetchCameraSnapshot(camSlug, title, defaultArgs, defaultLabel) {
    if (snapProcess.running) return
    var cam = root.safeSlug(camSlug, root.defaultCameraSlug)
    var slot = (root.imageNonce % 2 === 0) ? "a" : "b"
    var outPath = root.cacheDir + "/snap-live-" + cam + "-" + slot + ".jpg"
    root.cameraSlug = cam
    root.alertName = root.plainText(title, 80)
    root.alertIsTest = false
    if (defaultArgs !== undefined) {
      root.actionArgs = root.validateActionArgs(defaultArgs)
      root.actionLabel = root.plainText(defaultLabel, 60)
    }
    root.snapGen++
    var gen = root.snapGen
    root.statusLine = strings.t("status.loading")
    snapProcess.targetGen = gen
    snapProcess.targetPath = outPath
    snapProcess.command = root.buildHctlCmd(["ring", "snapshot", cam, "-o", outPath])
    snapProcess.running = true
  }

  function dismissAlert() {
    root.hasAlert = false
    root.popupOpen = false
    root.statusLine = ""
  }

  Commons.Translations {
    id: strings
    directory: Qt.resolvedUrl("i18n")
  }

  property bool initialLoadDone: false

  FileView {
    id: alertFile
    path: root.alertFilePath
    watchChanges: true
    onFileChanged: reload()
    onLoaded: {
      root.loadAlertJson(text(), root.initialLoadDone)
      root.initialLoadDone = true
    }
    onLoadFailed: {
      root.initialLoadDone = true
    }
  }

  Process {
    id: gateProcess
    onExited: function(code) {
      if (code === 0) {
        root.statusLine = strings.t("status.opened")
        root.hasAlert = false
      } else {
        root.statusLine = strings.t("status.failed")
      }
    }
  }

  Process {
    id: snapProcess
    property string targetPath: ""
    property int targetGen: 0
    onExited: function(code) {
      if (targetGen !== root.snapGen) return
      if (code === 0 && targetPath !== "") {
        root.snapshotPath = targetPath
        root.alertTimestamp = new Date().toISOString()
        root.alertMessage = ""
        root.statusLine = ""
        root.imageNonce++
      } else {
        root.statusLine = strings.t("status.failed")
      }
    }
  }

  WidgetButton {
    id: button
    anchors.fill: parent
    bar: root.bar
    text: "\u{F02DC}"
    active: root.hasAlert
    tooltipText: root.hasAlert ? strings.t("tooltip.alert") : strings.t("tooltip")
    onPressed: function(mouseButton) {
      if (mouseButton === Qt.RightButton) {
        root.dismissAlert()
      } else {
        root.popupOpen = !root.popupOpen
        if (root.popupOpen && root.snapshotPath === "") {
          root.fetchCameraSnapshot(root.cameraSlug, root.alertName || root.defaultCameraLabel, root.actionArgs, root.actionLabel)
        }
      }
    }
  }

  PopupCard {
    id: popup
    anchorItem: root
    bar: root.bar
    owner: root
    open: root.popupOpen
    contentWidth: popup.fittedContentWidth(Style.space(380))
    contentHeight: popup.fittedContentHeight(column.implicitHeight)

    Column {
      id: column
      width: parent.width
      spacing: Style.space(10)

      Row {
        width: parent.width
        spacing: Style.space(8)

        Column {
          width: parent.width - timeLabel.implicitWidth - Style.space(8)
          spacing: Style.space(2)

          Text {
            width: parent.width
            textFormat: Text.PlainText
            elide: Text.ElideRight
            text: root.alertName !== ""
              ? (root.alertHouse !== "" ? root.alertHouse + " · " + root.alertName : root.alertName)
              : strings.t("default.title")
            color: Commons.Color.popups.text
            font.family: Style.font.family
            font.pixelSize: Style.font.subtitle
            font.bold: true
          }

          Text {
            width: parent.width
            textFormat: Text.PlainText
            elide: Text.ElideRight
            visible: text !== ""
            text: root.statusLine !== "" ? root.statusLine : (root.alertMessage !== "" ? root.alertMessage : strings.t("default.message"))
            color: Commons.Color.popups.text
            opacity: root.hasAlert ? 0.95 : 0.72
            font.family: Style.font.family
            font.pixelSize: Style.font.caption
          }
        }

        Text {
          id: timeLabel
          textFormat: Text.PlainText
          text: root.formatTime(root.alertTimestamp)
          color: Commons.Color.popups.text
          opacity: 0.65
          font.family: Style.font.family
          font.pixelSize: Style.font.caption
          anchors.top: parent.top
        }
      }

      Rectangle {
        width: parent.width
        height: Math.round(width * 9 / 16)
        color: "#11161C"
        border.width: 1
        border.color: Commons.Color.popups.border
        clip: true

        Image {
          anchors.fill: parent
          anchors.margins: 1
          source: root.snapshotPath !== "" ? ("file://" + root.snapshotPath) : ""
          fillMode: Image.PreserveAspectCrop
          cache: false
          asynchronous: true
          visible: status === Image.Ready
        }

        Text {
          anchors.centerIn: parent
          textFormat: Text.PlainText
          text: snapProcess.running ? strings.t("status.loading") : strings.t("placeholder.snapshot")
          color: "#E6EDF3"
          opacity: 0.7
          font.family: Style.font.family
          font.pixelSize: Style.font.caption
          visible: root.snapshotPath === "" || snapProcess.running
        }
      }

      Row {
        width: parent.width
        spacing: Style.space(6)

        Button {
          visible: !root.alertIsTest && root.actionArgs.length > 0
          text: root.actionLabel !== "" ? root.actionLabel : strings.t("action.openGate")
          foreground: Commons.Color.popups.text
          selected: true
          bordered: true
          onClicked: root.triggerAlertAction()
        }

        Button {
          text: strings.t("action.refresh")
          foreground: Commons.Color.popups.text
          bordered: true
          onClicked: root.fetchCameraSnapshot(root.cameraSlug, root.alertName || root.defaultCameraLabel)
        }

        Button {
          text: strings.t("action.dismiss")
          foreground: Commons.Color.popups.text
          bordered: true
          onClicked: root.dismissAlert()
        }
      }
    }
  }
}
