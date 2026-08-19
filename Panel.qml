import QtQuick
import Quickshell
import Quickshell.Io
import qs.Commons
import qs.Ui

Panel {
  id: root
  moduleName: "jonnyace.omatrace"
  ipcTarget: "jonnyace.omatrace"
  manageIpc: false

  property var anchorItem: null
  property var hostWidget: null
  readonly property var barIdentity: hostWidget || root
  readonly property color foreground: bar ? bar.foreground : Color.foreground
  readonly property color urgent: bar ? bar.urgent : Color.urgent
  readonly property color dim: Qt.darker(foreground, 1.55)
  readonly property string fontFamily: bar ? bar.fontFamily : Style.font.family
  readonly property string helperPath: decodeURIComponent(String(Qt.resolvedUrl("omatrace.py"))).replace(/^file:\/\//, "")

  property var trace: ({ status: "idle" })
  property bool busy: false
  property int actionIndex: 0
  property string notice: ""
  property string processOutput: ""
  readonly property bool recording: trace.status === "recording"
  readonly property bool ready: trace.status === "ready"
  readonly property int actionCount: recording ? 2 : (ready ? 3 : 1)

  function open() {
    root.controller.show()
    root.runAction("status")
  }

  function close() { root.controller.hide() }
  function toggle() { if (root.opened) root.close(); else root.open() }

  function runAction(action) {
    if (actionProcess.running) return
    busy = true
    notice = ""
    processOutput = ""
    actionProcess.command = ["python3", root.helperPath, action]
    actionProcess.running = true
  }

  function applyResult(output) {
    var result
    try {
      result = JSON.parse(String(output || "{}"))
    } catch (error) {
      result = { status: "error", message: "OmaTrace returned unreadable output" }
    }
    if (result.status === "copied") {
      notice = "Report copied to the clipboard"
    } else {
      trace = result
      if (result.message) notice = String(result.message)
    }
    actionIndex = 0
  }

  function activateAction(index) {
    if (busy) return
    if (recording) {
      runAction(index === 0 ? "finish" : "cancel")
    } else if (ready) {
      if (index === 0) runAction("copy")
      else if (index === 1 && trace.reportPath) Quickshell.execDetached(["xdg-open", String(trace.reportPath)])
      else runAction("start")
    } else {
      runAction("start")
    }
  }

  function moveAction(delta) {
    actionIndex = Math.max(0, Math.min(actionCount - 1, actionIndex + delta))
  }

  Process {
    id: actionProcess
    running: false
    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: {
        root.processOutput = text
        root.applyResult(text)
      }
    }
    stderr: StdioCollector {
      waitForEnd: true
      onStreamFinished: if (text.trim() !== "") root.notice = text.trim()
    }
    onExited: function(exitCode) {
      root.busy = false
      if (exitCode !== 0 && root.processOutput.trim() === "")
        root.notice = "OmaTrace could not complete that action"
    }
  }

  KeyboardPanel {
    id: panel
    anchorItem: root.anchorItem
    owner: root.barIdentity
    bar: root.bar
    open: root.opened
    focusTarget: keyCatcher
    contentWidth: panel.fittedContentWidth(Style.space(520))
    contentHeight: panel.fittedContentHeight(contentColumn.implicitHeight, Style.space(620))

    PanelKeyCatcher {
      id: keyCatcher
      anchors.fill: parent
      onMoveRequested: function(dx, dy) {
        if (dy !== 0) root.moveAction(dy)
        else if (dx !== 0) root.moveAction(dx)
      }
      onActivateRequested: root.activateAction(root.actionIndex)
      onCloseRequested: root.close()
      onTabRequested: function(direction) {
        if (root.bar && typeof root.bar.switchPanelFrom === "function")
          root.bar.switchPanelFrom(root.barIdentity, direction)
      }
      onTextKey: function(text) {
        if (text === "s" || text === "S") root.runAction("start")
        else if ((text === "f" || text === "F") && root.recording) root.runAction("finish")
        else if ((text === "c" || text === "C") && root.ready) root.runAction("copy")
      }

      Flickable {
        anchors.fill: parent
        contentWidth: width
        contentHeight: contentColumn.implicitHeight
        clip: true
        boundsBehavior: Flickable.StopAtBounds

        Column {
          id: contentColumn
          width: parent.width
          spacing: Style.space(18)

          Row {
            width: parent.width
            spacing: Style.space(16)

            Text {
              anchors.verticalCenter: parent.verticalCenter
              text: root.recording ? "󰑊" : (root.ready ? "󰄬" : "󰋼")
              color: root.recording ? root.urgent : root.foreground
              font.family: root.fontFamily
              font.pixelSize: Style.font.display
            }

            Column {
              width: parent.width - Style.space(72)
              spacing: Style.space(3)

              Text {
                text: root.recording ? "REPRODUCTION IN PROGRESS" : (root.ready ? "REPORT READY" : "OMATRACE")
                color: root.recording ? root.urgent : root.foreground
                font.family: root.fontFamily
                font.pixelSize: Style.font.bodySmall
                font.bold: true
                font.letterSpacing: 1.2
              }

              Text {
                width: parent.width
                text: root.recording
                  ? "Reproduce the problem now. Finish when the failure is visible."
                  : (root.ready
                    ? "The report passed redaction and is ready for your review."
                    : "Capture what changed without capturing what you were doing.")
                color: root.foreground
                font.family: root.fontFamily
                font.pixelSize: Style.font.body
                wrapMode: Text.WordWrap
              }
            }
          }

          Rectangle {
            width: parent.width
            height: privacyColumn.implicitHeight + Style.space(24)
            radius: Style.cornerRadius
            color: Qt.rgba(root.foreground.r, root.foreground.g, root.foreground.b, 0.06)

            Column {
              id: privacyColumn
              anchors.fill: parent
              anchors.margins: Style.space(12)
              spacing: Style.space(6)

              Text {
                text: "󰒃  PRIVATE BY CONSTRUCTION"
                color: root.foreground
                font.family: root.fontFamily
                font.pixelSize: Style.font.bodySmall
                font.bold: true
                font.letterSpacing: 0.8
              }
              Text {
                width: parent.width
                text: "No window titles, environment variables, clipboard data, config contents, uploads, or sudo. Reports stay on this machine."
                color: root.dim
                font.family: root.fontFamily
                font.pixelSize: Style.font.bodySmall
                wrapMode: Text.WordWrap
              }
            }
          }

          Row {
            visible: root.ready
            width: parent.width
            spacing: Style.space(10)

            Repeater {
              model: [
                { label: "CHANGES", value: String(root.trace.changeCount || 0) },
                { label: "WINDOWS", value: String(root.trace.windowCount || 0) },
                { label: "PLUGINS", value: String(root.trace.pluginCount || 0) }
              ]

              Rectangle {
                required property var modelData
                width: (contentColumn.width - Style.space(20)) / 3
                height: Style.space(66)
                radius: Style.cornerRadius
                color: Qt.rgba(root.foreground.r, root.foreground.g, root.foreground.b, 0.045)

                Column {
                  anchors.centerIn: parent
                  spacing: Style.space(2)
                  Text {
                    anchors.horizontalCenter: parent.horizontalCenter
                    text: modelData.value
                    color: root.foreground
                    font.family: root.fontFamily
                    font.pixelSize: Style.font.title
                    font.bold: true
                  }
                  Text {
                    anchors.horizontalCenter: parent.horizontalCenter
                    text: modelData.label
                    color: root.dim
                    font.family: root.fontFamily
                    font.pixelSize: Style.font.caption
                    font.letterSpacing: 0.8
                  }
                }
              }
            }
          }

          Text {
            visible: root.notice !== ""
            width: parent.width
            text: root.notice
            color: root.trace.status === "error" ? root.urgent : root.foreground
            font.family: root.fontFamily
            font.pixelSize: Style.font.bodySmall
            wrapMode: Text.WordWrap
          }

          Text {
            visible: root.ready && root.trace.reportPath
            width: parent.width
            text: String(root.trace.reportPath || "")
            color: root.dim
            font.family: root.fontFamily
            font.pixelSize: Style.font.caption
            elide: Text.ElideMiddle
          }

          Row {
            width: parent.width
            spacing: Style.space(10)

            Repeater {
              model: root.recording
                ? [
                    { text: root.busy ? "Finishing…" : "Finish trace", icon: "󰓛" },
                    { text: "Cancel", icon: "󰜺" }
                  ]
                : (root.ready
                  ? [
                      { text: "Copy report", icon: "󰆏" },
                      { text: "Open", icon: "󰈙" },
                      { text: "New trace", icon: "󰑐" }
                    ]
                  : [{ text: root.busy ? "Starting…" : "Start trace", icon: "󰑊" }])

              Button {
                required property int index
                required property var modelData
                width: (contentColumn.width - Style.space(10) * (root.actionCount - 1)) / root.actionCount
                text: modelData.text
                iconText: modelData.icon
                foreground: root.foreground
                accent: root.recording && index === 0 ? root.urgent : Color.accent
                selected: index === root.actionIndex
                hasCursor: index === root.actionIndex
                bordered: true
                enabled: !root.busy
                onClicked: root.activateAction(index)
                onHovered: function(hovered) { if (hovered) root.actionIndex = index }
              }
            }
          }

          Text {
            width: parent.width
            text: root.recording ? "Enter finish  ·  Esc close" : (root.ready ? "C copy  ·  Enter choose  ·  Esc close" : "S start  ·  Esc close")
            color: root.dim
            font.family: root.fontFamily
            font.pixelSize: Style.font.caption
            horizontalAlignment: Text.AlignHCenter
          }
        }
      }
    }
  }
}
