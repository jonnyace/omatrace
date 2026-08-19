import QtQuick
import Quickshell
import qs.Commons
import qs.Ui

BarWidget {
  id: root
  moduleName: "jonnyace.omatrace"

  readonly property bool recording: panelLoader.item ? panelLoader.item.recording : false
  readonly property bool opened: panelLoader.item ? panelLoader.item.opened === true : false
  readonly property bool popoutSwitchClosing: panelLoader.item ? panelLoader.item.popoutSwitchClosing === true : false

  function open() { if (panelLoader.item) panelLoader.item.open() }
  function close() { if (panelLoader.item) panelLoader.item.close() }
  function togglePanel() { if (panelLoader.item) panelLoader.item.toggle() }
  function closeForPopoutSwitch() { if (panelLoader.item) panelLoader.item.closeForPopoutSwitch() }

  function injectPanel() {
    var target = panelLoader.item
    if (!target) return
    target.bar = root.bar
    target.settings = root.settings
    target.anchorItem = button
    target.hostWidget = root
  }

  implicitWidth: button.implicitWidth
  implicitHeight: button.implicitHeight

  onBarChanged: injectPanel()
  onSettingsChanged: injectPanel()

  Loader {
    id: panelLoader
    active: true
    source: Qt.resolvedUrl("Panel.qml")
    visible: false
    onLoaded: {
      root.injectPanel()
      Qt.callLater(root.injectPanel)
    }
  }

  BarIconButton {
    id: button
    anchors.fill: parent
    bar: root.bar
    text: root.recording ? "󰑊" : "󰋼"
    active: root.recording
    foreground: root.recording && root.bar ? root.bar.urgent : (root.bar ? root.bar.foreground : Color.foreground)
    tooltipText: root.recording ? "OmaTrace is recording — click to finish" : "OmaTrace"
    onPressed: function(b) { if (b === Qt.LeftButton) root.togglePanel() }

    SequentialAnimation on opacity {
      running: root.recording
      loops: Animation.Infinite
      NumberAnimation { to: 0.45; duration: 650; easing.type: Easing.InOutSine }
      NumberAnimation { to: 1.0; duration: 650; easing.type: Easing.InOutSine }
    }
  }
}
