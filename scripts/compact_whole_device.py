"""Checked transformation for source and locally customized installed widget."""
from pathlib import Path
import sys

def merge(s):
    anchor='          Device.StatusCard {\n'
    assert s.count(anchor)==1
    a=s.index(anchor)
    b=s.index('          Action {\n            text:root.deviceAdvanced?',a)
    block=s[a:b]
    c=block.index('          Label {text:"Proxy connection"')
    card=block[:c]
    controls=block[c:]
    # The entire status and selection experience fits above advanced controls.
    card=card.replace('          Device.StatusCard {\n','          Device.StatusCard {\n            Layout.preferredWidth: 300\n            Layout.minimumWidth: 0\n            Layout.alignment: Qt.AlignTop\n',1)
    controls=controls.replace('Label {text:"Proxy connection";font.bold:true}', 'Label {text:"Connection";font.bold:true;font.pixelSize:Style.font.subtitle}',1)
    controls=controls.replace('text:"Automatic · last probe"','text:"Auto · fastest"',1)
    controls=controls.replace('label:"Proxy group"','label:"Group"',1)
    controls=controls.replace('          Label {Layout.fillWidth:true;text:"Automatic uses successful saved probes no older than 5 minutes. A proxy probe is not a whole-device check.";font.pixelSize:Style.font.caption;opacity:0.7}', '          Label {Layout.fillWidth:true;visible:root.deviceAuto;text:"Auto uses successful probes from the last 5 minutes.";font.pixelSize:Style.font.caption;opacity:0.7}',1)
    controls=controls.replace('label:"Routing mode"','label:"Route traffic"',1)
    controls=controls.replace('label:"Global · proxy by default"','label:"All internet traffic"',1).replace('label:"Include only · direct by default"','label:"Selected destinations only"',1)
    controls=controls.replace('text:"Apply new connection / routing settings"','text:"Apply changes"',1)
    controls=controls.replace('text:root.deviceSample ? (root.deviceSample.success ? "Selected proxy probe: "+root.deviceSample.latency_ms+" ms" : "Last proxy probe: failed")+" · "+Qt.formatDateTime(new Date(root.deviceSample.checked_at*1000),"HH:mm:ss") : "Last proxy probe: not checked"','text:root.deviceSample ? (root.deviceSample.success ? root.deviceSample.latency_ms+" ms" : "Probe failed")+" · "+Qt.formatDateTime(new Date(root.deviceSample.checked_at*1000),"HH:mm:ss") : "Not tested"\n              color:root.deviceSample ? (root.deviceSample.success ? "#8bd5b5" : "#f4a6a6") : Commons.Color.popups.text')
    controls=controls.replace('text:probeWorker.running?"Checking…":"Probe selected"','text:probeWorker.running?"Testing…":"Test connection"')
    def indent(t):return "".join("    "+line if line.strip() else line for line in t.splitlines(keepends=True))
    wrapped='''          GridLayout {
            Layout.fillWidth:true
            columns:width>=600?2:1
            columnSpacing:16
            rowSpacing:12
'''+indent(card)+'''            Rectangle {
              Layout.fillWidth:true
              Layout.preferredWidth:480
              Layout.minimumWidth:0
              Layout.alignment:Qt.AlignTop
              implicitHeight:deviceControls.implicitHeight+28
              radius:12
              color:Qt.rgba(Commons.Color.popups.text.r,Commons.Color.popups.text.g,Commons.Color.popups.text.b,0.035)
              border.color:Qt.rgba(Commons.Color.popups.text.r,Commons.Color.popups.text.g,Commons.Color.popups.text.b,0.12)
              ColumnLayout {
                id:deviceControls
                anchors.fill:parent
                anchors.margins:14
                spacing:10
'''+indent(indent(controls))+'''              }
            }
          }
'''
    s=s[:a]+wrapped+s[b:]
    marker='        Layout.preferredHeight: Style.space(620)\n        visible: root.activeTab === 2'
    assert s.count(marker)==1
    s=s.replace(marker,'        Layout.preferredHeight: Style.space(root.deviceAdvanced ? 620 : 470)\n        visible: root.activeTab === 2',1)
    return s
if __name__=="__main__":
    p=Path(sys.argv[1]);p.write_text(merge(p.read_text()))
