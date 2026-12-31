import QtQuick
import QtQuick.Layouts
import QtQuick.Controls as Controls
import qs.Commons as Commons
import qs.Ui as Ui
import "../dto/SubscriptionImport.js" as DTO

ColumnLayout {
    id:root
    required property var bridge
    required property var profileBridge
    property bool expanded:false
    property bool collapsible:true
    property bool confirmed:false
    property bool resettingInput:false
    property bool waitingForProfileRefresh:false
    property string sourceText:""
    readonly property color ink:Commons.Color.popups.text
    readonly property color accent:ink.r+ink.g+ink.b>1.5?"#8bd5b5":"#16694b"
    readonly property color danger:ink.r+ink.g+ink.b>1.5?"#f4a6a6":"#ad3030"

    Commons.Translations {id:strings;directory:Qt.resolvedUrl("../../i18n")}

    function resetInput(){
        resettingInput=true
        sourceText=""
        resettingInput=false
        confirmed=false
    }
    function previewImport(){
        confirmed=false
        return bridge.previewImport(sourceInput.text)
    }
    function applyImport(){
        const accepted=bridge.applyImport(sourceInput.text,confirmed)
        if(accepted)confirmed=false
        return accepted
    }
    function errorText(code){
        switch(code){
        case "INVALID_SUBSCRIPTION_SOURCE":return strings.t("subscriptionImport.invalidSource")
        case "INVALID_PROFILE":return sourceInput.text.trim().startsWith("https://")
            ?strings.t("subscriptionImport.fetchFailed"):strings.t("subscriptionImport.invalidLink")
        case "UNSUPPORTED_OPERATION":return strings.t("subscriptionImport.unsupportedOptions")
        case "UNSUPPORTED_PROVIDER":return strings.t("subscriptionImport.unsupportedOptions")
        case "SUBSCRIPTION_TIMEOUT":return strings.t("subscriptionImport.timeout")
        case "PROFILE_CONFLICT":return strings.t("subscriptionImport.staleReview")
        case "CONSENT_REQUIRED":return strings.t("subscriptionImport.consentRequired")
        case "PROFILE_REFRESH_FAILED":return strings.t("subscriptionImport.profileRefreshFailed")
        case "PROVIDER_STORAGE_BUSY":return strings.t("subscriptionImport.storageBusy")
        case "PROVIDER_STORAGE_CAPACITY":return strings.t("subscriptionImport.storageCapacity")
        case "PROVIDER_STORAGE_ERROR":return strings.t("subscriptionImport.storageFailed")
        case "PROVIDER_SCHEMA_UNSUPPORTED":return strings.t("subscriptionImport.schemaUnsupported")
        default:return strings.t("subscriptionImport.failed").arg(code)
        }
    }

    Ui.Button {
        Layout.fillWidth:true
        visible:root.collapsible
        foreground:root.ink
        bordered:false
        background:Qt.rgba(root.ink.r,root.ink.g,root.ink.b,0.065)
        text:root.expanded?strings.t("subscriptionImport.hide"):strings.t("subscriptionImport.open")
        enabled:!root.bridge.busy
        onClicked:{
            root.expanded=!root.expanded
            if(!root.expanded){root.bridge.invalidate();root.resetInput()}
        }
    }
    ColumnLayout {
        Layout.fillWidth:true
        visible:root.expanded
        spacing:6
        Text {
            font.family: Commons.Style.font.family
            font.pixelSize: Commons.Style.font.body
            Layout.fillWidth:true
            textFormat:Text.PlainText
            color:root.ink
            wrapMode:Text.Wrap
            text:strings.t("subscriptionImport.help")
        }
        Controls.ScrollView {
            Layout.fillWidth:true
            Layout.preferredHeight:136
            clip:true
            Controls.TextArea {
                id:sourceInput
                font.family: Commons.Style.font.family
                font.pixelSize: Commons.Style.font.body
                selectionColor:Qt.rgba(root.accent.r,root.accent.g,root.accent.b,0.35)
                padding:Commons.Style.space(10)
                background:Rectangle {radius:Commons.Style.space(8);color:Qt.rgba(root.ink.r,root.ink.g,root.ink.b,parent.activeFocus?0.08:0.05);border.width:parent.activeFocus?1.5:0;border.color:root.accent}
                color:root.ink
                placeholderText:strings.t("subscriptionImport.placeholder")
                placeholderTextColor:Qt.rgba(root.ink.r,root.ink.g,root.ink.b,0.55)
                wrapMode:TextEdit.WrapAnywhere
                readOnly:root.bridge.busy
                selectByMouse:true
                text:root.sourceText
                onTextChanged:{
                    if(root.sourceText!==text)root.sourceText=text
                    root.confirmed=false
                    if(!root.resettingInput)root.bridge.invalidate()
                }
            }
        }
        Text {
            font.family: Commons.Style.font.family
            font.pixelSize: Commons.Style.font.body
            Layout.fillWidth:true
            visible:sourceInput.text.length>0&&!DTO.sourceWithinLimit(sourceInput.text)
            textFormat:Text.PlainText
            color:root.danger
            wrapMode:Text.Wrap
            text:strings.t("subscriptionImport.sourceTooLarge")
        }
        Ui.Button {
            Layout.fillWidth:true
            foreground:root.ink
            bordered:false
            background:Qt.rgba(root.ink.r,root.ink.g,root.ink.b,0.065)
            text:root.bridge.busy?strings.t("subscriptionImport.working"):strings.t("subscriptionImport.preview")
            enabled:root.bridge.allowed&&!root.bridge.busy&&!root.bridge.reviewBlocked&&DTO.sourceWithinLimit(sourceInput.text)
            onClicked:root.previewImport()
        }
        Text {
            font.family: Commons.Style.font.family
            font.pixelSize: Commons.Style.font.body
            Layout.fillWidth:true
            visible:!!root.bridge.error
            textFormat:Text.PlainText
            color:root.danger
            wrapMode:Text.Wrap
            text:root.errorText(root.bridge.error)
        }
        Text {
            font.family: Commons.Style.font.family
            font.pixelSize: Commons.Style.font.body
            Layout.fillWidth:true
            visible:root.bridge.notice==="unconfirmed"
            textFormat:Text.PlainText
            color:root.danger
            wrapMode:Text.Wrap
            text:strings.t("subscriptionImport.unconfirmed")
        }
        Ui.Button {
            Layout.fillWidth:true
            visible:root.bridge.reviewBlocked
            foreground:root.ink
            bordered:false
            background:Qt.rgba(root.ink.r,root.ink.g,root.ink.b,0.065)
            text:root.waitingForProfileRefresh?strings.t("subscriptionImport.working"):strings.t("subscriptionImport.refreshProfiles")
            enabled:root.bridge.allowed&&!root.bridge.busy&&!root.waitingForProfileRefresh
            onClicked:{
                if(root.profileBridge.load(null))root.waitingForProfileRefresh=true
            }
        }
        Text {
            font.family: Commons.Style.font.family
            font.pixelSize: Commons.Style.font.body
            Layout.fillWidth:true
            visible:!!root.bridge.preview
            textFormat:Text.PlainText
            color:root.accent
            wrapMode:Text.Wrap
            text:root.bridge.preview?strings.tn("subscriptionImport.previewSummary",root.bridge.preview.rows.length)
                .arg(Commons.I18n.formatNumber(root.bridge.preview.rows.length))
                .arg(Commons.I18n.formatNumber(root.bridge.preview.existing_profiles)):""
        }
        Repeater {
            model:root.bridge.preview?.rows??[]
            delegate:Rectangle {
                id:rowCard
                required property var modelData
                Layout.fillWidth:true
                implicitHeight:details.implicitHeight+24
                radius:10
                color:Qt.rgba(root.ink.r,root.ink.g,root.ink.b,0.05)
                ColumnLayout {
                    id:details
                    anchors.fill:parent
                    anchors.margins:12
                    spacing:6
                    Text {
                        font.family: Commons.Style.font.family
                        font.pixelSize: Commons.Style.font.body
                        Layout.fillWidth:true
                        textFormat:Text.PlainText
                        color:root.ink
                        font.bold:true
                        wrapMode:Text.Wrap
                        text:rowCard.modelData.label
                    }
                    Text {
                        font.family: Commons.Style.font.family
                        font.pixelSize: Commons.Style.font.body
                        Layout.fillWidth:true
                        textFormat:Text.PlainText
                        color:root.ink
                        wrapMode:Text.Wrap
                        text:strings.t("subscriptionImport.profileLine")
                            .arg(rowCard.modelData.engine)
                            .arg(rowCard.modelData.host)
                            .arg(Commons.I18n.formatNumber(rowCard.modelData.port))
                    }
                    Text {
                        font.family: Commons.Style.font.family
                        font.pixelSize: Commons.Style.font.body
                        Layout.fillWidth:true
                        textFormat:Text.PlainText
                        color:rowCard.modelData.state==="added"?root.accent:root.danger
                        wrapMode:Text.Wrap
                        text:rowCard.modelData.state==="added"
                            ?strings.t("subscriptionImport.willAdd")
                            :strings.t("subscriptionImport.repeated")
                    }
                    Text {
                        font.family: Commons.Style.font.family
                        font.pixelSize: Commons.Style.font.body
                        Layout.fillWidth:true
                        visible:rowCard.modelData.vless_encryption
                        textFormat:Text.PlainText
                        color:root.accent
                        wrapMode:Text.Wrap
                        text:strings.t("subscriptionImport.mlkem")
                    }
                }
            }
        }
        Text {
            font.family: Commons.Style.font.family
            font.pixelSize: Commons.Style.font.body
            Layout.fillWidth:true
            visible:!!root.bridge.preview&&!DTO.canApply(root.bridge.preview)
            textFormat:Text.PlainText
            color:root.ink
            wrapMode:Text.Wrap
            text:strings.t("subscriptionImport.nothingToAdd")
        }
        ThemedCheckBox {
            font.family: Commons.Style.font.family
            font.pixelSize: Commons.Style.font.body
            Layout.fillWidth:true
            visible:root.bridge.canApply
            text:strings.t("subscriptionImport.consent")
            checked:root.confirmed
            onClicked:root.confirmed=checked
        }
        Ui.Button {
            Layout.fillWidth:true
            visible:root.bridge.canApply
            foreground:root.accent
            bordered:false
            background:Qt.rgba(root.accent.r,root.accent.g,root.accent.b,0.14)
            text:strings.t("subscriptionImport.apply")
            enabled:root.bridge.canApply&&root.confirmed
            onClicked:root.applyImport()
        }
        Text {
            font.family: Commons.Style.font.family
            font.pixelSize: Commons.Style.font.body
            Layout.fillWidth:true
            visible:!!root.bridge.receipt
            textFormat:Text.PlainText
            color:root.accent
            wrapMode:Text.Wrap
            text:root.bridge.receipt?strings.t("subscriptionImport.savedSummary")
                .arg(Commons.I18n.formatNumber(root.bridge.receipt.imported.length))
                .arg(Commons.I18n.formatNumber(root.bridge.receipt.skipped_repeated)):""
        }
    }
    Connections {
        target:root.bridge
        function onClearSource(){root.resetInput()}
    }
    Connections {
        target:root.profileBridge
        function onCompleted(){
            if(!root.waitingForProfileRefresh)return
            root.waitingForProfileRefresh=false
            root.bridge.acknowledgeProfileRefresh(root.profileBridge.checked&&!root.profileBridge.error)
        }
    }
}
