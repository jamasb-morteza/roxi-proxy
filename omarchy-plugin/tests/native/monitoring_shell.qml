import QtQuick
import Quickshell
import "native/handlers" as H
import "native/views" as V
import "native/dto/Monitoring.js" as DTO
ShellRoot {
    id:root
    property int step:0
    property var group:JSON.parse(Quickshell.env("ROXI_TEST_GROUP"))
    property var identity:null
    property string epoch:""
    function fail(message){console.error("ROXI_FAIL "+message);Qt.quit()}
    function require(condition,message){if(!condition)throw new Error(message)}
    QtObject {id:groups;property var groups:[root.group]}
    V.Monitoring {width:340;bridge:monitor;groupBridge:groups;expanded:true}
    H.MonitoringBridge {
        id:monitor
        allowed:true
        onCompleted:{
            try{
                require(!error,"operation "+operation+" "+error)
                if(root.step===0){
                    require(report&&report.sessions.length===1&&report.policies.length===0,"default disabled")
                    root.identity=report.sessions[0].identity;root.epoch=report.epoch
                    require(!setPolicy(root.identity,60,false),"consent")
                    require(!setPolicy(root.identity,29,true),"interval")
                    root.step=1
                    Qt.callLater(()=>{if(!setPolicy(root.identity,60,true))root.fail("enable")})
                }else if(root.step===1){
                    require(receipt&&receipt.interval_seconds===60,"enable receipt")
                    root.step=2;retry.start()
                }else if(root.step===2){
                    require(report&&report.epoch===root.epoch&&report.policies.length===1,"enabled policy")
                    if(report.sessions[0].health!=="failed"){retry.start();return}
                    require(report.sessions[0].route_authorized===false,"not route permission")
                    require(report.events.some(e=>e.current==="failed"),"observed failure event")
                    const wrong=JSON.parse(JSON.stringify(report))
                    wrong.policies[0].identity.incarnation="f".repeat(32)
                    require(!DTO.validStatus(wrong),"wrong identity rejected")
                    root.step=7
                    Qt.callLater(()=>{if(!readHistory(report.sessions[0]))root.fail("metrics")})
                }else if(root.step===7){
                    require(!historyError&&history&&history.metrics.samples===1&&history.metrics.success_rate_percent===0&&history.metrics.latency.samples===0&&history.metrics.latency.avg_ms===null,"actual historical metrics")
                    const wrong=JSON.parse(JSON.stringify(history));wrong.incarnation="f".repeat(32)
                    require(!DTO.validHistory(wrong,report.sessions[0]),"wrong history scope")
                    root.step=3
                    Qt.callLater(()=>{if(!setPolicy(root.identity,null,true))root.fail("disable")})
                }else if(root.step===3){
                    require(receipt&&receipt.interval_seconds===null,"disable receipt")
                    root.step=4;retry.start()
                }else if(root.step===4){
                    require(report&&report.policies.length===0,"disabled")
                    require(!probeGroup(root.group,false),"group consent")
                    root.step=5
                    Qt.callLater(()=>{if(!probeGroup(root.group,true))root.fail("group")})
                }else if(root.step===5){
                    require(receipt&&receipt.rows.length===2&&receipt.rows.filter(r=>r.error===null).length===1,"partial group receipt")
                    const wrong=JSON.parse(JSON.stringify(receipt));wrong.rows[0].profile_id="0".repeat(32)
                    require(DTO.decode(JSON.stringify({schema_version:1,ok:true,data:wrong}),0,0,"probe-group",root.group).error==="INVALID_RESPONSE","wrong member")
                    root.step=6;retry.start()
                }else{
                    require(report&&report.policies.length===0,"still disabled")
                    if(report.sessions[0].health!=="failed"){retry.start();return}
                    allowed=false
                    require(!report&&!receipt&&!refresh(),"withdrawal")
                    console.log("ROXI_PASS actual daemon/CLI/QML monitor enable-disable, group receipt, sampled health");Qt.quit()
                }
            }catch(e){root.fail(e.message)}
        }
    }
    Timer {id:retry;interval:120;onTriggered:{if(!monitor.refresh())root.fail("refresh")}}
    Component.onCompleted:Qt.callLater(()=>{if(!monitor.refresh()||monitor.refresh())root.fail("initial read")})
    Timer {interval:20000;running:true;onTriggered:root.fail("deadline")}
}
