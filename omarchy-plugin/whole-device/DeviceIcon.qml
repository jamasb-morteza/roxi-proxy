import QtQuick

// Fixed vector geometry: independent of Nerd Font glyph metrics.
Canvas {
    id: icon
    required property string name
    required property color ink
    implicitWidth:24
    implicitHeight:24
    onNameChanged:requestPaint()
    onInkChanged:requestPaint()
    onWidthChanged:requestPaint()
    onHeightChanged:requestPaint()
    onPaint:{
        const c=getContext("2d")
        c.reset()
        c.clearRect(0,0,width,height)
        const size=Math.min(width,height)
        c.translate((width-size)/2,(height-size)/2)
        c.scale(size/24,size/24)
        c.strokeStyle=ink
        c.lineWidth=1.8
        c.lineCap="round"
        c.lineJoin="round"
        function line(points){
            c.beginPath();c.moveTo(points[0],points[1])
            for(let i=2;i<points.length;i+=2)c.lineTo(points[i],points[i+1])
            c.stroke()
        }
        if(name==="power"){
            c.beginPath();c.arc(12,12,8.2,-Math.PI/4,5*Math.PI/4);c.stroke()
            line([12,3,12,12])
        }else if(name==="refresh"){
            c.beginPath();c.arc(12,12,7.5,Math.PI/6,Math.PI*1.8);c.stroke()
            line([18,3.8,18,8,13.8,8])
        }else if(name==="globe"){
            c.beginPath();c.arc(12,12,9,0,Math.PI*2);c.stroke()
            c.beginPath();c.ellipse(8,3,8,18);c.stroke()
            line([3,12,21,12])
        }else if(name==="monitor"){
            line([3,4,21,4,21,16,3,16,3,4])
            line([12,16,12,20]);line([8,20,16,20])
        }else if(name==="check"){
            line([6,12,10,16,18,8])
        }else if(name==="circle"){
            c.beginPath();c.arc(12,12,8,0,Math.PI*2);c.stroke()
        }
    }
}
