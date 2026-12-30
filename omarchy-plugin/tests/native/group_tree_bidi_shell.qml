import QtQuick
import QtQuick.Window
import Quickshell

ShellRoot {
    id: root
    readonly property bool rtl: Quickshell.env("ROXI_TEST_RTL") === "1"
    property int checkedGroups: 0
    property int checkedItems: 0

    function fail(msg) {
        console.log("ROXI_FAIL " + msg)
        Qt.exit(1)
    }

    function walk(item, fn) {
        if (!item) return
        fn(item)
        const children = item.children || []
        for (let i = 0; i < children.length; i++) walk(children[i], fn)
    }

    Window {
        id: win
        visible: true
        width: 320
        height: 480

        Item {
            id: host
            anchors.fill: parent
            LayoutMirroring.enabled: root.rtl
            LayoutMirroring.childrenInherit: true

            GroupTree {
                id: tree
                anchors.fill: parent
                collection: "profiles"
                groups: ({ "grp-fa": "گروه اصلی" })
                items: [
                    { id: "p1", label: "✅ حجم 30.0 GB | 93 روز", group: "grp-fa" },
                    { id: "p2", label: "🇩🇪 Direct | Ai | NoAds", group: "grp-fa" }
                ]
            }
        }
    }

    Timer {
        interval: 80
        running: true
        repeat: false
        onTriggered: {
            const expectedAlign = root.rtl ? Text.AlignRight : Text.AlignLeft
            let foundFaGroup = false
            let foundFaItem = false
            let foundFlagItem = false

            walk(tree, item => {
                if (item.text !== undefined && item.horizontalAlignment !== undefined && typeof item.text === "string") {
                    if (item.text.includes("گروه اصلی")) {
                        foundFaGroup = true
                        if (!item.text.includes("\u2068گروه اصلی\u2069")) root.fail("group label missing BiDi isolate: " + item.text)
                        if (item.horizontalAlignment !== expectedAlign) root.fail("group align mismatch: " + item.horizontalAlignment)
                        root.checkedGroups++
                    }
                    if (item.text.includes("حجم 30.0 GB")) {
                        foundFaItem = true
                        if (!item.text.includes("\u2068✅ حجم 30.0 GB | 93 روز\u2069")) root.fail("fa item missing BiDi isolate: " + item.text)
                        if (item.horizontalAlignment !== expectedAlign) root.fail("fa item align mismatch: " + item.horizontalAlignment)
                        root.checkedItems++
                    }
                    if (item.text.includes("Direct | Ai | NoAds")) {
                        foundFlagItem = true
                        if (!item.text.includes("\u2068🇩🇪 Direct | Ai | NoAds\u2069")) root.fail("flag item missing BiDi isolate: " + item.text)
                        if (item.horizontalAlignment !== expectedAlign) root.fail("flag item align mismatch: " + item.horizontalAlignment)
                        root.checkedItems++
                    }
                }
            })

            if (!foundFaGroup || !foundFaItem || !foundFlagItem) {
                root.fail("missing labels: group=" + foundFaGroup + " fa=" + foundFaItem + " flag=" + foundFlagItem)
            }

            // Ensure label nodes do not overlap RowActions in the same row container.
            let checkedBounds = 0
            walk(tree, row => {
                if (!row.children || row.children.length < 3) return
                let actions = null
                let labelTexts = []
                for (let i = 0; i < row.children.length; i++) {
                    const child = row.children[i]
                    if (child.targetId !== undefined && child.kind !== undefined && child.draft !== undefined) {
                        actions = child
                    }
                }
                if (!actions || !actions.visible) return
                walk(row, sub => {
                    if (sub.text !== undefined && typeof sub.text === "string" && sub.text.includes("\u2068") && sub.visible) {
                        const rect = sub.mapToItem(row, 0, 0, sub.width, sub.height)
                        const act = actions.mapToItem(row, 0, 0, actions.width, actions.height)
                        const overlaps = rect.x < act.x + act.width - 0.5 && rect.x + rect.width > act.x + 0.5
                        if (overlaps) {
                            root.fail("label overlaps RowActions rtl=" + root.rtl + " text=" + sub.text +
                                      " label=[" + rect.x + "," + (rect.x + rect.width) + "]" +
                                      " actions=[" + act.x + "," + (act.x + act.width) + "]")
                        }
                        labelTexts.push(sub.text)
                        checkedBounds++
                    }
                })
            })
            if (checkedBounds < 3) root.fail("expected >=3 label/action bounds checks, got " + checkedBounds)

            console.log("ROXI_PASS group_tree_bidi rtl=" + root.rtl +
                        " groups=" + root.checkedGroups + " items=" + root.checkedItems +
                        " bounds=" + checkedBounds)
            Qt.exit(0)
        }
    }
}
