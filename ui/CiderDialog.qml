// SPDX-License-Identifier: GPL-3.0-or-later
pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Controls.Basic
import qs.DCommon.Common
import qs.DCommon.Widgets

Popup {
    id: popup
    required property string heading
    required property string message
    required property string action
    property string alternative: ""
    property bool destructive: false
    signal confirmed()
    signal choseAlternative()

    anchors.centerIn: Overlay.overlay
    width: Math.min(480, Overlay.overlay.width - 40)
    modal: true
    focus: true
    padding: 0
    background: DCard {
        pad: 0
        restRadius: Style.cornerRadiusXL
        color: Style.surfaceContainerHigh
    }
    Overlay.modal: Rectangle { color: Style.backdropColor; opacity: Style.scrimAlpha }
    contentItem: DDialog {
        title: popup.heading
        supportingText: popup.message
        surfaceColor: Style.surfaceContainerHigh
        acceptEnabled: false
        onRejected: popup.close()
        actions: [
            DButton {
                text: "取消"
                variant: "text"
                onClicked: popup.close()
            },
            DButton {
                visible: !!popup.alternative
                text: popup.alternative
                variant: "tonal"
                onClicked: { popup.close(); popup.choseAlternative(); }
            },
            DButton {
                text: popup.action
                danger: popup.destructive
                onClicked: { popup.close(); popup.confirmed(); }
            }
        ]
    }
}
