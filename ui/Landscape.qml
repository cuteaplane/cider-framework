// SPDX-License-Identifier: GPL-3.0-or-later
import QtQuick
import qs.DCommon.Common

// A layered sunset, drawn only when the palette or the card size changes.
Canvas {
    id: scene
    readonly property bool day: Style.isLightMode
    onDayChanged: requestPaint()
    onWidthChanged: requestPaint()
    onHeightChanged: requestPaint()
    onPaint: {
        const c = getContext("2d");
        c.reset();
        c.beginPath();
        c.roundedRect(0, 0, width, height, Style.cornerRadiusXL, Style.cornerRadiusXL);
        c.clip();
        const sky = c.createLinearGradient(0, 0, width, height * 0.5);
        sky.addColorStop(0, day ? "#ffede5" : "#392829");
        sky.addColorStop(0.42, day ? "#ffe6d5" : "#432e36");
        sky.addColorStop(1, day ? "#ffb393" : "#53416c");
        c.fillStyle = sky;
        c.fillRect(0, 0, width, height);
        const scale = Math.min(width / 755, height / 184);
        c.translate(width - 400 * scale, height - 184 * scale);
        c.scale(scale, scale);

        function disk(x, y, radius, color) {
            c.fillStyle = color;
            c.beginPath();
            c.arc(x, y, radius, 0, Math.PI * 2);
            c.fill();
        }
        disk(242, 83, 75, "#20fff3d1");
        disk(242, 83, 59, "#43fff3d1");
        c.fillStyle = day ? "#fff5cc" : "#ffe4bd";
        c.beginPath();
        for (let i = 0; i <= 180; ++i) {
            const angle = i * Math.PI / 90;
            const r = 44 + 3 * Math.cos(12 * angle);
            c.lineTo(242 + r * Math.cos(angle), 83 + r * Math.sin(angle));
        }
        c.fill();
        if (!day) {
            for (const p of [[65,50], [118,15], [148,63], [311,28], [357,45], [38,82], [185,36], [387,16]])
                disk(p[0], p[1], 1.25, "#fff4ca");
        }
        function ridge(color, start, curves) {
            c.fillStyle = color;
            c.beginPath();
            c.moveTo(start, 185);
            for (const curve of curves)
                c.bezierCurveTo(...curve);
            c.lineTo(401, 185);
            c.fill();
        }
        ridge(day ? "#f79b7d" : "#986379", -92, [
            [-26,179, 31,92, 94,107], [148,119, 145,70, 202,93],
            [287,128, 314,36, 401,57]
        ]);
        ridge(day ? "#df6d5c" : "#754b68", -53, [
            [32,169, 57,118, 119,124], [242,139, 260,58, 337,88],
            [359,95, 381,94, 401,82]
        ]);
        ridge(day ? "#ad5160" : "#493756", 40, [
            [136,122, 170,158, 234,132], [313,101, 354,130, 401,89]
        ]);
        ridge(day ? "#633f58" : "#28243e", 116, [
            [191,155, 225,177, 295,144], [335,126, 364,134, 401,113]
        ]);
        for (const [x, y, h] of [[292,151,29], [311,143,42], [327,141,29], [365,135,59], [380,132,44], [390,127,77]]) {
            for (let i = 0; i < 3; ++i) {
                const w = h * (0.105 + i * 0.03);
                c.beginPath();
                c.moveTo(x, y - h + h * i * 0.25);
                c.lineTo(x - w, y - h * (0.47 - i * 0.25));
                c.lineTo(x + w, y - h * (0.47 - i * 0.25));
                c.fill();
            }
        }
        c.strokeStyle = day ? "#964b50" : "#ffceae";
        c.lineWidth = 1.7;
        c.lineCap = "round";
        for (const [x, y, w] of [[108,43,9], [139,57,6], [160,31,5]]) {
            c.beginPath();
            c.moveTo(x - w, y - 3);
            c.quadraticCurveTo(x - 3, y - 3, x, y);
            c.quadraticCurveTo(x + 2, y - 4, x + w, y - 5);
            c.stroke();
        }
    }
}
