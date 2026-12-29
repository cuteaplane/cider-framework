# SPDX-License-Identifier: GPL-3.0-or-later
# One private CLI / log. Sort PC rows numerically by column 10 (entry SP)
# or 8 (one common optimal window). Never sum column 6 across PC rows.
function fail(message) {
    print "P11 line", NR, message > "/dev/stderr"
    failed = 1
    exit 2
}
function finish() {
    if (!pending) return
    if (left || eligible || common || reuse || stack) fail("incomplete quantum")
    pending = 0
}
/^p11start / {
    if (started++) fail("expected one engine per report")
    pid = $2
    mode = $4
    rate = $3
}
/^p11drop / { dropped++ }
/^p11(q|pc) / {
    if (!started || NF != 16 || pid != $2) fail("invalid record")
    if ($6 > $5 || $7 > $6 || $7 > $14 || $14 > $5 ||
        $8 > $7 || $9 > $7 || $10 > $7 || $16 > $7) fail("invalid counts")
    if ($1 == "p11q") {
        finish()
        if ($3 <= last || $7 != $9) fail("invalid quantum")
        pending = 1
        last = $3
        left = $5
        eligible = $6
        common = $9
        reuse = $10
        stack = $16
        key = "total"
    } else {
        if (!pending || $3 != last) fail("unmatched PC")
        left -= $5
        eligible -= $6
        common -= $9
        reuse -= $10
        stack -= $16
        key = "0x" $4
    }
    runs[key]++
    reads[key] += $5
    raw[key] += $14
    ok[key] += $6
    best[key] += $7
    first[key] += $8
    shared[key] += $9
    prior[key] += $10
    sp[key] += $16
}
END {
    if (failed) exit 2
    finish()
    if (!runs["total"]) fail("no samples")
    print mode, "1/" rate, "quanta", runs["total"], "dropped", dropped+0 > "/dev/stderr"
    print "pc quanta reads raw eligible best first common reuse sp" > "/dev/stderr"
    for (k in runs)
        print k, runs[k], reads[k], raw[k], ok[k], best[k], first[k], shared[k], prior[k], sp[k]
    if (dropped) exit 1
}
