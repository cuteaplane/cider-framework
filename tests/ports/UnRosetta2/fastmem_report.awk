# SPDX-License-Identifier: GPL-3.0-or-later
# One private CLI / log. Sort PC rows numerically by column 10 (entry SP)
# or 8 (one common optimal window). Never sum column 6 across PC rows.
# With CIDER_P11_RANGES=1, use -v ranges=summary or -v ranges=detail.
# Even on legacy logs, -v base=1ed844000 bounds hits in one fixed 2 MiB VA range.
function fail(message) {
    print "P11 line", NR, message > "/dev/stderr"
    failed = 1
    exit 2
}
# mawk 1.3.4 (20260129) retains memory when adding input fields equal
# to "0". Use a numeric zero instead, especially for sparse PC counters.
function count(field) {
    return field ? field : 0
}
function hex_va(s,    i, value) {
    if (s !~ /^[0-9a-f]+$/ || length(s) > 10) fail("invalid window base")
    for (i = 1; i <= length(s); i++)
        value = value * 16 + index("0123456789abcdef", substr(s, i, 1)) - 1
    if (value % 16384 || value > 2^39 - 2^21) fail("invalid window alignment or limit")
    return value
}
BEGIN {
    fixed = (base != "")
    if (fixed) {
        if (ranges) fail("select either base or ranges")
        start = hex_va(base)
    }
}
function finish_maps() {
    if (!classified || !pending) return
    if (unclassified || anon_reads != expected_anon || anon_best != expected_best)
        fail("incomplete or inconsistent mapping coverage")
    if (ranges != "summary") return
    one_r[key] += max_r
    best_r[key] += best_r2
    one_data[key] += max_data
    best_data[key] += best_data2
}
function finish() {
    if (!pending) return
    if (left || eligible || common || reuse || stack) fail("incomplete quantum")
    if (fixed) {
        # The quantum and its disjoint PC streams bound the very same reads.
        if (qlo > phi || plo > qhi) fail("inconsistent fixed window bounds")
        lower["total"] += (qlo > plo ? qlo : plo)
        upper["total"] += (qhi < phi ? qhi : phi)
    }
    pending = 0
}
/^p11start / {
    if (started++) fail("expected one engine per report")
    if (NF != 4 && !(NF == 5 && $5 == "ranges")) fail("invalid header")
    classified = (NF == 5)
    if (ranges && ranges != "summary" && ranges != "detail") fail("unknown ranges report")
    if (ranges && !classified) fail("missing CIDER_P11_RANGES=1")
    pid = $2
    mode = $4
    rate = $3
}
/^p11drop / { dropped++ }
/^p11(q|pc) / {
    finish_maps()
    if (!started || NF != 16 || pid != $2) fail("invalid record")
    if ($6 > $5 || $7 > $6 || $7 > $14 || $14 > $5 ||
        $8 > $7 || $9 > $7 || $10 > $7 || $16 > $7) fail("invalid counts")
    n = count($5)
    legal = count($6)
    chosen = count($9)
    reused = count($10)
    local = count($14)
    at_sp = count($16)
    if ($1 == "p11q") {
        finish()
        if (classified) delete balance
        if ($3 <= last || $7 != $9) fail("invalid quantum")
        pending = 1
        last = $3
        left = n
        eligible = legal
        common = chosen
        reuse = reused
        stack = at_sp
        key = "total"
    } else {
        if (!pending || $3 != last) fail("unmatched PC")
        left -= n
        eligible -= legal
        common -= chosen
        reuse -= reused
        stack -= at_sp
        key = "0x" $4
    }
    if (classified) {
        parent_pc = "x" $4
        unclassified = n
        expected_anon = legal
        expected_best = count($7)
        parent_raw = local
        anon_reads = anon_best = max_r = best_r2 = max_data = best_data2 = 0
        delete seen
    }
    if (fixed) {
        winner = hex_va($15)
        lo = winner == start ? local : 0
        hi = local
        # A disjoint winning range also rules out those hits at this base.
        if ((winner + 2^21 <= start || start + 2^21 <= winner) && n - local < hi)
            hi = n - local
        if (key == "total") {
            qlo = lo
            qhi = hi
            plo = phi = 0
        } else {
            plo += lo
            phi += hi
            lower[key] += lo
            upper[key] += hi
        }
    }
    runs[key]++
    reads[key] += n
    if (!fixed && !ranges) {
        raw[key] += local
        ok[key] += legal
        best[key] += count($7)
        first[key] += count($8)
        shared[key] += chosen
        prior[key] += reused
        sp[key] += at_sp
    }
}
/^p11map / {
    if (!classified || !pending || NF != 14 || pid != $2 || last != $3 || parent_pc != ("x" $4))
        fail("unmatched mapping")
    if ($5 !~ /^[1-9][0-9]*$/ || $6 !~ /^[0-9]+$/ || $7 !~ /^[0-9]+$/ ||
        $5 > unclassified || $6 >= $5 || $7 > $5 || $7 > parent_raw)
        fail("invalid mapping counts")
    if ($14 == "none") {
        if ($6 || $7 || $8 != "0" || $9 != "0" || $10 != "0" || $11 != "---" || $12 != "---" ||
            $13 !~ /^(inconsistent|tagged|outside|gap|split|invalid|denied)$/)
            fail("invalid rejected address")
    } else if (!$7 || $8 !~ /^[0-9a-f]+$/ || $9 !~ /^[0-9a-f]+$/ || $10 !~ /^[1-9][0-9]*$/ ||
               $11 !~ /^r[w-][x-]$/ || $12 !~ /^[r-][w-][x-]$/ ||
               $13 !~ /^(anon|direct|shared|external-shared|alias|external-alias|other-id)$/ ||
               $14 !~ /^(sp|cache|partial|other)$/) fail("invalid mapping")

    # Keep addresses and epochs as strings. Splits can preserve an epoch,
    # and a replacement can reuse both endpoints.
    id = $8 " " $9 " " $10 " " $11 " " $12 " " $13 " " $14
    if (seen[id]++) fail("duplicate mapping")
    unclassified -= $5
    if (key == "total") balance[id] = $5
    else if ((balance[id] -= $5) < 0) fail("mapping absent from quantum")
    if ($13 == "anon" && $11 == "rw-") {
        anon_reads += $5
        if ($7 > anon_best) anon_best = $7
    }
    if (ranges == "detail") {
        idx = key SUBSEP id
        intervals[idx]++
        hits[idx] += $5
        repeats[idx] += count($6)
        local_best[idx] += count($7)
    }
    if (ranges != "summary") next
    same[key] += count($6)
    if ($13 == "anon" || $13 == "direct") {
        if ($11 == "r--") {
            ro[key] += $5
            if ($5 > max_r) max_r = $5
            if ($7 > best_r2) best_r2 = $7
        }
        if ($11 == "rw-") rw[key] += $5
        if ($11 == "r-x") rx[key] += $5
        if ($11 == "r--" || $11 == "rw-") {
            if ($5 > max_data) max_data = $5
            if ($7 > best_data2) best_data2 = $7
        }
    }
}
END {
    if (failed) exit 2
    finish_maps()
    finish()
    if (!runs["total"]) fail("no samples")
    print mode, "1/" rate, "quanta", runs["total"], "dropped", dropped+0 > "/dev/stderr"
    if (fixed) {
        print "pc quanta reads lower upper" > "/dev/stderr"
        for (k in runs)
            print k, runs[k], reads[k], lower[k], upper[k]
    } else if (ranges == "detail") {
        print "pc quanta reads same best2m begin end epoch prot max backing region" > "/dev/stderr"
        for (k in intervals) {
            split(k, fields, SUBSEP)
            print fields[1], intervals[k], hits[k], repeats[k], local_best[k], fields[2]
        }
    } else if (ranges == "summary") {
        print "pc quanta reads private_r private_rw private_rx other same one_r best2m_r one_data best2m_data" > "/dev/stderr"
        for (k in runs)
            print k, runs[k], reads[k], ro[k]+0, rw[k]+0, rx[k]+0, reads[k]-ro[k]-rw[k]-rx[k], \
                  same[k]+0, one_r[k], best_r[k], one_data[k], best_data[k]
    } else {
        print "pc quanta reads raw eligible best first common reuse sp" > "/dev/stderr"
        for (k in runs)
            print k, runs[k], reads[k], raw[k], ok[k], best[k], first[k], shared[k], prior[k], sp[k]
    }
    if (dropped) exit 1
}
