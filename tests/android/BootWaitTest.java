// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

import java.util.concurrent.TimeUnit;

public class BootWaitTest {
    private static final class Child extends Process {
        int waits;
        int exitAt = Integer.MAX_VALUE;
        boolean interrupt;

        public boolean waitFor(long amount, TimeUnit unit) throws InterruptedException {
            if (interrupt) throw new InterruptedException();
            long ns = unit.toNanos(amount);
            if (ns <= 0 || ns > TimeUnit.MILLISECONDS.toNanos(Math.min(8 << Math.min(waits, 4), 100)))
                throw new AssertionError("unexpected poll interval " + ns);
            return ++waits >= exitAt;
        }

        public boolean isAlive() { return waits < exitAt; }
        public int exitValue() { throw new AssertionError(); }
        public int waitFor() { throw new AssertionError("unbounded wait"); }
        public void destroy() { throw new AssertionError("caller owns the child"); }
        public java.io.OutputStream getOutputStream() { throw new AssertionError(); }
        public java.io.InputStream getInputStream() { throw new AssertionError(); }
        public java.io.InputStream getErrorStream() { throw new AssertionError(); }
    }

    public static void main(String[] args) throws InterruptedException {
        Child helper = new Child();
        helper.exitAt = 6;
        if (!BootWait.exited(helper, 30) || helper.waits != 6) throw new AssertionError();
        Child host = new Child();
        if (!BootWait.await(host, 15, () -> host.waits == 2) || host.waits != 2) throw new AssertionError();
        host.exitAt = 3;
        if (BootWait.await(host, 15, () -> host.waits >= 3)) throw new AssertionError("host exited");
        if (BootWait.await(host, 15, () -> true)) throw new AssertionError("stale readiness");
        Child slow = new Child();
        if (BootWait.exited(slow, 0) || slow.waits != 0) throw new AssertionError("expired");
        slow.interrupt = true;
        try {
            BootWait.exited(slow, 30);
            throw new AssertionError("interruption lost");
        } catch (InterruptedException expected) { }
    }
}
