package dev.logsentinel.analysis;

import dev.logsentinel.analysis.Analysis.Alert;
import java.util.Set;

abstract class LogRule {
    private final LogRule next;

    LogRule(LogRule next) {
        this.next = next;
    }

    abstract void check(LoginLog log, Set<Alert> alerts);

    protected final void checkNext(LoginLog log, Set<Alert> alerts) {
        if (next != null) {
            next.check(log, alerts);
        }
    }
}
