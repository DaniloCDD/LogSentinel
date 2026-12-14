package dev.logsentinel.analysis;

import dev.logsentinel.analysis.Analysis.Alert;
import dev.logsentinel.analysis.Analysis.Risk;
import java.util.Set;

public final class StrictStrategy implements RiskStrategy {
    @Override
    public Risk classify(Set<Alert> alerts) {
        if (alerts.isEmpty()) {
            return Risk.LOW;
        }
        return Risk.HIGH;
    }
}
