package dev.logsentinel.analysis;

import dev.logsentinel.analysis.Analysis.Alert;
import dev.logsentinel.analysis.Analysis.Risk;
import java.util.Set;

public final class StandardStrategy implements RiskStrategy {
    @Override
    public Risk classify(Set<Alert> alerts) {
        if (alerts.isEmpty()) {
            return Risk.LOW;
        }
        if (alerts.contains(Alert.EXCESSIVE_LOGIN_FAILURES)) {
            return Risk.HIGH;
        }
        return Risk.MEDIUM;
    }
}
