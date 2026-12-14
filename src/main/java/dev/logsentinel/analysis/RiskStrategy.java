package dev.logsentinel.analysis;

import java.util.Set;
import dev.logsentinel.analysis.Analysis.Alert;
import dev.logsentinel.analysis.Analysis.Risk;

public interface RiskStrategy {
    Risk classify(Set<Alert> alerts);
}
