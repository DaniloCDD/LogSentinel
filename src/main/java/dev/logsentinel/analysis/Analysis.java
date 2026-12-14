package dev.logsentinel.analysis;

import com.fasterxml.jackson.annotation.JsonProperty;
import java.util.List;

public record Analysis(Risk risk, List<Alert> alerts) {
    public enum Risk { LOW, MEDIUM, HIGH }
    public enum Alert { EXCESSIVE_LOGIN_FAILURES, ACCESS_OUTSIDE_ALLOWED_HOURS }

    public Analysis {
        alerts = List.copyOf(alerts);
    }

    @JsonProperty("suspicious")
    public boolean suspicious() {
        return !alerts.isEmpty();
    }
}
