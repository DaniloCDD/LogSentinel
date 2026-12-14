package dev.logsentinel.analysis;

public enum Policy {
    STANDARD, STRICT;

    public RiskStrategy strategy() {
        if (this == STRICT) {
            return new StrictStrategy();
        }
        return new StandardStrategy();
    }
}
