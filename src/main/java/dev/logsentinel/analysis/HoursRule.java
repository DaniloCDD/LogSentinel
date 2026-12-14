package dev.logsentinel.analysis;

import java.util.Set;
import dev.logsentinel.analysis.Analysis.Alert;

final class HoursRule extends LogRule {
    private final DetectionSettings settings;

    HoursRule(DetectionSettings settings, LogRule next) {
        super(next);
        this.settings = settings;
    }

    @Override
    public void check(LoginLog log, Set<Alert> alerts) {
        var time = log.timestamp().atZoneSameInstant(settings.zone()).toLocalTime();
        boolean afterOpening = !time.isBefore(settings.opens());
        boolean beforeClosing = time.isBefore(settings.closes());
        boolean overnight = settings.opens().isAfter(settings.closes());
        boolean allowed;
        if (overnight) {
            allowed = afterOpening || beforeClosing;
        } else {
            allowed = afterOpening && beforeClosing;
        }
        if (!allowed) alerts.add(Alert.ACCESS_OUTSIDE_ALLOWED_HOURS);
        checkNext(log, alerts);
    }
}
