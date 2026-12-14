package dev.logsentinel.analysis;

import dev.logsentinel.analysis.Analysis.Alert;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.HashMap;
import java.util.Locale;
import java.util.Set;

final class FailureRule extends LogRule {
    private record Key(String username, String ip) {}

    private static class History {
        final ArrayDeque<Instant> failures = new ArrayDeque<>();
        Instant lastUpdate;
        long updateOrder;
    }

    private final HashMap<Key, History> histories = new HashMap<>();
    private final DetectionSettings settings;
    private final Clock clock;
    private final int capacity;
    private long sequence;

    FailureRule(DetectionSettings settings, Clock clock, int capacity, LogRule next) {
        super(next);
        this.settings = settings;
        this.clock = clock;
        this.capacity = capacity;
    }

    @Override
    void check(LoginLog log, Set<Alert> alerts) {
        if (log.event() == LoginLog.Event.LOGIN_FAILED) {
            String username = log.username().trim().toLowerCase(Locale.ROOT);
            Key key = new Key(username, log.ip());
            if (registerFailure(key, log.timestamp().toInstant())) {
                alerts.add(Alert.EXCESSIVE_LOGIN_FAILURES);
            }
        }
        checkNext(log, alerts);
    }

    private synchronized boolean registerFailure(Key key, Instant eventTime) {
        // O relógio do servidor controla a expiração, o do evento controla a janela.
        Instant now = clock.instant();
        removeExpired(now);
        History history = histories.get(key);
        if (history == null) {
            if (histories.size() >= capacity) {
                removeOldest();
            }
            history = new History();
            histories.put(key, history);
        }

        ArrayDeque<Instant> failures = history.failures;
        if (!failures.isEmpty() && eventTime.isBefore(failures.getLast())) {
            throw new OutOfOrderException();
        }

        Instant cutoff = eventTime.minus(settings.window());
        while (!failures.isEmpty() && !failures.getFirst().isAfter(cutoff)) {
            failures.removeFirst();
        }
        failures.addLast(eventTime);
        if (failures.size() > settings.threshold()) {
            failures.removeFirst();
        }
        history.lastUpdate = now;
        history.updateOrder = ++sequence;
        return failures.size() == settings.threshold();
    }

    private void removeExpired(Instant now) {
        Instant cutoff = now.minus(settings.idleTimeout());
        var iterator = histories.values().iterator();
        while (iterator.hasNext()) {
            History history = iterator.next();
            if (!history.lastUpdate.isAfter(cutoff)) {
                iterator.remove();
            }
        }
    }

    private void removeOldest() {
        // A sequência também desempata atualizações ocorridas no mesmo instante.
        Key oldest = null;
        long firstOrder = Long.MAX_VALUE;
        for (var entry : histories.entrySet()) {
            if (entry.getValue().updateOrder < firstOrder) {
                firstOrder = entry.getValue().updateOrder;
                oldest = entry.getKey();
            }
        }
        histories.remove(oldest);
    }
}
