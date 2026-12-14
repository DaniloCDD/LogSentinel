package dev.logsentinel.analysis;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import org.springframework.stereotype.Service;

@Service
public class SecurityFacade {
    private final DetectionSettings settings;
    private final LogRule live;

    public SecurityFacade(DetectionSettings settings, Clock clock) {
        this.settings = settings;
        this.live = buildChain(clock, settings.maxKeys());
    }

    public Analysis analyze(LoginLog log, RiskStrategy strategy) {
        return evaluate(log, strategy, live);
    }

    public record ReplayItem(int index, Analysis analysis) {}
    public record ReplayReport(int total, long suspicious, List<ReplayItem> results) {}

    public ReplayReport replay(List<LoginLog> logs, RiskStrategy strategy) {
        // Cada lote possui seu próprio histórico. Empates mantêm a ordem original.
        LogRule isolated = buildChain(Clock.fixed(Instant.EPOCH, ZoneOffset.UTC), logs.size());
        List<IndexedLog> ordered = new ArrayList<>();
        for (int i = 0; i < logs.size(); i++) {
            ordered.add(new IndexedLog(i, logs.get(i)));
        }
        ordered.sort(IndexedLog::compareTo);

        List<ReplayItem> results = new ArrayList<>();
        long suspicious = 0;
        for (IndexedLog item : ordered) {
            Analysis analysis = evaluate(item.log(), strategy, isolated);
            if (analysis.suspicious()) {
                suspicious++;
            }
            results.add(new ReplayItem(item.index(), analysis));
        }
        return new ReplayReport(logs.size(), suspicious, List.copyOf(results));
    }

    private record IndexedLog(int index, LoginLog log) implements Comparable<IndexedLog> {
        @Override
        public int compareTo(IndexedLog other) {
            Instant time = log.timestamp().toInstant();
            Instant otherTime = other.log().timestamp().toInstant();
            return time.compareTo(otherTime);
        }
    }

    private Analysis evaluate(LoginLog log, RiskStrategy strategy, LogRule chain) {
        var alerts = EnumSet.noneOf(Analysis.Alert.class);
        chain.check(log, alerts);
        return new Analysis(strategy.classify(alerts), List.copyOf(alerts));
    }

    private LogRule buildChain(Clock clock, int capacity) {
        HoursRule hours = new HoursRule(settings, null);
        return new FailureRule(settings, clock, capacity, hours);
    }
}
