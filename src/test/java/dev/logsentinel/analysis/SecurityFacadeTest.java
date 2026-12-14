package dev.logsentinel.analysis;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.time.*;
import org.junit.jupiter.api.Test;
import static dev.logsentinel.analysis.Analysis.Alert.*;
import static dev.logsentinel.analysis.Analysis.Risk.*;
import static org.junit.jupiter.api.Assertions.*;

class SecurityFacadeTest {
    private final SecurityFacade facade = new SecurityFacade(new DetectionSettings(
            5, Duration.ofSeconds(60), ZoneId.of("America/Maceio"), LocalTime.of(8, 0),
            LocalTime.of(18, 0), 10000, Duration.ofMinutes(30)), Clock.systemUTC());
    private final OffsetDateTime start = OffsetDateTime.parse("2026-12-14T08:00:00-03:00");

    private Analysis fail(String name, String ip, int seconds) {
        return facade.analyze(new LoginLog(ip, name, LoginLog.Event.LOGIN_FAILED,
                start.plusSeconds(seconds)), new StandardStrategy());
    }

    private Analysis failure(int seconds) {
        return fail("ana", "192.0.2.1", seconds);
    }

    @Test
    void fifthFailureWithinWindowTriggersAlert() {
        for (int i = 0; i < 4; i++) assertFalse(failure(i).suspicious());
        assertEquals(HIGH, failure(59).risk());
    }

    @Test
    void exactlySixtySecondsExpiresFirstFailure() {
        for (int i = 0; i < 4; i++) failure(i);
        assertEquals(LOW, failure(60).risk());
    }

    @Test
    void separatesUsersAndIps() {
        for (int i = 0; i < 4; i++) failure(i);
        assertEquals(LOW, fail("bia", "192.0.2.1", 4).risk());
        assertEquals(LOW, fail("ana", "192.0.2.2", 4).risk());
    }

    @Test
    void collectsBothAlerts() {
        for (int i = -5; i < -1; i++) failure(i);
        var result = failure(-1);
        assertEquals(List.of(EXCESSIVE_LOGIN_FAILURES,
                ACCESS_OUTSIDE_ALLOWED_HOURS), result.alerts());
    }

    @Test
    void rejectsOlderFailures() {
        failure(10);
        assertThrows(OutOfOrderException.class, () -> failure(9));
    }

    @Test
    void policyChangesRiskAtClosingTime() {
        var log = new LoginLog("192.0.2.1", "ana", LoginLog.Event.LOGIN_SUCCESS,
                OffsetDateTime.parse("2026-12-14T21:00:00Z"));
        assertEquals(MEDIUM, facade.analyze(log, new StandardStrategy()).risk());
        assertEquals(HIGH, facade.analyze(log, new StrictStrategy()).risk());
    }

    @Test
    void twentyConcurrentFailuresProduceSixteenHighRiskResults() throws Exception {
        List<Callable<Analysis>> tasks = new ArrayList<>();
        for (int i = 0; i < 20; i++) {
            tasks.add(() -> failure(0));
        }

        try (ExecutorService executor = Executors.newFixedThreadPool(4)) {
            List<Future<Analysis>> results = executor.invokeAll(tasks);
            int high = 0;
            for (Future<Analysis> result : results) {
                if (result.get().risk() == HIGH) {
                    high++;
                }
            }
            assertEquals(16, high);
        }
    }

    @Test
    void replayIsOrderedRepeatableAndIndependent() {
        for (int i = 0; i < 4; i++) failure(i);
        List<LoginLog> events = new ArrayList<>();
        for (int i : new int[]{4, 2, 3, 1, 0}) {
            events.add(new LoginLog("192.0.2.1", "ana", LoginLog.Event.LOGIN_FAILED, start.plusSeconds(i)));
        }
        var report = facade.replay(events, new StandardStrategy());
        assertEquals(1, report.suspicious());
        assertEquals(0, report.results().getLast().index());
        assertEquals(HIGH, report.results().getLast().analysis().risk());
        assertEquals(report, facade.replay(events, new StandardStrategy()));
        assertEquals(HIGH, failure(4).risk());
    }

    @Test
    void successDoesNotCountOrResetFailures() {
        for (int i = 0; i < 4; i++) failure(i);
        var success = new LoginLog("192.0.2.1", "ana", LoginLog.Event.LOGIN_SUCCESS, start.plusSeconds(4));
        assertEquals(LOW, facade.analyze(success, new StandardStrategy()).risk());
        assertEquals(HIGH, failure(5).risk());
    }

    @Test
    void loginKeyIgnoresCaseAndOuterSpaces() {
        failure(0);
        fail("Ana", "192.0.2.1", 1);
        fail("ana ", "192.0.2.1", 2);
        fail(" ANA ", "192.0.2.1", 3);
        assertEquals(HIGH, failure(4).risk());
    }

    @Test
    void successPassesThroughFailureRuleToHoursRule() {
        var login = new LoginLog("192.0.2.1", "ana", LoginLog.Event.LOGIN_SUCCESS, start.minusSeconds(1));
        assertEquals(List.of(ACCESS_OUTSIDE_ALLOWED_HOURS), facade.analyze(login, new StandardStrategy()).alerts());
    }

    @Test
    void bothModesApplyTheSameRules() {
        var login = new LoginLog("192.0.2.1", "ana", LoginLog.Event.LOGIN_FAILED, start.minusSeconds(1));
        var batch = facade.replay(List.of(login, login, login, login, login), new StandardStrategy());
        for (var item : batch.results()) {
            assertEquals(facade.analyze(login, new StandardStrategy()), item.analysis());
        }
    }

    @Test
    void equalInstantsKeepInputOrderRegardlessOfOffset() {
        var first = new LoginLog("192.0.2.1", "ana", LoginLog.Event.LOGIN_FAILED, start);
        var second = new LoginLog(first.ip(), "bia", first.event(), start.withOffsetSameInstant(ZoneOffset.UTC));
        var earlier = new LoginLog(first.ip(), "bia", first.event(), start.minusSeconds(1));
        var items = facade.replay(List.of(first, second, earlier), new StandardStrategy()).results();
        assertEquals(2, items.get(0).index());
        assertEquals(0, items.get(1).index());
        assertEquals(1, items.get(2).index());
    }
}
