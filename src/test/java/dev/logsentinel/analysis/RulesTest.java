package dev.logsentinel.analysis;

import java.time.*;
import java.util.EnumSet;

import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class RulesTest {
    private DetectionSettings settings(int threshold) {
        return new DetectionSettings(threshold, Duration.ofSeconds(10), ZoneOffset.UTC,
                LocalTime.of(22, 0), LocalTime.of(6, 0), 10, Duration.ofMinutes(2));
    }

    private LoginLog login(int hour) {
        return new LoginLog("192.0.2.5", "ana", LoginLog.Event.LOGIN_FAILED,
                OffsetDateTime.of(2026, 12, 14, hour, 0, 0, 0, ZoneOffset.UTC));
    }

    @Test
    void handlesOvernightShiftAndCustomThreshold() {
        var service = new SecurityFacade(settings(2), Clock.systemUTC());
        assertFalse(service.analyze(login(2), new StandardStrategy()).suspicious());
        assertTrue(service.analyze(login(6), new StandardStrategy()).suspicious());
        assertFalse(service.analyze(login(22), new StandardStrategy()).suspicious());
        assertEquals(Analysis.Risk.HIGH, service.analyze(login(22), new StandardStrategy()).risk());
    }

    @Test
    void expiresIdleKeysEvenIfEventTimeIsUnchanged() {
        var clock = new TestClock();
        var rule = new FailureRule(settings(2), clock, 10, null);
        var alerts = EnumSet.noneOf(Analysis.Alert.class);
        rule.check(login(2), alerts);
        clock.advance(Duration.ofMinutes(2));
        rule.check(login(2), alerts);
        assertTrue(alerts.isEmpty());
        rule.check(login(2), alerts);
        assertTrue(alerts.contains(Analysis.Alert.EXCESSIVE_LOGIN_FAILURES));
    }

    @Test
    void rejectsInvalidThreshold() {
        assertThrows(IllegalArgumentException.class, () -> settings(0));
    }

    private static class TestClock extends Clock {
        private Instant now = Instant.EPOCH;

        void advance(Duration duration) {
            now = now.plus(duration);
        }

        @Override
        public Instant instant() {
            return now;
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return Clock.fixed(now, zone);
        }
    }

    @Test
    void evictsLeastRecentlyUpdatedKeyEvenWhenTimesTie() {
        var rule = new FailureRule(settings(3), new TestClock(), 2, null);
        var alerts = EnumSet.noneOf(Analysis.Alert.class);
        var ana = login(2);
        var bia = new LoginLog(ana.ip(), "bia", ana.event(), ana.timestamp());
        var caio = new LoginLog(ana.ip(), "caio", ana.event(), ana.timestamp());
        rule.check(ana, alerts);
        rule.check(bia, alerts);
        rule.check(bia, alerts);
        rule.check(ana, alerts);
        rule.check(caio, alerts);
        rule.check(ana, alerts);
        assertTrue(alerts.contains(Analysis.Alert.EXCESSIVE_LOGIN_FAILURES));
        alerts.clear();
        rule.check(bia, alerts);
        assertTrue(alerts.isEmpty());
    }

    @Test
    void bothStrategiesReturnLowWithoutAlerts() {
        var alerts = EnumSet.noneOf(Analysis.Alert.class);
        assertEquals(Analysis.Risk.LOW, Policy.STANDARD.strategy().classify(alerts));
        assertEquals(Analysis.Risk.LOW, Policy.STRICT.strategy().classify(alerts));
    }

    @Test
    void checksBothSidesOfMidnight() {
        var service = new SecurityFacade(settings(5), Clock.systemUTC());
        var strategy = new StandardStrategy();
        assertTrue(service.analyze(login(21), strategy).suspicious());
        assertFalse(service.analyze(login(23), strategy).suspicious());
        assertFalse(service.analyze(new LoginLog("192.0.2.5", "ana", LoginLog.Event.LOGIN_SUCCESS, login(0).timestamp()), strategy).suspicious());
    }

    @Test
    void explainsEachConfigurationError() {
        var limit = assertThrows(IllegalArgumentException.class, () -> settings(1001));
        assertEquals("threshold deve ser no máximo 1000", limit.getMessage());

        var duration = assertThrows(IllegalArgumentException.class, () ->
                new DetectionSettings(2, Duration.ofSeconds(10), ZoneOffset.UTC,
                        LocalTime.NOON, LocalTime.MIDNIGHT, 4, Duration.ofSeconds(9)));
        assertEquals("idle-timeout deve ser igual ou superior a window", duration.getMessage());

        var hours = assertThrows(IllegalArgumentException.class, () ->
                new DetectionSettings(2, Duration.ofSeconds(10), ZoneOffset.UTC,
                        LocalTime.NOON, LocalTime.NOON, 4, Duration.ofMinutes(1)));
        assertEquals("opens e closes devem ser diferentes", hours.getMessage());
    }
}
