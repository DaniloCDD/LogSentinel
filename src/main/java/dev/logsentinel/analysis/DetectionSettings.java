package dev.logsentinel.analysis;

import java.time.Duration;
import java.time.LocalTime;
import java.time.ZoneId;
import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties("sentinel")
public record DetectionSettings(
        int threshold, Duration window, ZoneId zone, LocalTime opens,
        LocalTime closes, int maxKeys, Duration idleTimeout
) {
    public DetectionSettings {
        if (threshold < 1) {
            throw new IllegalArgumentException("threshold deve ser pelo menos 1");
        }
        if (threshold > 1000) {
            throw new IllegalArgumentException("threshold deve ser no máximo 1000");
        }
        if (maxKeys < 1) {
            throw new IllegalArgumentException("max-keys deve ser positivo");
        }
        if (window == null) {
            throw new IllegalArgumentException("window é obrigatória");
        }
        if (window.isZero()) {
            throw new IllegalArgumentException("window deve ser maior que zero");
        }
        if (window.isNegative()) {
            throw new IllegalArgumentException("window não pode ser negativa");
        }
        if (idleTimeout == null) {
            throw new IllegalArgumentException("idle-timeout é obrigatório");
        }
        if (idleTimeout.compareTo(window) < 0) {
            throw new IllegalArgumentException("idle-timeout deve ser igual ou superior a window");
        }
        if (zone == null) {
            throw new IllegalArgumentException("zone é obrigatório");
        }
        if (opens == null) {
            throw new IllegalArgumentException("opens é obrigatório");
        }
        if (closes == null) {
            throw new IllegalArgumentException("closes é obrigatório");
        }
        if (opens.equals(closes)) {
            throw new IllegalArgumentException("opens e closes devem ser diferentes");
        }
    }
}
