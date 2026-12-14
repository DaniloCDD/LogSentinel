package dev.logsentinel.analysis;

public final class OutOfOrderException extends RuntimeException {
    OutOfOrderException() {
        super("Falha anterior à última registrada para este usuário e IP. Use /logs/replay para dados históricos.");
    }
}
