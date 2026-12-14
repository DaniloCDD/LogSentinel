package dev.logsentinel.api;

import dev.logsentinel.analysis.Analysis;
import dev.logsentinel.analysis.LoginLog;
import dev.logsentinel.analysis.Policy;
import dev.logsentinel.analysis.SecurityFacade;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import java.util.List;
import java.time.Clock;
import java.time.Instant;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/logs")
public class LogController {
    private final SecurityFacade facade;

    private final Clock clock;

    public LogController(SecurityFacade facade, Clock clock) {
        this.clock = clock;
        this.facade = facade;
    }

    @PostMapping("/analyze")
    public Analysis analyze(@Valid @RequestBody LoginLog log,
                            @RequestParam(defaultValue = "STANDARD") Policy policy) {
        checkTimestamp(log, clock.instant());
        return facade.analyze(log, policy.strategy());
    }

    public record Batch(@NotNull @Size(min = 1, max = 500) List<@NotNull @Valid LoginLog> events) {}

    @PostMapping("/replay")
    public SecurityFacade.ReplayReport replay(@Valid @RequestBody Batch batch,
                                             @RequestParam(defaultValue = "STANDARD") Policy policy) {
        Instant now = clock.instant();
        for (LoginLog log : batch.events()) {
            checkTimestamp(log, now);
        }
        return facade.replay(batch.events(), policy.strategy());
    }

    private void checkTimestamp(LoginLog log, Instant now) {
        Instant limit = now.plusSeconds(30);
        if (log.timestamp().toInstant().isAfter(limit)) {
            throw new FutureTimestampException();
        }
    }
}
