package dev.logsentinel.analysis;

import jakarta.validation.constraints.*;
import java.time.OffsetDateTime;
import com.fasterxml.jackson.annotation.JsonCreator;

public record LoginLog(
        @NotBlank @Pattern(regexp = IPV4) String ip,
        @NotBlank @Size(max = 80) String username,
        @NotNull Event event,
        @NotNull OffsetDateTime timestamp
) {
    public enum Event { LOGIN_FAILED, LOGIN_SUCCESS }

    private static final String OCTET = "(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])";
    private static final String IPV4 = OCTET + "(?:[.]" + OCTET + "){3}";

    // Recebe o valor textual para impedir que o Jackson interprete números como epoch.
    @JsonCreator(mode = JsonCreator.Mode.PROPERTIES)
    public static LoginLog fromJson(String ip, String username, Event event, String timestamp) {
        OffsetDateTime parsed = null;
        if (timestamp != null) {
            parsed = OffsetDateTime.parse(timestamp);
        }
        return new LoginLog(ip, username, event, parsed);
    }
}
