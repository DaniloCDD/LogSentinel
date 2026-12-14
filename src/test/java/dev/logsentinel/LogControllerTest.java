package dev.logsentinel;

import org.junit.jupiter.api.Test;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.web.servlet.MockMvc;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
class LogControllerTest {
    @Autowired MockMvc mvc;

    private static final String BODY = """
        {"ip":"192.0.2.10","username":"ana","event":"LOGIN_SUCCESS",
         "timestamp":"2026-12-14T03:42:00-03:00"}
        """;

    @Test
    void selectsPolicy() throws Exception {
        mvc.perform(post("/logs/analyze?policy=STRICT").contentType("application/json").content(BODY))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.risk").value("HIGH"))
                .andExpect(jsonPath("$.alerts[0]").value("ACCESS_OUTSIDE_ALLOWED_HOURS"));
    }

    @Test
    void rejectsInvalidIp() throws Exception {
        mvc.perform(post("/logs/analyze").contentType("application/json")
                .content(BODY.replace("192.0.2.10", "999.0.0.1")))
                .andExpect(status().isBadRequest());
    }

    @Test
    void replaysBatch() throws Exception {
        mvc.perform(post("/logs/replay").contentType("application/json")
                .content("{\"events\":[" + BODY + "]}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.suspicious").value(1))
                .andExpect(jsonPath("$.results[0].analysis.suspicious").value(true));
    }

    @Test
    void rejectsNullEvents() throws Exception {
        mvc.perform(post("/logs/replay").contentType("application/json").content("{\"events\":[null]}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.fields[0]").value("events[0]"));
    }

    @Test
    void rejectsUnknownPolicy() throws Exception {
        mvc.perform(post("/logs/analyze?policy=OTHER").contentType("application/json").content(BODY))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("INVALID_POLICY"));
    }

    @Test
    void rejectsNumericEvent() throws Exception {
        mvc.perform(post("/logs/analyze").contentType("application/json")
                .content(BODY.replace("\"LOGIN_SUCCESS\"", "0")))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("INVALID_BODY"));
    }

    @TestConfiguration
    static class TestTime {
        @Bean
        @Primary
        Clock fixedClock() {
            return Clock.fixed(Instant.parse("2026-12-14T12:00:00Z"), ZoneOffset.UTC);
        }
    }

    private String at(String timestamp) {
        return BODY.replace("2026-12-14T03:42:00-03:00", timestamp);
    }

    @Test
    void acceptsExactlyThirtySecondsButNotMore() throws Exception {
        mvc.perform(post("/logs/analyze").contentType("application/json")
                .content(at("2026-12-14T09:00:30-03:00")))
                .andExpect(status().isOk());
        mvc.perform(post("/logs/analyze").contentType("application/json")
                .content(at("2026-12-14T12:00:30.001Z")))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("FUTURE_TIMESTAMP"))
                .andExpect(jsonPath("$.detail").value("O horário do evento ultrapassa a tolerância de 30 segundos."));
    }

    @Test
    void futureFailureCannotBlockNextEvent() throws Exception {
        String failure = BODY.replace("LOGIN_SUCCESS", "LOGIN_FAILED");
        mvc.perform(post("/logs/analyze").contentType("application/json")
                .content(failure.replace("2026", "2099")))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("FUTURE_TIMESTAMP"))
                .andExpect(jsonPath("$.detail").value("O horário do evento ultrapassa a tolerância de 30 segundos."));
        mvc.perform(post("/logs/analyze").contentType("application/json").content(failure))
                .andExpect(status().isOk());
    }

    @Test
    void acceptsBatchAtThirtySecondLimit() throws Exception {
        String batch = "{\"events\":[" + BODY + "," + at("2026-12-14T12:00:30Z") + "]}";
        mvc.perform(post("/logs/replay").contentType("application/json").content(batch))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.total").value(2));
    }

    @Test
    void rejectsBatchContainingFutureEvent() throws Exception {
        String batch = "{\"events\":[" + BODY + "," + at("2026-12-14T12:00:30.001Z") + "]}";
        mvc.perform(post("/logs/replay").contentType("application/json").content(batch))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("FUTURE_TIMESTAMP"))
                .andExpect(jsonPath("$.detail").value("O horário do evento ultrapassa a tolerância de 30 segundos."));
    }

    @Test
    void rejectsNumericTimestampInBothModes() throws Exception {
        String numeric = BODY.replace("\"2026-12-14T03:42:00-03:00\"", "0");
        mvc.perform(post("/logs/analyze").contentType("application/json").content(numeric))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("INVALID_BODY"));
        mvc.perform(post("/logs/replay").contentType("application/json")
                .content("{\"events\":[" + numeric + "]}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("INVALID_BODY"));
    }

    @Test
    void requiresOffset() throws Exception {
        mvc.perform(post("/logs/analyze").contentType("application/json")
                .content(at("2026-12-14T08:00:00")))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("INVALID_BODY"));
    }

    @Test
    void preservesOutOfOrderResponse() throws Exception {
        String first = at("2026-12-14T11:59:59Z").replace("LOGIN_SUCCESS", "LOGIN_FAILED")
                .replace("ana", "bia");
        mvc.perform(post("/logs/analyze").contentType("application/json").content(first))
                .andExpect(status().isOk());
        mvc.perform(post("/logs/analyze").contentType("application/json")
                .content(first.replace("11:59:59", "11:59:58")))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("OUT_OF_ORDER"));
    }

    @Test
    void preservesResponseFieldsAndDefaultPolicy() throws Exception {
        mvc.perform(post("/logs/analyze").contentType("application/json").content(BODY))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.risk").value("MEDIUM"))
                .andExpect(jsonPath("$.suspicious").value(true))
                .andExpect(jsonPath("$.alerts[0]").value("ACCESS_OUTSIDE_ALLOWED_HOURS"));
    }

    @Test
    void missingTimestampIsAFieldError() throws Exception {
        String missing = BODY.replace("\"2026-12-14T03:42:00-03:00\"", "null");
        mvc.perform(post("/logs/analyze").contentType("application/json").content(missing))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("INVALID_FIELDS"))
                .andExpect(jsonPath("$.fields[0]").value("timestamp"));
    }
}
