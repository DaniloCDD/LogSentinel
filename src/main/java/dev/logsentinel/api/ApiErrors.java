package dev.logsentinel.api;

import java.util.TreeSet;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import dev.logsentinel.analysis.OutOfOrderException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ProblemDetail;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.method.annotation.MethodArgumentTypeMismatchException;

@RestControllerAdvice
@Order(Ordered.HIGHEST_PRECEDENCE)
class ApiErrors {
    @ExceptionHandler(MethodArgumentNotValidException.class)
    ProblemDetail invalidFields(MethodArgumentNotValidException ex) {
        var problem = badRequest("INVALID_FIELDS", "Confira os campos indicados em fields.");
        var fields = new TreeSet<String>();
        for (var error : ex.getFieldErrors()) {
            fields.add(error.getField());
        }
        problem.setProperty("fields", fields);
        return problem;
    }

    @ExceptionHandler(FutureTimestampException.class)
    ProblemDetail futureTimestamp() {
        return badRequest("FUTURE_TIMESTAMP", "O horário do evento ultrapassa a tolerância de 30 segundos.");
    }

    @ExceptionHandler(OutOfOrderException.class)
    ProblemDetail order(OutOfOrderException ex) {
        return badRequest("OUT_OF_ORDER", ex.getMessage());
    }

    @ExceptionHandler(HttpMessageNotReadableException.class)
    ProblemDetail invalidBody() {
        return badRequest("INVALID_BODY", "Confira o JSON, o tipo de evento e a data com fuso horário.");
    }

    @ExceptionHandler(MethodArgumentTypeMismatchException.class)
    ProblemDetail policy() {
        return badRequest("INVALID_POLICY", "Use STANDARD ou STRICT.");
    }

    private ProblemDetail badRequest(String code, String message) {
        var problem = ProblemDetail.forStatusAndDetail(HttpStatus.BAD_REQUEST, message);
        problem.setProperty("code", code);
        return problem;
    }
}
