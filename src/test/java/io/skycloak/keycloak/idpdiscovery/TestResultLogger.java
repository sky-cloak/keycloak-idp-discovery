package io.skycloak.keycloak.idpdiscovery;

import java.util.Optional;
import java.util.function.Consumer;

import org.junit.jupiter.api.extension.ExtensionContext;
import org.junit.jupiter.api.extension.TestWatcher;

/** Print individual results alongside the Surefire and Failsafe class summaries. */
public final class TestResultLogger implements TestWatcher {

    private final Consumer<String> output;

    public TestResultLogger() {
        this(System.out::println);
    }

    TestResultLogger(Consumer<String> output) {
        this.output = output;
    }

    @Override
    public void testSuccessful(ExtensionContext context) {
        log(context, "PASS");
    }

    @Override
    public void testFailed(ExtensionContext context, Throwable cause) {
        log(context, "FAIL");
    }

    @Override
    public void testAborted(ExtensionContext context, Throwable cause) {
        log(context, "ABORTED");
    }

    @Override
    public void testDisabled(ExtensionContext context, Optional<String> reason) {
        log(context, "SKIP");
    }

    private void log(ExtensionContext context, String result) {
        output.accept(result + " " + context.getRequiredTestClass().getSimpleName()
                + "." + context.getRequiredTestMethod().getName());
    }
}
