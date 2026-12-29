package io.skycloak.keycloak.idpdiscovery;

import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Consumer;
import java.util.stream.Stream;

import org.junit.platform.engine.TestExecutionResult;
import org.junit.platform.engine.support.descriptor.ClassSource;
import org.junit.platform.engine.support.descriptor.MethodSource;
import org.junit.platform.launcher.TestExecutionListener;
import org.junit.platform.launcher.TestIdentifier;
import org.junit.platform.launcher.TestPlan;

/**
 * Print individual results alongside the Surefire and Failsafe class summaries. A launcher listener,
 * not a Jupiter {@code TestWatcher}: a watcher hears nothing about the tests of a class whose setup
 * failed.
 */
public final class TestResultLogger implements TestExecutionListener {

    private final Consumer<String> output;
    /** Unique ids of everything that started, was skipped or was already named as not run. */
    private final Set<String> accountedFor = ConcurrentHashMap.newKeySet();
    private TestPlan testPlan;

    public TestResultLogger() {
        this(System.out::println);
    }

    TestResultLogger(Consumer<String> output) {
        this.output = output;
    }

    @Override
    public void testPlanExecutionStarted(TestPlan plan) {
        testPlan = plan;
    }

    @Override
    public void executionStarted(TestIdentifier identifier) {
        accountedFor.add(identifier.getUniqueId());
    }

    @Override
    public void executionSkipped(TestIdentifier identifier, String reason) {
        accountedFor.add(identifier.getUniqueId());
        if (isMethod(identifier)) {
            log("SKIP", identifier);
        } else {
            // A disabled class reports only itself, so name each of its test methods here.
            testMethodsUnder(identifier)
                    .filter(method -> accountedFor.add(method.getUniqueId()))
                    .forEach(method -> log("SKIP", method));
        }
    }

    @Override
    public void executionFinished(TestIdentifier identifier, TestExecutionResult result) {
        boolean successful = result.getStatus() == TestExecutionResult.Status.SUCCESSFUL;
        if (isMethod(identifier)) {
            // A parameterized or repeated method is a container of its runs: it needs a line of its
            // own only when it failed as a whole.
            if (identifier.isTest() || !successful) {
                log(label(result), identifier);
            }
        } else if (!successful && identifier.getSource().orElse(null) instanceof ClassSource source) {
            output.accept(label(result) + " " + source.getJavaClass().getSimpleName());
            testMethodsUnder(identifier)
                    .filter(method -> accountedFor.add(method.getUniqueId()))
                    .forEach(method -> log("NOT RUN", method));
        }
    }

    /** The test methods of a class and its nested classes, without the single runs of any of them. */
    private Stream<TestIdentifier> testMethodsUnder(TestIdentifier container) {
        return testPlan.getDescendants(container).stream()
                .filter(descendant -> isMethod(descendant) && !isRunOfAMethod(descendant));
    }

    private static boolean isMethod(TestIdentifier identifier) {
        return identifier.getSource().orElse(null) instanceof MethodSource;
    }

    /** Whether this is one run of a parameterized or repeated method. */
    private boolean isRunOfAMethod(TestIdentifier identifier) {
        return testPlan.getParent(identifier).filter(TestResultLogger::isMethod).isPresent();
    }

    private static String label(TestExecutionResult result) {
        return switch (result.getStatus()) {
            case SUCCESSFUL -> "PASS";
            case FAILED -> "FAIL";
            case ABORTED -> "ABORTED";
        };
    }

    private void log(String label, TestIdentifier identifier) {
        MethodSource source = (MethodSource) identifier.getSource().orElseThrow();
        String run = isRunOfAMethod(identifier) ? " " + identifier.getDisplayName() : "";
        output.accept(label + " " + source.getJavaClass().getSimpleName() + "." + source.getMethodName() + run);
    }
}
