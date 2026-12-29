package io.skycloak.keycloak.idpdiscovery;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.fail;
import static org.junit.jupiter.api.Assumptions.assumeTrue;
import static org.junit.platform.engine.discovery.DiscoverySelectors.selectClass;

import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.RepeatedTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestMethodOrder;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.junit.platform.launcher.core.LauncherConfig;
import org.junit.platform.launcher.core.LauncherDiscoveryRequestBuilder;
import org.junit.platform.launcher.core.LauncherFactory;

/**
 * Runs the sample classes below through a launcher of its own and reads what the logger prints. The
 * samples are static nested classes, which neither Surefire nor Jupiter picks up on its own, so
 * their failures never reach the build.
 */
class TestResultLoggerTest {

    @Test
    void namesEachMethodAndItsResult() {
        assertEquals(List.of(
                "ABORTED EachResult.aborts",
                "FAIL EachResult.fails",
                "PASS EachResult.passes",
                "SKIP EachResult.skips"), linesFor(EachResult.class));
    }

    @Test
    void aFailedClassSetupNamesTheClassAndEveryTestThatDidNotRun() {
        assertEquals(List.of(
                "FAIL SetupFails",
                "NOT RUN SetupFails.first",
                "NOT RUN SetupFails.parameterized",
                "NOT RUN SetupFails.second",
                "NOT RUN Inner.nested"), linesFor(SetupFails.class));
    }

    @Test
    void anAbortedClassSetupNamesTheClassAndEveryTestThatDidNotRun() {
        assertEquals(List.of(
                "ABORTED SetupAborts",
                "NOT RUN SetupAborts.first"), linesFor(SetupAborts.class));
    }

    @Test
    void aFailedClassTeardownKeepsTheResultsOfTheTestsThatRan() {
        assertEquals(List.of(
                "PASS TeardownFails.first",
                "SKIP TeardownFails.second",
                "FAIL TeardownFails"), linesFor(TeardownFails.class));
    }

    @Test
    void eachRunOfAParameterizedOrRepeatedTestHasItsDisplayName() {
        assertEquals(List.of(
                "PASS SeveralRuns.parameterized [1] a",
                "PASS SeveralRuns.parameterized [2] b",
                "PASS SeveralRuns.repeated repetition 1 of 2",
                "PASS SeveralRuns.repeated repetition 2 of 2"), linesFor(SeveralRuns.class));
    }

    @Test
    void namesEveryTestOfADisabledClass() {
        assertEquals(List.of(
                "SKIP DisabledClass.first",
                "SKIP DisabledClass.second"), linesFor(DisabledClass.class));
    }

    private static List<String> linesFor(Class<?> sample) {
        List<String> lines = new ArrayList<>();
        // Without auto-registration the logger of this build does not also print the samples.
        LauncherFactory.create(LauncherConfig.builder().enableTestExecutionListenerAutoRegistration(false).build())
                .execute(LauncherDiscoveryRequestBuilder.request().selectors(selectClass(sample)).build(),
                        new TestResultLogger(lines::add));
        return lines;
    }

    @TestMethodOrder(MethodOrderer.MethodName.class)
    static class EachResult {

        @Test
        void aborts() {
            assumeTrue(false);
        }

        @Test
        void fails() {
            fail();
        }

        @Test
        void passes() {
        }

        @Test
        @Disabled
        void skips() {
        }
    }

    @TestMethodOrder(MethodOrderer.MethodName.class)
    static class SetupFails {

        @BeforeAll
        static void setUp() {
            throw new IllegalStateException("setup");
        }

        @Test
        void first() {
        }

        @ParameterizedTest
        @ValueSource(strings = {"a", "b"})
        void parameterized(String value) {
        }

        @Test
        void second() {
        }

        @Nested
        class Inner {

            @Test
            void nested() {
            }
        }
    }

    static class SetupAborts {

        @BeforeAll
        static void setUp() {
            assumeTrue(false);
        }

        @Test
        void first() {
        }
    }

    @TestMethodOrder(MethodOrderer.MethodName.class)
    static class TeardownFails {

        @AfterAll
        static void tearDown() {
            throw new IllegalStateException("teardown");
        }

        @Test
        void first() {
        }

        @Test
        @Disabled
        void second() {
        }
    }

    @TestMethodOrder(MethodOrderer.MethodName.class)
    static class SeveralRuns {

        @ParameterizedTest
        @ValueSource(strings = {"a", "b"})
        void parameterized(String value) {
        }

        @RepeatedTest(2)
        void repeated() {
        }
    }

    @Disabled
    @TestMethodOrder(MethodOrderer.MethodName.class)
    static class DisabledClass {

        @Test
        void first() {
        }

        @Test
        void second() {
        }
    }
}
