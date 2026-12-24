package io.skycloak.keycloak.idpdiscovery;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtensionContext;

class TestResultLoggerTest {

    @Test
    void namesEachMethodAndItsResult() throws NoSuchMethodException {
        ExtensionContext context = mock(ExtensionContext.class);
        doReturn(getClass()).when(context).getRequiredTestClass();
        doReturn(getClass().getDeclaredMethod("namesEachMethodAndItsResult")).when(context).getRequiredTestMethod();
        List<String> lines = new ArrayList<>();
        TestResultLogger logger = new TestResultLogger(lines::add);

        logger.testSuccessful(context);
        logger.testFailed(context, new AssertionError());
        logger.testAborted(context, new RuntimeException());
        logger.testDisabled(context, Optional.empty());

        assertEquals(List.of(
                "PASS TestResultLoggerTest.namesEachMethodAndItsResult",
                "FAIL TestResultLoggerTest.namesEachMethodAndItsResult",
                "ABORTED TestResultLoggerTest.namesEachMethodAndItsResult",
                "SKIP TestResultLoggerTest.namesEachMethodAndItsResult"), lines);
    }
}
