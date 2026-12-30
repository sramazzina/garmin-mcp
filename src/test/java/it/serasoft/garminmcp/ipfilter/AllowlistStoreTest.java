package it.serasoft.garminmcp.ipfilter;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.net.InetAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.slf4j.LoggerFactory;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;

class AllowlistStoreTest {

    private static final String FIRST = rules("203.0.113.10/32");

    private static final String SECOND = rules("198.51.100.7/32");

    @TempDir
    Path dir;

    private final MutableClock clock = new MutableClock();

    private final Logger logger = (Logger) LoggerFactory.getLogger(AllowlistStore.class);

    private final ListAppender<ILoggingEvent> logged = new ListAppender<>();

    @BeforeEach
    void captureLog() {
        logged.start();
        logger.addAppender(logged);
        // The errors are expected: keep them out of the build output
        logger.setAdditive(false);
    }

    @AfterEach
    void releaseLog() {
        logger.detachAppender(logged);
        logger.setAdditive(true);
    }

    @Test
    void refusesToStartWithoutAFile() {
        assertThatThrownBy(() -> new AllowlistStore(dir.resolve("absent.yml"), clock))
                .hasMessageContaining("absent.yml");
    }

    @Test
    void refusesToStartWithAnInvalidFile() throws IOException {
        Path file = write("rules:\n  - cidr: 0.0.0.0/0\n    label: everyone\n");

        assertThatThrownBy(() -> new AllowlistStore(file, clock)).hasMessageContaining("Invalid allowlist");
    }

    @Test
    void appliesAValidChangeOnReload() throws IOException {
        Path file = write(FIRST);
        var store = new AllowlistStore(file, clock);

        write(SECOND);
        store.reload();

        assertThat(store.permits(ip("198.51.100.7"))).isTrue();
        assertThat(store.permits(ip("203.0.113.10"))).isFalse();
    }

    @Test
    void appliesAFileRenamedOverTheOldOne() throws IOException {
        Path file = write(FIRST);
        var store = new AllowlistStore(file, clock);

        Path next = Files.writeString(dir.resolve("next.yml"), SECOND);
        Files.move(next, file, StandardCopyOption.ATOMIC_MOVE);
        store.reload();

        assertThat(store.permits(ip("198.51.100.7"))).isTrue();
        assertThat(store.permits(ip("203.0.113.10"))).isFalse();
    }

    @Test
    void keepsTheLastValidRulesAndLogsEachFailureOnce() throws IOException {
        Path file = write(FIRST);
        var store = new AllowlistStore(file, clock);

        write("rules:\n  - cidr: 198.51.");
        store.reload();
        store.reload();
        assertThat(store.permits(ip("203.0.113.10"))).isTrue();
        assertThat(errors()).isEqualTo(1);

        Files.delete(file);
        store.reload();
        store.reload();
        assertThat(store.permits(ip("203.0.113.10"))).isTrue();
        assertThat(errors()).isEqualTo(2);

        write(SECOND);
        store.reload();
        assertThat(store.permits(ip("198.51.100.7"))).isTrue();
        assertThat(store.permits(ip("203.0.113.10"))).isFalse();
        assertThat(errors()).isEqualTo(2);
    }

    @Test
    void logsAFailureAgainAfterARecovery() throws IOException {
        Path file = write(FIRST);
        var store = new AllowlistStore(file, clock);

        Files.delete(file);
        store.reload();
        write(FIRST);
        store.reload();
        Files.delete(file);
        store.reload();

        assertThat(errors()).isEqualTo(2);
    }

    @Test
    void anEmptyRuleListDeniesEverything() throws IOException {
        var store = new AllowlistStore(write(FIRST), clock);

        write("rules: []\n");
        store.reload();

        assertThat(store.permits(ip("203.0.113.10"))).isFalse();
    }

    @Test
    void anExpiryDateLastsUntilMidnightInRome() throws IOException {
        var store = new AllowlistStore(write(FIRST + "    expires: 2027-01-31\n"), clock);

        clock.now = Instant.parse("2027-01-31T22:59:59Z");
        assertThat(store.permits(ip("203.0.113.10"))).isTrue();

        clock.now = Instant.parse("2027-01-31T23:00:00Z");
        assertThat(store.permits(ip("203.0.113.10"))).isFalse();
    }

    private Path write(String yaml) throws IOException {
        return Files.writeString(dir.resolve("ip-allowlist.yml"), yaml);
    }

    private long errors() {
        return logged.list.stream().filter(event -> event.getLevel() == Level.ERROR).count();
    }

    private static String rules(String cidr) {
        return "rules:\n  - cidr: " + cidr + "\n    label: test\n";
    }

    private static InetAddress ip(String literal) {
        return IpLiterals.parse(literal);
    }

    /** In UTC on purpose: the store must apply Europe/Rome itself. */
    private static final class MutableClock extends Clock {

        private Instant now = Instant.parse("2027-01-01T00:00:00Z");

        @Override
        public Instant instant() {
            return now;
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            throw new UnsupportedOperationException();
        }
    }
}
