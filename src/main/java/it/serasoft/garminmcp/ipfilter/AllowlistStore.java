package it.serasoft.garminmcp.ipfilter;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.LocalDate;
import java.time.ZoneId;
import java.util.Arrays;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;

/** The allowlist in force: the last valid content of the file. */
class AllowlistStore {

    private static final Logger log = LoggerFactory.getLogger(AllowlistStore.class);

    /** Expiry dates are calendar dates of the owner, whatever the zone of the host. */
    private static final ZoneId ZONE = ZoneId.of("Europe/Rome");

    private final Path file;

    private final Clock clock;

    private volatile Allowlist current;

    private byte[] applied;

    private String failure;

    AllowlistStore(Path file, Clock clock) {
        this.file = file;
        this.clock = clock;
        this.applied = read();
        this.current = Allowlist.parse(applied);
    }

    boolean permits(InetAddress address) {
        return current.permits(address, LocalDate.ofInstant(clock.instant(), ZONE));
    }

    /** Polls the content, not the timestamp, so a file renamed over the old one is seen too. */
    @Scheduled(fixedDelayString = "5s")
    synchronized void reload() {
        try {
            byte[] content = read();
            if (!Arrays.equals(content, applied)) {
                current = Allowlist.parse(content);
                applied = content;
                log.info("Allowlist reloaded from {}", file);
            }
            failure = null;
        } catch (RuntimeException e) {
            // Once per distinct failure, not at every poll
            if (!e.toString().equals(failure)) {
                failure = e.toString();
                log.error("Allowlist not reloaded, the last valid rules stay in force: {}", failure);
            }
        }
    }

    private byte[] read() {
        try {
            return Files.readAllBytes(file);
        } catch (IOException e) {
            throw new UncheckedIOException("Cannot read the allowlist " + file, e);
        }
    }
}
