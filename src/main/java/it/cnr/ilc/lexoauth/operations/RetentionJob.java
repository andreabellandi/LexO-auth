package it.cnr.ilc.lexoauth.operations;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

@Component
public class RetentionJob {
    private static final Logger LOG=LoggerFactory.getLogger(RetentionJob.class);
    private final RetentionService retention;
    public RetentionJob(RetentionService retention) { this.retention=retention; }

    @Scheduled(fixedDelayString="${lexo.retention.interval-ms:60000}",
            initialDelayString="${lexo.retention.interval-ms:60000}")
    public void run() {
        // clean() returns only after its transactional proxy has committed. No IDs,
        // principal/IP pseudonyms or event payloads are emitted to operational logs.
        var counts=retention.clean();
        if(counts.values().stream().anyMatch(count->count>0)) LOG.info("Retention committed: {}",counts);
    }
}
