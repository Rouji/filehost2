-- Tags for statistical abuse detections (docs/abuse-statistics-draft.md S1–S20).
-- One row per (IP, detection): whichever code path computes a statistic tags the
-- offending IPs here. Writes are idempotent — re-detecting the same pair only
-- bumps `last_detected` (ON DUPLICATE KEY UPDATE), so a nightly re-run and
-- repeated in-process detection are both safe.
-- IPs use the same VARBINARY(16) convention as uploads.uploader_ip / accesses.ip:
-- IPv4 stored as ::ffff:-mapped, IPv6 raw.
-- Detection names are lowercase statistic ids, e.g. 's3_size_uniformity'.
CREATE TABLE IF NOT EXISTS ip_detections (
    ip             VARBINARY(16) NOT NULL,
    detection      VARCHAR(32)   NOT NULL,
    first_detected DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    last_detected  DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3)
                                ON UPDATE CURRENT_TIMESTAMP(3),
    PRIMARY KEY (ip, detection)
);
