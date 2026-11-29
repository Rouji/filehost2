-- Time-leading index for the accesses table.
--
-- The abuse detectors (src/detect.rs) filter accesses by time window
-- (timestamp > NOW() - INTERVAL 24/7 DAY). The existing indexes lead with
-- ip/upload_id, so a time filter could not seek: every detector walkied the
-- whole ~7M-row index regardless of window size. With a timestamp-leading
-- index the scan reads only the window's rows (~161k of 6.97M on the
-- production dump).
ALTER TABLE accesses ADD INDEX idx_accesses_ts (timestamp);
