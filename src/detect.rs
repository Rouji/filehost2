//! Statistical abuse detection (companion to docs/abuse-statistics-draft.md).
//!
//! Each detector is one idempotent `INSERT ... SELECT ... ON DUPLICATE KEY
//! UPDATE` that tags the IPs a statistic flagged with its detection name in
//! `ip_detections`; re-running a detector only bumps `last_detected`. Run with
//! `filehost2 detect`, cron it next to `blacklist sync`.
//!
//! Tags are advisory data for admin review, not enforcement — nothing reads
//! them to gate requests yet.
//!
//! Windows are rolling (24h/7d from "now"), not calendar days: simpler than the
//! doc's DATE-bucket queries and a campaign gets tagged within hours instead of
//! at midnight. Thresholds are the doc's "watch" levels; `miss_enumeration` is
//! the one in-process detector, written by the download handler when the
//! MissTracker marks an IP suspect.

use std::collections::HashMap;
use std::future::Future;
use std::net::IpAddr;

use anyhow::{Result, bail};

use crate::db;
use crate::db_pool::{self, DbPool};
use crate::ip;
use crate::settings::Settings;

const GIB: i64 = 1024 * 1024 * 1024;

// ingress thresholds, per the draft doc's watch levels
const UNIFORMITY_MIN_FILES: i64 = 20;
const UNIFORMITY_MIN_RATIO: i64 = 5;
const UA_ROTATION_MIN_UAS: i64 = 20;
const PREFIX_FARM_MIN_IPS: i64 = 5;
const PREFIX_FARM_MIN_FILES: i64 = 100;
const PREFIX_FARM_MIN_BYTES: i64 = 5 * GIB;
const DEDUP_MIN_FILES: i64 = 50;
const DEDUP_MIN_UNIQ: f64 = 0.98;
const REUPLOAD_MIN: i64 = 5;

// egress thresholds
const EGRESS_IP_MIN_BYTES: i64 = 10 * GIB;
const EGRESS_FILE_MIN_BYTES: i64 = 5 * GIB;
const HIT_COUNT_MIN: i64 = 1000;
const SELF_DOWNLOAD_MIN_HITS: i64 = 100;
const SELF_DOWNLOAD_MIN_RATIO: f64 = 0.8;
const UA_UNIQ_MIN_HITS: i64 = 50;
const UA_UNIQ_MIN: f64 = 0.95;
const CHALLENGE_DENIAL_MIN_HITS: i64 = 100;
const CHALLENGE_DENIAL_MIN_SHARE: f64 = 0.2;

/// Forged-browser UA regex: a Mozilla token plus at most an AppleWebKit
/// version, nothing else. Real browsers always continue past this with their
/// engine/browser tokens, so a match is something that only *looks* like a
/// browser prefix — a truncated UA from tooling, or a `compatible;` crawler
/// (both worth a look on a file host). Measured zero false positives against
/// real browser traffic over the 2-month analysis window.
const FORGED_UA_REGEX: &str = r#"^Mozilla/5\.0 \([^)]*\)( AppleWebKit/([0-9.]+))?$"#;

pub(crate) async fn detect_all(db: &DbPool, settings: &Settings) -> Result<()> {
    let mut failed: Vec<&'static str> = Vec::new();

    // needs the live per-day quota cap; no cap configured means no cap to surf
    if let Some(cap) = settings.max_uploads_per_day {
        run(&mut failed, "cap_proximity", cap_proximity(db, cap as i64)).await;
    }
    run(&mut failed, "size_uniformity", size_uniformity(db)).await;
    run(&mut failed, "ua_rotation", ua_rotation(db)).await;
    run(&mut failed, "forged_ua", forged_ua(db)).await;
    run(&mut failed, "prefix_farm", prefix_farm(db)).await;
    run(&mut failed, "dedup_defeated", dedup_defeated(db)).await;
    run(
        &mut failed,
        "deleted_hash_reupload",
        deleted_hash_reupload(db),
    )
    .await;
    run(&mut failed, "egress_volume", egress_volume(db)).await;
    run(&mut failed, "egress_hot_file", egress_hot_file(db)).await;
    run(&mut failed, "hit_count", hit_count(db)).await;
    run(&mut failed, "self_download", self_download(db)).await;
    run(&mut failed, "ua_uniqueness", ua_uniqueness(db)).await;
    run(&mut failed, "challenge_denial", challenge_denial(db)).await;

    if failed.is_empty() {
        Ok(())
    } else {
        bail!("detectors failed: {}", failed.join(", "))
    }
}

async fn run(
    failed: &mut Vec<&'static str>,
    name: &'static str,
    fut: impl Future<Output = Result<u64, sqlx::Error>>,
) {
    match fut.await {
        Ok(n) => log::info!("detect: {name}: {n} tag(s) touched"),
        Err(e) => {
            log::error!("detect: {name} failed: {e}");
            failed.push(name);
        }
    }
}

pub(crate) async fn cap_proximity(
    db: &DbPool,
    max_uploads_per_day: i64,
) -> Result<u64, sqlx::Error> {
    let mut conn = db_pool::conn(db).await?;
    // ceil(0.9 * cap): finishing at least this many uploads in a day means the
    // IP is riding the cap and will resume at UTC midnight
    let threshold = (0.9 * max_uploads_per_day as f64).ceil() as i64;
    Ok(sqlx::query!(
        r#"INSERT INTO ip_detections (ip, detection)
           SELECT uploader_ip, 'cap_proximity'
           FROM uploads
           WHERE upload_timestamp > NOW() - INTERVAL 24 HOUR
           GROUP BY uploader_ip
           HAVING COUNT(*) >= ?
           ON DUPLICATE KEY UPDATE last_detected = CURRENT_TIMESTAMP(3)"#,
        threshold
    )
    .execute(&mut *conn)
    .await?
    .rows_affected())
}

pub(crate) async fn size_uniformity(db: &DbPool) -> Result<u64, sqlx::Error> {
    let mut conn = db_pool::conn(db).await?;
    // files / distinct sizes >= 5 with >= 20 files: KV stores and template
    // relays re-upload unique hashes but collapse to a handful of sizes
    Ok(sqlx::query!(
        r#"INSERT INTO ip_detections (ip, detection)
           SELECT uploader_ip, 'size_uniformity'
           FROM uploads
           WHERE upload_timestamp > NOW() - INTERVAL 24 HOUR
           GROUP BY uploader_ip
           HAVING COUNT(*) >= ? AND COUNT(*) >= ? * COUNT(DISTINCT file_size)
           ON DUPLICATE KEY UPDATE last_detected = CURRENT_TIMESTAMP(3)"#,
        UNIFORMITY_MIN_FILES,
        UNIFORMITY_MIN_RATIO
    )
    .execute(&mut *conn)
    .await?
    .rows_affected())
}

pub(crate) async fn ua_rotation(db: &DbPool) -> Result<u64, sqlx::Error> {
    let mut conn = db_pool::conn(db).await?;
    // >= 20 distinct user agents from one IP in a day: rotation to defeat
    // UA bans
    Ok(sqlx::query!(
        r#"INSERT INTO ip_detections (ip, detection)
           SELECT uploader_ip, 'ua_rotation'
           FROM uploads
           WHERE upload_timestamp > NOW() - INTERVAL 24 HOUR
           GROUP BY uploader_ip
           HAVING COUNT(DISTINCT BINARY user_agent) >= ?
           ON DUPLICATE KEY UPDATE last_detected = CURRENT_TIMESTAMP(3)"#,
        UA_ROTATION_MIN_UAS
    )
    .execute(&mut *conn)
    .await?
    .rows_affected())
}

pub(crate) async fn forged_ua(db: &DbPool) -> Result<u64, sqlx::Error> {
    let mut conn = db_pool::conn(db).await?;
    // any forged browser UA in the last day (see FORGED_UA_REGEX)
    Ok(sqlx::query!(
        r#"INSERT INTO ip_detections (ip, detection)
           SELECT uploader_ip, 'forged_ua'
           FROM uploads
           WHERE upload_timestamp > NOW() - INTERVAL 24 HOUR
           AND user_agent REGEXP ?
           GROUP BY uploader_ip
           ON DUPLICATE KEY UPDATE last_detected = CURRENT_TIMESTAMP(3)"#,
        FORGED_UA_REGEX
    )
    .execute(&mut *conn)
    .await?
    .rows_affected())
}

/// Tag every IP of a /24 whose combined ingress looks like a farming pool.
/// Done in Rust because tagging the whole prefix means grouping the per-IP
/// volumes under a prefix key; the raw-v6 /64 split is deliberately not
/// implemented yet
pub(crate) async fn prefix_farm(db: &DbPool) -> Result<u64, sqlx::Error> {
    let mut conn = db_pool::conn(db).await?;
    let rows = sqlx::query!(
        r#"SELECT uploader_ip AS "ip!: Vec<u8>",
                  CAST(COUNT(*) AS SIGNED) AS "files!: i64",
                  CAST(COALESCE(SUM(file_size), 0) AS SIGNED) AS "bytes!: i64"
           FROM uploads
           WHERE upload_timestamp > NOW() - INTERVAL 24 HOUR
           GROUP BY uploader_ip"#
    )
    .fetch_all(&mut *conn)
    .await?;

    // per-/24 accumulator: tagged IPs, total files, total bytes
    let mut prefixes: HashMap<u32, (Vec<IpAddr>, i64, i64)> = HashMap::new();
    for row in rows {
        let Some(addr) = ip::from_db_bytes(&row.ip) else {
            continue;
        };
        let IpAddr::V4(v4) = addr else {
            continue;
        };
        let entry = prefixes.entry(u32::from(v4) & 0xffff_ff00).or_default();
        entry.0.push(addr);
        entry.1 += row.files;
        entry.2 += row.bytes;
    }

    let mut tagged = 0u64;
    for (ips, files, bytes) in prefixes.into_values() {
        if ips.len() as i64 >= PREFIX_FARM_MIN_IPS
            && (files >= PREFIX_FARM_MIN_FILES || bytes >= PREFIX_FARM_MIN_BYTES)
        {
            db::mark_ip_detections(db, ips.iter().copied(), "prefix_farm").await?;
            tagged += ips.len() as u64;
        }
    }
    Ok(tagged)
}

pub(crate) async fn dedup_defeated(db: &DbPool) -> Result<u64, sqlx::Error> {
    let mut conn = db_pool::conn(db).await?;
    // distinct-hash ratio > 0.98 at >= 50 files: dedup never fires, the IP is
    // paying nothing to use us as its KV store
    Ok(sqlx::query!(
        r#"INSERT INTO ip_detections (ip, detection)
           SELECT uploader_ip, 'dedup_defeated'
           FROM uploads
           WHERE upload_timestamp > NOW() - INTERVAL 24 HOUR
           GROUP BY uploader_ip
           HAVING COUNT(*) >= ? AND COUNT(DISTINCT hash) >= ? * COUNT(*)
           ON DUPLICATE KEY UPDATE last_detected = CURRENT_TIMESTAMP(3)"#,
        DEDUP_MIN_FILES,
        DEDUP_MIN_UNIQ
    )
    .execute(&mut *conn)
    .await?
    .rows_affected())
}

pub(crate) async fn deleted_hash_reupload(db: &DbPool) -> Result<u64, sqlx::Error> {
    let mut conn = db_pool::conn(db).await?;
    // >= 5 uploads in the last week whose hash was deleted or expired before:
    // content that keeps coming back after removal
    Ok(sqlx::query!(
        r#"INSERT INTO ip_detections (ip, detection)
           SELECT u.uploader_ip, 'deleted_hash_reupload'
           FROM uploads u
           JOIN deleted_uploads d ON d.hash = u.hash
           WHERE u.upload_timestamp > NOW() - INTERVAL 7 DAY
           GROUP BY u.uploader_ip
           HAVING COUNT(*) >= ?
           ON DUPLICATE KEY UPDATE last_detected = CURRENT_TIMESTAMP(3)"#,
        REUPLOAD_MIN
    )
    .execute(&mut *conn)
    .await?
    .rows_affected())
}

pub(crate) async fn egress_volume(db: &DbPool) -> Result<u64, sqlx::Error> {
    let mut conn = db_pool::conn(db).await?;
    // > 10 GiB served to one IP in a day: the single-IP flood's first-day
    // signature (the analysis baseline saw 41.9 TB to one IP)
    Ok(sqlx::query!(
        r#"INSERT INTO ip_detections (ip, detection)
           SELECT ip, 'egress_volume'
           FROM accesses
           WHERE timestamp > NOW() - INTERVAL 24 HOUR AND ip IS NOT NULL
           GROUP BY ip
           HAVING COALESCE(SUM(bytes), 0) >= ?
           ON DUPLICATE KEY UPDATE last_detected = CURRENT_TIMESTAMP(3)"#,
        EGRESS_IP_MIN_BYTES
    )
    .execute(&mut *conn)
    .await?
    .rows_affected())
}

pub(crate) async fn egress_hot_file(db: &DbPool) -> Result<u64, sqlx::Error> {
    let mut conn = db_pool::conn(db).await?;
    // any file that served > 5 GiB in a day (the analysis baseline saw 8.4
    // TB/day on one slug): tag every IP that downloaded it (deduped by the
    // primary key on re-runs)
    Ok(sqlx::query!(
        r#"INSERT INTO ip_detections (ip, detection)
           SELECT DISTINCT a.ip, 'egress_hot_file'
           FROM accesses a
           JOIN (
               SELECT upload_id
               FROM accesses
               WHERE timestamp > NOW() - INTERVAL 24 HOUR
               GROUP BY upload_id
               HAVING COALESCE(SUM(bytes), 0) >= ?
           ) hot ON hot.upload_id = a.upload_id
           WHERE a.timestamp > NOW() - INTERVAL 24 HOUR AND a.ip IS NOT NULL
           ON DUPLICATE KEY UPDATE last_detected = CURRENT_TIMESTAMP(3)"#,
        EGRESS_FILE_MIN_BYTES
    )
    .execute(&mut *conn)
    .await?
    .rows_affected())
}

pub(crate) async fn hit_count(db: &DbPool) -> Result<u64, sqlx::Error> {
    let mut conn = db_pool::conn(db).await?;
    // > 1000 hits per IP in a day: the analysis baseline p99 was 72 hits per
    // 2 months, so 1000/day is ~4 sigma
    Ok(sqlx::query!(
        r#"INSERT INTO ip_detections (ip, detection)
           SELECT ip, 'hit_count'
           FROM accesses
           WHERE timestamp > NOW() - INTERVAL 24 HOUR AND ip IS NOT NULL
           GROUP BY ip
           HAVING COUNT(*) > ?
           ON DUPLICATE KEY UPDATE last_detected = CURRENT_TIMESTAMP(3)"#,
        HIT_COUNT_MIN
    )
    .execute(&mut *conn)
    .await?
    .rows_affected())
}

pub(crate) async fn self_download(db: &DbPool) -> Result<u64, sqlx::Error> {
    let mut conn = db_pool::conn(db).await?;
    // >= 100 hits in a week, >= 80% of them downloads of files the same IP
    // uploaded: using the filehost as an application backend. `ip` and
    // `uploader_ip` share the ::ffff:-mapped byte convention, so binary
    // equality is the self-download test.
    Ok(sqlx::query!(
        r#"INSERT INTO ip_detections (ip, detection)
           SELECT a.ip, 'self_download'
           FROM accesses a
           JOIN uploads u ON u.id = a.upload_id
           WHERE a.timestamp > NOW() - INTERVAL 7 DAY AND a.ip IS NOT NULL
           GROUP BY a.ip
           HAVING COUNT(*) >= ? AND SUM(a.ip = u.uploader_ip) >= ? * COUNT(*)
           ON DUPLICATE KEY UPDATE last_detected = CURRENT_TIMESTAMP(3)"#,
        SELF_DOWNLOAD_MIN_HITS,
        SELF_DOWNLOAD_MIN_RATIO
    )
    .execute(&mut *conn)
    .await?
    .rows_affected())
}

pub(crate) async fn ua_uniqueness(db: &DbPool) -> Result<u64, sqlx::Error> {
    let mut conn = db_pool::conn(db).await?;
    // >= 50 hits, >= 95% distinct user agents: the analysis C2 collector scored
    // 1076 hits / 1076 UAs; no legitimate client measured above it.
    // DISTINCT over BINARY-cast UAs: the raw VARCHAR(512) + uca1400 collation
    // made COUNT(DISTINCT) build enormous temp tables (2.6s vs 158s on the
    // production dump); byte comparison is equivalent for a distinct-count.
    Ok(sqlx::query!(
        r#"INSERT INTO ip_detections (ip, detection)
           SELECT ip, 'ua_uniqueness'
           FROM accesses
           WHERE timestamp > NOW() - INTERVAL 24 HOUR AND ip IS NOT NULL
           GROUP BY ip
           HAVING COUNT(*) >= ? AND COUNT(DISTINCT BINARY user_agent) >= ? * COUNT(*)
           ON DUPLICATE KEY UPDATE last_detected = CURRENT_TIMESTAMP(3)"#,
        UA_UNIQ_MIN_HITS,
        UA_UNIQ_MIN
    )
    .execute(&mut *conn)
    .await?
    .rows_affected())
}

pub(crate) async fn challenge_denial(db: &DbPool) -> Result<u64, sqlx::Error> {
    let mut conn = db_pool::conn(db).await?;
    // >= 100 hits in a day with > 20% 403s: a client that keeps hitting 403
    // challenge rejections is automated — bots don't solve challenges
    Ok(sqlx::query!(
        r#"INSERT INTO ip_detections (ip, detection)
           SELECT ip, 'challenge_denial'
           FROM accesses
           WHERE timestamp > NOW() - INTERVAL 24 HOUR AND ip IS NOT NULL
           GROUP BY ip
           HAVING COUNT(*) >= ? AND SUM(status = 403) >= ? * COUNT(*)
           ON DUPLICATE KEY UPDATE last_detected = CURRENT_TIMESTAMP(3)"#,
        CHALLENGE_DENIAL_MIN_HITS,
        CHALLENGE_DENIAL_MIN_SHARE
    )
    .execute(&mut *conn)
    .await?
    .rows_affected())
}
