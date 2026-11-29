use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::Duration;

use actix_files::NamedFile;
use actix_multipart::form::{MultipartForm, text::Text};
use actix_web::{
    FromRequest, HttpRequest, HttpResponse, Responder, get,
    http::{
        StatusCode,
        header::{ContentDisposition, ContentType, DispositionParam, DispositionType},
    },
    post, route, web,
};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::app::AppState;
use crate::clamd;
use crate::db;
use crate::db_pool::DbPool;
use crate::guard;
use crate::ip::extract_ip;
use crate::metrics;
use crate::model::BanType;
use crate::rate_limit;
use crate::settings::Settings;
use crate::upload::{HashedTempFile, build_slug, calculate_expiry, uuid_to_path};
use crate::util;

/// Characters that don't need percent-encoding in a URL path segment,
/// on top of what `NON_ALPHANUMERIC` already leaves alone.
const PATH_SEGMENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

fn error_page(status: StatusCode, message: &str) -> HttpResponse {
    let body = format!("{status} {message}");
    HttpResponse::build(status)
        .content_type(ContentType::plaintext())
        .body(body)
}

fn internal_error() -> HttpResponse {
    error_page(StatusCode::INTERNAL_SERVER_ERROR, "Something went wrong.")
}

fn respond_to_check(
    condition: Result<bool, sqlx::Error>,
    ip: std::net::IpAddr,
    check_name: &str,
    build_fail: impl FnOnce() -> HttpResponse,
) -> Result<(), HttpResponse> {
    match condition {
        Ok(true) => {
            log::info!("upload rejected: {check_name} (ip={ip})");
            Err(build_fail())
        }
        Ok(false) => Ok(()),
        Err(e) => {
            log::error!("{check_name} check failed: {e}");
            Err(internal_error())
        }
    }
}

/// Runs a `db::is_*_banned` check and turns it into a response: forbidden if
/// banned, a logged 500 if the check itself failed, otherwise `Ok(())`.
async fn check_not_banned(
    check: impl std::future::Future<Output = Result<bool, sqlx::Error>>,
    ip: std::net::IpAddr,
    check_name: &str,
    forbidden_message: &str,
) -> Result<(), HttpResponse> {
    respond_to_check(check.await, ip, check_name, || {
        error_page(StatusCode::FORBIDDEN, forbidden_message)
    })
}

/// get content_type from the file
/// or guess from file name, if it's octet-stream or not set at all
fn determine_content_type(file: &HashedTempFile, original_name: &str) -> (String, Option<String>) {
    if let Some(ref ct) = file.content_type
        && *ct != mime_guess::mime::APPLICATION_OCTET_STREAM
    {
        return (ct.to_string(), Some(ct.subtype().to_string()));
    }

    let guess = mime_guess::from_path(original_name).first();
    (
        guess
            .as_ref()
            .map(|m| m.to_string())
            .unwrap_or_else(|| mime_guess::mime::APPLICATION_OCTET_STREAM.to_string()),
        guess.map(|m| m.subtype().as_str().to_string()),
    )
}

async fn save_file(tmp: tempfile::NamedTempFile, dest: PathBuf) -> std::io::Result<()> {
    tokio::task::spawn_blocking(move || {
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)?;
        }
        match tmp.persist(&dest) {
            Ok(_) => Ok(()),
            Err(e) => {
                std::fs::copy(e.file.path(), &dest)?;
                Ok(())
            }
        }
    })
    .await
    .map_err(std::io::Error::other)?
}

/// Slug space grows exponentially with `id_len`, so bumping it after a few collisions
/// always converges in practice.
async fn allocate_unique_slug(
    db: &DbPool,
    original_name: &str,
    ct_subtype: Option<&str>,
    settings: &Settings,
    keep_name: bool,
    mut id_len: usize,
) -> Result<String, HttpResponse> {
    const MAX_SLUG_ATTEMPTS: u32 = 3;
    loop {
        for _ in 0..MAX_SLUG_ATTEMPTS {
            let candidate = build_slug(
                original_name,
                ct_subtype,
                id_len,
                settings.auto_file_ext,
                settings.max_ext_len,
                keep_name,
            );
            match db::is_slug_taken(db, &candidate).await {
                Ok(true) => continue,
                Ok(false) => return Ok(candidate),
                Err(e) => {
                    log::error!("failed to check slug availability: {e}");
                    return Err(internal_error());
                }
            }
        }
        id_len += 1;
    }
}

fn reconcile_content_type_for_db(
    detected_content_type: Option<&mime::Mime>,
    content_type_str: String,
) -> String {
    let Some(detected) = detected_content_type else {
        return content_type_str;
    };

    // "text" and "octet-stream" are just fallbacks the sniffer reports when it couldn't
    // identify anything more specific, so they're not meaningful enough to override
    // whatever the client/guessed type already said.
    let sniffer_found_something_specific =
        detected.type_() != "text" && *detected != mime_guess::mime::APPLICATION_OCTET_STREAM;
    if sniffer_found_something_specific {
        return detected.to_string();
    }

    // The other direction: the client/guessed type was a meaningless "octet-stream", but
    // the sniffer at least confirmed the content is text. Normalize to `text/plain`
    // rather than keeping the uninformative fallback.
    let client_type_was_octet_stream = content_type_str == "application/octet-stream";
    if detected.type_() == "text" && client_type_was_octet_stream {
        return "text/plain".to_string();
    }

    content_type_str
}

/// Clones the shared state since the scan outlives `process_file`'s return.
fn spawn_clamd_scan(
    state: web::Data<AppState>,
    uuid: Uuid,
    slug: String,
    hash: [u8; 32],
    save_path: std::path::PathBuf,
) {
    let Some(addr) = state.settings.clamd_addr.clone() else {
        return;
    };
    let semaphore = state.clamd_scan_semaphore.clone();
    let scan_timeout = Duration::from_secs(state.settings.upload_timeout as u64);
    tokio::spawn(async move {
        // bound concurrent scans (DoS vector); wait, never skip
        // timeout so a hung clamd can't hold a permit forever
        let result = {
            let _permit = semaphore.acquire().await;
            tokio::time::timeout(scan_timeout, clamd::scan_file(&addr, &save_path)).await
        };
        match result {
            Err(_) => {
                metrics::REGISTRY.clamd_scans.inc("timeout");
                log::error!("clamd: scan timed out after {scan_timeout:?} for {uuid} ({slug})")
            }
            Ok(Ok(clamd::ScanResult::Clean)) => {
                metrics::REGISTRY.clamd_scans.inc("clean");
                log::info!("clamd: {uuid} ({slug}) clean")
            }
            Ok(Ok(clamd::ScanResult::Infected(name))) => {
                metrics::REGISTRY.clamd_scans.inc("infected");
                log::warn!("clamd: {uuid} ({slug}) infected with {name:?}, deleting");
                let reason = format!("clamd: {name}");
                if let Err(e) =
                    db::insert_banned_hash(&state.db, hash.as_slice(), Some(&reason)).await
                {
                    log::error!("clamd: failed to ban hash for infected file {uuid}: {e}");
                } else {
                    state.ban_cache.invalidate_hashes().await;
                }
                if let Err(e) = db::delete_by_id(&state.db, &state.settings, uuid).await {
                    log::error!("clamd: failed to delete infected file {uuid}: {e}");
                }
            }
            Ok(Err(e)) => {
                metrics::REGISTRY.clamd_scans.inc("error");
                log::error!("clamd: scan failed for {uuid} ({slug}): {e}")
            }
        }
    });
}

fn spawn_nsfw_scan(
    state: web::Data<AppState>,
    uploader_ip: std::net::IpAddr,
    uuid: Uuid,
    slug: String,
    save_path: std::path::PathBuf,
) {
    let Some(model) = state.nsfw_model.clone() else {
        return;
    };
    let nsfw_threshold = state.settings.nsfw_threshold;
    let semaphore = state.nsfw_scan_semaphore.clone();
    tokio::spawn(async move {
        // bound concurrent inferences (CPU-heavy); permit spans spawn_blocking
        // so it caps running jobs, not queued ones
        let result = {
            let _permit = semaphore.acquire().await;
            tokio::task::spawn_blocking(move || model.classify(&save_path)).await
        };
        match result {
            Ok(Ok(c)) => {
                log::info!("nsfw: {uuid} ({slug}) score={:.3}", c.score);
                if let Err(e) = db::update_nsfw_score(&state.db, uuid, c.score).await {
                    log::error!("nsfw: failed to update score for {uuid}: {e}");
                }
                if c.score >= nsfw_threshold {
                    metrics::REGISTRY
                        .nsfw_detections
                        .fetch_add(1, Ordering::Relaxed);
                    state.challenge_cache.mark_ip_suspect(uploader_ip).await;
                }
            }
            Ok(Err(e)) => {
                metrics::REGISTRY
                    .nsfw_errors
                    .fetch_add(1, Ordering::Relaxed);
                log::error!("nsfw: classification failed for {uuid} ({slug}): {e:#}")
            }
            Err(e) => log::error!("nsfw: scan task panicked for {uuid} ({slug}): {e}"),
        }
    });
}

/// Post-accept Qwen3Guard scan. `Unsafe` bans hash + deletes + suspects the
/// IP (clamd-style); `Controversial` only suspects the IP. Fails open.
fn spawn_guard_scan(
    state: web::Data<AppState>,
    uploader_ip: std::net::IpAddr,
    uuid: Uuid,
    slug: String,
    hash: [u8; 32],
    save_path: std::path::PathBuf,
    content_type: String,
) {
    let Some(addr) = state.settings.guard_addr.clone() else {
        return;
    };
    let semaphore = state.guard_scan_semaphore.clone();
    let guard_timeout = Duration::from_secs(state.settings.guard_timeout_seconds);
    let chunk_chars = guard::DEFAULT_CHUNK_CHARS;
    let max_chunks = state.settings.guard_max_chunks;
    let strict = state.settings.guard_strict;
    // scan budget: one request timeout per chunk, plus slack
    let scan_budget = if max_chunks == 0 {
        guard_timeout * 32
    } else {
        guard_timeout * (max_chunks as u32 + 1)
    };
    tokio::spawn(async move {
        let result = {
            let _permit = semaphore.acquire().await;
            tokio::time::timeout(
                scan_budget,
                guard::scan_file(
                    &addr,
                    &save_path,
                    &content_type,
                    chunk_chars,
                    max_chunks,
                    guard_timeout,
                ),
            )
            .await
        };
        match result {
            Err(_) => {
                metrics::REGISTRY
                    .guard_errors
                    .fetch_add(1, Ordering::Relaxed);
                log::error!("guard: scan timed out for {uuid} ({slug})")
            }
            Ok(Ok(None)) => log::debug!("guard: {uuid} ({slug}) nothing extractable"),
            Ok(Ok(Some(verdict))) => {
                let cats = if verdict.categories.is_empty() {
                    String::new()
                } else {
                    format!(" [{}]", verdict.categories.join(", "))
                };
                let effective = if strict && verdict.level == guard::Level::Controversial {
                    guard::Level::Unsafe
                } else {
                    verdict.level
                };
                match effective {
                    guard::Level::Unsafe => {
                        metrics::REGISTRY
                            .guard_detections
                            .fetch_add(1, Ordering::Relaxed);
                        log::warn!("guard: {uuid} ({slug}) UNSAFE{cats}, deleting");
                        let reason = format!("guard: {cats}");
                        if let Err(e) =
                            db::insert_banned_hash(&state.db, hash.as_slice(), Some(&reason)).await
                        {
                            log::error!("guard: failed to ban hash for {uuid}: {e}");
                        } else {
                            state.ban_cache.invalidate_hashes().await;
                        }
                        if let Err(e) = db::delete_by_id(&state.db, &state.settings, uuid).await {
                            log::error!("guard: failed to delete unsafe file {uuid}: {e}");
                        }
                        state.challenge_cache.mark_ip_suspect(uploader_ip).await;
                    }
                    guard::Level::Controversial => {
                        metrics::REGISTRY
                            .guard_flags
                            .fetch_add(1, Ordering::Relaxed);
                        log::warn!("guard: {uuid} ({slug}) controversial{cats}, flagging IP");
                        state.challenge_cache.mark_ip_suspect(uploader_ip).await;
                    }
                    guard::Level::Safe => log::info!("guard: {uuid} ({slug}) safe"),
                }
            }
            Ok(Err(e)) => {
                metrics::REGISTRY
                    .guard_errors
                    .fetch_add(1, Ordering::Relaxed);
                log::warn!("guard: scan failed for {uuid} ({slug}): {e:#}")
            }
        }
    });
}

async fn process_file(
    state: web::Data<AppState>,
    file: HashedTempFile,
    uploader_ip: std::net::IpAddr,
    user_agent: Option<&str>,
    id_len: usize,
    keep_name: bool,
) -> Result<String, HttpResponse> {
    let db = &state.db;
    let settings = &state.settings;
    let ban_cache = &state.ban_cache;
    let original_name = util::truncate_chars(
        file.file_name.as_deref().unwrap_or("unknown"),
        db::MAX_NAME_LEN,
    );
    let file_size = file.size;

    check_not_banned(
        ban_cache.is_filename_banned(db, &original_name),
        uploader_ip,
        "banned filename",
        "File type not allowed.",
    )
    .await?;

    let (content_type_str, ct_subtype) = determine_content_type(&file, &original_name);

    for ct in [&file.content_type, &file.detected_content_type]
        .into_iter()
        .flatten()
    {
        check_not_banned(
            ban_cache.is_mime_banned(db, ct.as_ref()),
            uploader_ip,
            "banned mime",
            "Your upload was rejected.",
        )
        .await?;
    }

    let hash = file.hash;

    check_not_banned(
        ban_cache.is_hash_banned(db, hash.as_slice()),
        uploader_ip,
        "banned hash",
        "Your upload was rejected.",
    )
    .await?;

    if settings.dedup
        && let Some((existing_id, existing_slug)) =
            db::find_active_upload_by_hash(db, hash.as_slice())
                .await
                .map_err(|e| {
                    log::error!("failed to check dedup: {e}");
                    internal_error()
                })?
    {
        metrics::REGISTRY
            .dedup_hits
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        log::info!("dedup: {existing_id} ({existing_slug}) already exists");
        let encoded = utf8_percent_encode(&existing_slug, PATH_SEGMENT).to_string();
        return Ok(format!("{}{encoded}", settings.base_url()));
    }

    let uuid = Uuid::new_v4();
    let expiry = calculate_expiry(file_size, settings);
    let save_path = uuid_to_path(Path::new(&settings.store_path), &uuid);

    if let Err(e) = save_file(file.file, save_path.clone()).await {
        log::error!("Failed to save file: {e}");
        return Err(internal_error());
    }

    let content_type_for_db =
        reconcile_content_type_for_db(file.detected_content_type.as_ref(), content_type_str);
    let content_type_for_db = util::truncate_chars(&content_type_for_db, db::MAX_MIME_LEN);

    // The pre-check in `allocate_unique_slug` narrows the window, but two
    // concurrent uploads can still claim the same slug before either inserts.
    // `uploads.slug` is UNIQUE, so the insert is the arbiter and the loser
    // retries with a longer id. The saved file is unaffected: its path is
    // named by the uuid, not the slug.
    let mut id_len = id_len;
    let slug = loop {
        let candidate = allocate_unique_slug(
            db,
            &original_name,
            ct_subtype.as_deref(),
            settings,
            keep_name,
            id_len,
        )
        .await?;
        match db::insert_upload_row(
            db,
            uuid,
            &original_name,
            expiry,
            &candidate,
            file_size as i64,
            hash.as_slice(),
            uploader_ip,
            &content_type_for_db,
            user_agent,
        )
        .await
        {
            Ok(()) => break candidate,
            Err(e) if db::is_unique_violation(&e) => {
                log::info!("lost slug race for {candidate:?}, retrying with a longer id");
                id_len += 1;
            }
            Err(e) => {
                log::error!("insert failed: {e}");
                return Err(internal_error());
            }
        }
    };

    metrics::REGISTRY.uploads.fetch_add(1, Ordering::Relaxed);
    metrics::REGISTRY
        .upload_bytes
        .fetch_add(file_size as u64, Ordering::Relaxed);
    spawn_clamd_scan(state.clone(), uuid, slug.clone(), hash, save_path.clone());

    if content_type_for_db.starts_with("image/") {
        spawn_nsfw_scan(
            state.clone(),
            uploader_ip,
            uuid,
            slug.clone(),
            save_path.clone(),
        );
    }

    if guard::is_extractable(&content_type_for_db) {
        spawn_guard_scan(
            state.clone(),
            uploader_ip,
            uuid,
            slug.clone(),
            hash,
            save_path,
            content_type_for_db.clone(),
        );
    }

    let encoded_slug = utf8_percent_encode(&slug, PATH_SEGMENT).to_string();
    let base_url = settings.base_url();
    Ok(format!("{base_url}{encoded_slug}"))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Config {
    Hupl,
    ShareX,
}

#[derive(Debug, Deserialize)]
struct IndexQuery {
    config: Option<Config>,
}

#[get("/")]
pub(crate) async fn index(
    state: web::Data<AppState>,
    query: web::Query<IndexQuery>,
) -> impl Responder {
    let settings = &state.settings;
    let rendered_templates = &state.templates;
    match query.config {
        Some(Config::Hupl) => HttpResponse::Ok()
            .content_type(ContentType::json())
            .insert_header(ContentDisposition::attachment(
                settings.name.clone() + ".hupl",
            ))
            .body(rendered_templates.hupl.clone()),
        Some(Config::ShareX) => HttpResponse::Ok()
            .content_type(ContentType::json())
            .insert_header(ContentDisposition::attachment(
                settings.name.clone() + ".sxcu",
            ))
            .body(rendered_templates.sharex.clone()),
        None => HttpResponse::Ok()
            .content_type(ContentType::html())
            .body(rendered_templates.index.clone()),
    }
}

#[get("/captcha")]
pub(crate) async fn captcha_page(state: web::Data<AppState>) -> impl Responder {
    HttpResponse::Ok()
        .content_type(ContentType::html())
        .body(state.templates.captcha.clone())
}

#[get("/captcha.js")]
pub(crate) async fn captcha_js(state: web::Data<AppState>) -> impl Responder {
    HttpResponse::Ok()
        .content_type(mime::TEXT_JAVASCRIPT)
        .body(state.templates.captcha_js.clone())
}

#[derive(Serialize)]
struct ChallengeResponse {
    token: String,
    difficulty: u32,
}

#[get("/captcha/challenge")]
pub(crate) async fn captcha_challenge(state: web::Data<AppState>) -> impl Responder {
    HttpResponse::Ok().json(ChallengeResponse {
        token: state
            .pow_secret
            .issue(state.settings.pow_challenge_ttl_seconds),
        difficulty: state.settings.pow_difficulty,
    })
}

#[derive(Deserialize)]
pub(crate) struct VerifyRequest {
    token: String,
    nonce: String,
}

#[post("/captcha/verify")]
pub(crate) async fn captcha_verify(
    req: HttpRequest,
    body: web::Json<VerifyRequest>,
    state: web::Data<AppState>,
) -> impl Responder {
    let settings = &state.settings;
    if !state
        .pow_secret
        .verify(&body.token, &body.nonce, settings.pow_difficulty)
    {
        return error_page(StatusCode::FORBIDDEN, "Challenge not solved.");
    }

    let Some(ip) = extract_ip(&req, &state.xff_trust) else {
        log::error!("challenge verification rejected: no client address (peer_addr unavailable)");
        return error_page(StatusCode::BAD_REQUEST, "Could not determine your IP.");
    };

    if let Err(e) = state
        .challenge_cache
        .mark_ip_verified(&state.db, ip, settings.challenge_verified_ttl_seconds)
        .await
    {
        log::error!("failed to record challenge-verified IP {ip}: {e}");
        return internal_error();
    }

    HttpResponse::Ok()
        .content_type(ContentType::plaintext())
        .body("Verified -- you can retry your request now.\n")
}

#[derive(MultipartForm)]
pub(crate) struct UploadForm {
    #[multipart(rename = "file")]
    files: Vec<HashedTempFile>,
    id_length: Option<Text<usize>>,
    keep_name: Option<Text<String>>,
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#039;")
}

fn captcha_url(settings: &Settings) -> String {
    format!("{}captcha", settings.base_url())
}

/// `action` completes "Please verify you're not a script before ...".
fn challenge_required_response(settings: &Settings, action: &str, formatted: bool) -> HttpResponse {
    let url = captcha_url(settings);
    let message = format!("Please verify you're not a script before {action}:");
    if formatted {
        HttpResponse::PreconditionRequired()
            .content_type(ContentType::html())
            .body(format!(
                "<pre>{message} <a href=\"{url}\">{}</a></pre>\n",
                escape_html(&url)
            ))
    } else {
        error_page(
            StatusCode::PRECONDITION_REQUIRED,
            &format!("{message} {url}"),
        )
    }
}

/// Run before the multipart body is even read.
async fn enforce_upload_gates(
    state: &AppState,
    uploader_ip: std::net::IpAddr,
    user_agent: Option<&str>,
    formatted: bool,
) -> Result<(), HttpResponse> {
    let db = &state.db;
    let ban_cache = &state.ban_cache;
    let whitelist_cache = &state.whitelist_cache;
    let challenge_cache = &state.challenge_cache;
    let settings = &state.settings;
    // whitelisted IPs skip the IP ban and challenge gates entirely
    let whitelisted = match whitelist_cache.is_ip_whitelisted(db, uploader_ip).await {
        Ok(whitelisted) => whitelisted,
        Err(e) => {
            log::error!("whitelist check failed: {e}");
            return Err(internal_error());
        }
    };
    if !whitelisted {
        check_not_banned(
            ban_cache.is_ip_banned(db, uploader_ip, BanType::ReadOnly),
            uploader_ip,
            "banned IP",
            "Your IP is banned from uploading.",
        )
        .await
        .inspect_err(|_| metrics::REGISTRY.uploads_rejected.inc("banned_ip"))?;
    }

    if let Some(ua) = user_agent {
        check_not_banned(
            ban_cache.is_user_agent_banned(db, ua),
            uploader_ip,
            "banned user agent",
            "Your client is banned from uploading.",
        )
        .await
        .inspect_err(|_| metrics::REGISTRY.uploads_rejected.inc("banned_ua"))?;
    }

    if settings.max_uploads_per_day.is_some() || settings.max_bytes_per_day.is_some() {
        // one query for both per-day limits
        let (count, bytes) = match db::upload_stats_last_day(db, uploader_ip).await {
            Ok(stats) => stats,
            Err(e) => {
                log::error!("upload rate limit check failed: {e}");
                return Err(internal_error());
            }
        };
        respond_to_check(
            Ok(settings
                .max_uploads_per_day
                .is_some_and(|limit| count >= limit as i64)),
            uploader_ip,
            "upload count rate limit",
            || error_page(StatusCode::TOO_MANY_REQUESTS, "Upload limit reached."),
        )
        .inspect_err(|_| metrics::REGISTRY.uploads_rejected.inc("rate_limit"))?;
        respond_to_check(
            Ok(settings
                .max_bytes_per_day
                .is_some_and(|limit| bytes >= limit as i64)),
            uploader_ip,
            "byte quota rate limit",
            || error_page(StatusCode::TOO_MANY_REQUESTS, "Daily byte quota reached."),
        )
        .inspect_err(|_| metrics::REGISTRY.uploads_rejected.inc("rate_limit"))?;
    }

    if !whitelisted {
        respond_to_check(
            challenge_cache
                .needs_challenge(db, uploader_ip, settings.nsfw_threshold)
                .await,
            uploader_ip,
            "challenge required",
            || challenge_required_response(settings, "uploading", formatted),
        )
        .inspect_err(|_| metrics::REGISTRY.uploads_rejected.inc("challenge"))?;
    }

    Ok(())
}

fn format_links(links: &[String], formatted: bool) -> HttpResponse {
    if formatted {
        let body: String = links
            .iter()
            .map(|url| {
                format!(
                    "<pre>Access your file here: <a href=\"{url}\">{}</a></pre>\n",
                    escape_html(url)
                )
            })
            .collect();
        HttpResponse::Ok()
            .content_type(ContentType::html())
            .body(body)
    } else {
        let body: String = links.iter().map(|url| format!("{url}\n")).collect();
        HttpResponse::Ok()
            .content_type(ContentType::plaintext())
            .body(body)
    }
}

/// Browsers submitting the web form send `Accept: text/html`; curl, ShareX
/// and Hupl don't. Header-based so it's known before the body is read.
fn wants_html(req: &HttpRequest) -> bool {
    req.headers()
        .get("Accept")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("text/html"))
}

#[post("/")]
pub(crate) async fn upload(
    req: HttpRequest,
    payload: web::Payload,
    state: web::Data<AppState>,
) -> impl Responder {
    let settings = &state.settings;
    let Some(uploader_ip) = extract_ip(&req, &state.xff_trust) else {
        log::error!("upload rejected: could not determine client address (peer_addr unavailable)");
        return error_page(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Could not determine your IP address.",
        );
    };
    let user_agent = req
        .headers()
        .get("User-Agent")
        .and_then(|v| v.to_str().ok())
        .map(|ua| util::truncate_chars(ua, db::MAX_UA_LEN));
    let formatted = wants_html(&req);

    // ban + rate-limit + challenge checks before the multipart body is read
    if let Err(resp) =
        enforce_upload_gates(&state, uploader_ip, user_agent.as_deref(), formatted).await
    {
        return resp;
    }

    let mut dev_payload = payload.into_inner();
    let MultipartForm(form) = match actix_web::rt::time::timeout(
        std::time::Duration::from_secs(settings.upload_timeout as u64),
        MultipartForm::<UploadForm>::from_request(&req, &mut dev_payload),
    )
    .await
    {
        Ok(Ok(form)) => form,
        Ok(Err(e)) => {
            metrics::REGISTRY.uploads_rejected.inc("malformed");
            log::info!("upload rejected: malformed request ({e}) (ip={uploader_ip})");
            return HttpResponse::from_error(e);
        }
        Err(_elapsed) => {
            metrics::REGISTRY.uploads_rejected.inc("timeout");
            log::info!(
                "upload rejected: upload timed out after {}s (ip={uploader_ip})",
                settings.upload_timeout
            );
            return HttpResponse::RequestTimeout().finish();
        }
    };

    let id_len = if let Some(ref t) = form.id_length {
        t.0.clamp(settings.min_id_length, settings.max_id_length)
    } else {
        settings.min_id_length
    };
    let keep_name = form.keep_name.is_some();

    let mut links = Vec::new();
    for file in form.files {
        match process_file(
            state.clone(),
            file,
            uploader_ip,
            user_agent.as_deref(),
            id_len,
            keep_name,
        )
        .await
        {
            Ok(link) => links.push(link),
            Err(resp) => return resp,
        }
    }

    format_links(&links, formatted)
}

/// How a stored file is presented: browser-safe media types are shown
/// inline, everything else downloads as an attachment. Non-plain text types
/// (html, js, css, …) are served as text/plain so browsers don't execute them.
fn presentation(mime: &mime::Mime) -> (mime::Mime, DispositionType) {
    let disposition = match mime.type_().as_str() {
        "image" | "video" | "audio" => DispositionType::Inline,
        "text" if mime.subtype().as_str() == "plain" => DispositionType::Inline,
        "application" if matches!(mime.subtype().as_str(), "json" | "pdf") => {
            DispositionType::Inline
        }
        _ => DispositionType::Attachment,
    };
    let serve_mime = match mime.type_().as_str() {
        "text" if mime.subtype().as_str() != "plain" => mime::TEXT_PLAIN,
        _ => mime.clone(),
    };
    (serve_mime, disposition)
}

const FAVICON: &[u8] = include_bytes!("../assets/favicon.ico");

#[get("/favicon.ico")]
pub(crate) async fn favicon() -> HttpResponse {
    HttpResponse::Ok()
        .insert_header(("Content-Type", "image/x-icon"))
        .insert_header(("Cache-Control", "public, max-age=604800, immutable"))
        .body(FAVICON)
}

#[route("/{slug}", method = "GET", method = "HEAD")]
pub(crate) async fn get_file(
    req: HttpRequest,
    path: web::Path<(String,)>,
    state: web::Data<AppState>,
) -> actix_web::Result<HttpResponse> {
    let db = &state.db;
    let settings = &state.settings;
    let slug = &path.0;

    let Some(ip) = extract_ip(&req, &state.xff_trust) else {
        log::error!("download rejected for slug {slug}: no client address (peer_addr unavailable)");
        return Ok(error_page(
            StatusCode::FORBIDDEN,
            "Could not determine your IP address.",
        ));
    };

    let user_agent = req
        .headers()
        .get("User-Agent")
        .and_then(|v| v.to_str().ok())
        .map(|ua| util::truncate_chars(ua, db::MAX_UA_LEN));

    let whitelisted = state
        .whitelist_cache
        .is_ip_whitelisted(db, ip)
        .await
        .map_err(actix_web::error::ErrorInternalServerError)?;
    if !whitelisted
        && state
            .ban_cache
            .is_ip_banned(db, ip, BanType::Full)
            .await
            .map_err(actix_web::error::ErrorInternalServerError)?
    {
        return Ok(error_page(StatusCode::FORBIDDEN, "Your IP is banned."));
    }

    if let Some(ua) = user_agent.as_deref()
        && state
            .ban_cache
            .is_user_agent_banned(db, ua)
            .await
            .map_err(actix_web::error::ErrorInternalServerError)?
    {
        log::info!("download rejected: banned user agent (ip={ip})");
        return Ok(error_page(StatusCode::FORBIDDEN, "Your client is banned."));
    }

    if !whitelisted
        && state
            .challenge_cache
            .needs_challenge(db, ip, settings.nsfw_threshold)
            .await
            .map_err(actix_web::error::ErrorInternalServerError)?
    {
        log::info!("download rejected: challenge required (ip={ip})");
        // browsers get sent through the captcha and back to the file
        if wants_html(&req) {
            let next = utf8_percent_encode(slug, PATH_SEGMENT);
            return Ok(HttpResponse::Found()
                .insert_header((
                    actix_web::http::header::LOCATION,
                    format!("{}?next={next}", captcha_url(settings)),
                ))
                .finish());
        }
        return Ok(challenge_required_response(settings, "downloading", false));
    }

    let row = db::get_upload_by_slug(db, slug)
        .await
        .map_err(actix_web::error::ErrorInternalServerError)?;

    let Some(row) = row else {
        // slug enumeration (D8) detection happens on this miss: count it per IP
        // in memory and challenge the IP once it crosses the threshold
        log::info!("download miss: {slug} (ip={ip})");
        metrics::REGISTRY
            .slug_misses
            .fetch_add(1, Ordering::Relaxed);
        let misses = state.miss_tracker.register(ip);
        if settings.max_misses_per_minute > 0 && misses == settings.max_misses_per_minute as u32 {
            log::warn!("marking {ip} suspect: {misses} slug misses within a minute");
            state.challenge_cache.mark_ip_suspect(ip).await;
            // persist the detection tag too (advisory data; the challenge itself
            // is RAM/cache state and dies on restart)
            if let Err(e) = db::mark_ip_detection(db, ip, "miss_enumeration").await {
                log::warn!("failed to tag {ip} with miss_enumeration: {e}");
            }
        }
        return Err(actix_web::error::ErrorNotFound("File not found"));
    };

    let upload_id = row.id;

    let mime: mime_guess::Mime = row
        .content_type
        .as_deref()
        .and_then(|s| s.parse::<mime_guess::Mime>().ok())
        .unwrap_or(mime_guess::mime::APPLICATION_OCTET_STREAM);

    let (serve_mime, disposition) = presentation(&mime);

    let file_path = uuid_to_path(Path::new(&settings.store_path), &row.id);
    let mut res = NamedFile::open(file_path)?
        .use_last_modified(true)
        .use_etag(true)
        .set_content_type(serve_mime)
        .set_content_disposition(ContentDisposition {
            disposition,
            parameters: vec![DispositionParam::Filename(row.original_name)],
        })
        .into_response(&req);

    // workaround for actix-files bug: https://github.com/actix/actix-web/issues/3191
    // TODO: remove once actix-files > 0.6.10 is released.
    let is_identity = res
        .headers()
        .get(actix_web::http::header::CONTENT_ENCODING)
        .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"identity"));
    if is_identity {
        res.headers_mut()
            .remove(actix_web::http::header::CONTENT_ENCODING);
    }

    if let Some(rate) = settings.max_download_bytes_per_sec {
        let burst = settings.max_download_burst_bytes.unwrap_or(rate);
        res = res.map_body(|_, body| {
            actix_web::body::BoxBody::new(rate_limit::ThrottledBody::new(
                body,
                state.download_throttle.clone(),
                ip,
                rate,
                burst,
            ))
        });
    }

    let status = res.status().as_u16();
    let bytes = if req.method() == actix_web::http::Method::HEAD {
        None
    } else {
        match actix_web::body::MessageBody::size(res.body()) {
            actix_web::body::BodySize::Sized(n) => Some(n as i64),
            _ => None,
        }
    };
    let log_state = state.clone();
    tokio::spawn(async move {
        metrics::REGISTRY.downloads.fetch_add(1, Ordering::Relaxed);
        if let Some(bytes) = bytes {
            metrics::REGISTRY
                .download_bytes
                .fetch_add(bytes as u64, Ordering::Relaxed);
        }
        if let Err(e) = db::log_access(
            &log_state.db,
            upload_id,
            Some(ip),
            user_agent.as_deref(),
            bytes,
            status,
        )
        .await
        {
            log::warn!("Failed to log file access: {e}");
        }
    });

    Ok(res)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn presentation_of(content_type: &str) -> (String, DispositionType) {
        let (mime, disposition) = presentation(&content_type.parse().unwrap());
        (mime.to_string(), disposition)
    }

    #[test]
    fn media_types_are_inline_and_unchanged() {
        for ct in ["image/png", "video/mp4", "audio/mpeg", "text/plain"] {
            let (mime, disposition) = presentation_of(ct);
            assert_eq!(mime, ct);
            assert!(matches!(disposition, DispositionType::Inline), "{ct}");
        }
    }

    #[test]
    fn json_and_pdf_are_inline() {
        for ct in ["application/json", "application/pdf"] {
            let (mime, disposition) = presentation_of(ct);
            assert_eq!(mime, ct);
            assert!(matches!(disposition, DispositionType::Inline), "{ct}");
        }
    }

    #[test]
    fn executable_text_is_defanged_to_plain_attachment() {
        for ct in ["text/html", "text/javascript", "text/css"] {
            let (mime, disposition) = presentation_of(ct);
            assert_eq!(mime, "text/plain", "{ct}");
            assert!(matches!(disposition, DispositionType::Attachment), "{ct}");
        }
    }

    #[test]
    fn other_types_are_attachments() {
        for ct in ["application/zip", "application/octet-stream"] {
            let (mime, disposition) = presentation_of(ct);
            assert_eq!(mime, ct);
            assert!(matches!(disposition, DispositionType::Attachment), "{ct}");
        }
    }

    /// A `NamedTempFile` with `content` in it, to hand to `save_file`.
    fn temp_with(content: &[u8]) -> (std::path::PathBuf, tempfile::NamedTempFile) {
        use std::io::Write as _;
        let mut f = tempfile::NamedTempFile::new().unwrap();
        f.write_all(content).unwrap();
        (f.path().to_path_buf(), f)
    }

    #[tokio::test]
    async fn save_file_persists_content() {
        let (tmp_path, tmp) = temp_with(b"hello upload");
        let dest_dir = tempfile::tempdir().unwrap();
        let dest = dest_dir.path().join("sub").join("file.bin");

        save_file(tmp, dest.clone()).await.unwrap();

        assert_eq!(std::fs::read(&dest).unwrap(), b"hello upload");
        // the rename moved the temp file away
        assert!(!tmp_path.exists());
    }

    /// `persist` is noclobber, so an existing `dest` forces the `fs::copy`
    /// fallback branch — exercisable without a second filesystem.
    #[tokio::test]
    async fn save_file_copy_fallback_overwrites_existing_dest() {
        let (_tmp_path, tmp) = temp_with(b"new content");
        let dest_dir = tempfile::tempdir().unwrap();
        let dest = dest_dir.path().join("file.bin");
        std::fs::write(&dest, b"stale").unwrap();

        save_file(tmp, dest.clone()).await.unwrap();

        assert_eq!(std::fs::read(&dest).unwrap(), b"new content");
    }

    #[tokio::test]
    async fn save_file_fails_when_parent_is_a_file() {
        let (tmp_path, tmp) = temp_with(b"x");
        let base = tempfile::tempdir().unwrap();
        // `create_dir_all` cannot make a directory "beneath" a regular file
        let dest = base.path().join("not-a-dir").join("file.bin");
        std::fs::write(base.path().join("not-a-dir"), b"").unwrap();

        let err = save_file(tmp, dest).await.unwrap_err();

        // mkdir on the file-named parent fails with EEXIST
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        // the temp file was dropped without persisting, so it was cleaned up
        assert!(!tmp_path.exists());
    }
}
