use anyhow::Result;
use futures_util::{StreamExt, TryStreamExt};
use heartwood_sdk::{ChangeEventDoc, HeartwoodServiceClient, HttpMethod, SideAppClient};
use uuid::Uuid;

/// Production `AllOrNothing` integration worker using `HeartwoodServiceClient` (`Ed25519` Service
/// Principal over `:443` `X25519` PFS + P2C Elastic Replica routing + durable `_stream_acks` SSE):
/// 1. Resumes PFS-encrypted `/service/v1/changes/sse` automatically from its BFT `_stream_acks` cursor.
/// 2. Runs an AST-sandboxed parameterized `SELECT` (`POST /service/v1/sql/query`).
/// 3. Uploads an `Ed25519`-signed receipt blob (`POST /blobs`).
/// 4. Invokes a compiled `.hws` `auth: service(...)` mutation endpoint and commits `ack_changes` (`RPO = 0`).
pub async fn run_secure_service_settlement_worker(
    client: HeartwoodServiceClient,
    target_table: &str,
    service_mutation_path: &str,
    max_events: usize,
) -> Result<usize> {
    let mut sse = client.subscribe_changes_sse(target_table, None, None).await?;
    let mut count = 0usize;
    while count < max_events {
        let Some(next_res) = sse.next().await else {
            break;
        };
        let ev = next_res?;
        if ev.op != "INSERT" {
            continue;
        }
        let check = client
            .sql_query(
                &format!("SELECT id FROM {target_table} WHERE id = $1"),
                serde_json::json!([ev.pk]),
                false,
            )
            .await?;
        if check.rows.is_empty() {
            continue;
        }
        let receipt_bytes = serde_json::to_vec(&serde_json::json!({
            "entity_id": ev.pk,
            "source_lsn": ev.lsn,
            "service_id": client.service_id(),
        }))?;
        let blob = client
            .upload_blob("application/json", &receipt_bytes)
            .await?;
        let _ = client
            .call_endpoint_json(
                HttpMethod::POST,
                service_mutation_path,
                None,
                Some(&serde_json::json!({
                    "target_id": ev.pk,
                    "receipt_blob_id": blob.blob_id,
                })),
            )
            .await?;
        let _ = client
            .ack_changes(target_table, ev.lsn, ev.seq as u64, "")
            .await?;
        count += 1;
    }
    Ok(count)
}

/// Stateless integration Side-App worker:
/// 1. Subscribes to `users` unified `.changes(0)` across the `5+` node Mysticeti-BFT Core API cluster
///    (auto-reconnecting from `(last_lsn, last_seq)` across node crashes with zero lost events!).
/// 2. Verifies `REDACTED` columns (`password_hash`) never leak into changefeeds.
/// 3. Streams a welcome badge binary into the Quorum `BlobVault` (`POST /blobs`) and binds its `BlobManifestDto`
///    into the native `badge_blob BLOB` column of `welcome_dispatches`!
/// 4. Logs a schemaless NoSQL integration trace document into `integration_logs`.
pub async fn run_welcome_side_app_worker(
    client: SideAppClient,
    worker_name: &str,
    stop_after_events: Option<usize>,
) -> Result<usize> {
    let stream = client.watch_changes_resilient("users", 0);
    let insert_events = stream.filter(|ev| std::future::ready(ev.op == "INSERT"));
    let bounded_stream: Box<dyn futures_util::Stream<Item = ChangeEventDoc> + Send + Unpin> =
        match stop_after_events {
            Some(limit) => Box::new(insert_events.take(limit)),
            None => Box::new(insert_events),
        };

    let processed = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let worker_label = worker_name.to_string();

    let bounded_res = bounded_stream
        .map(Ok::<_, anyhow::Error>)
        .try_for_each_concurrent(8, |ev| {
            let client = client.clone();
            let worker_label = worker_label.clone();
            let processed = std::sync::Arc::clone(&processed);
            async move {
                let Some(ref new_doc) = ev.new_val else {
                    return Ok(());
                };

                if new_doc.get("password_hash").is_some()
                    || ev.changed_fields.get("password_hash").is_some()
                {
                    anyhow::bail!(
                        "SECURITY VIOLATION: REDACTED column password_hash leaked into unified changefeed!"
                    );
                }

                let user_id = ev.pk.clone();
                let email = new_doc
                    .get("email")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown");

                // 1. Upload welcome badge binary out-of-band into Quorum BlobVault
                let mut badge_payload = serde_json::to_vec(&serde_json::json!({
                    "user_id": user_id,
                    "email": email,
                    "welcome_tier": "heartwood-founder",
                    "source_lsn": ev.lsn
                }))?;
                // Pad to > 2 KiB (`2400 B`) so every Side-App dispatch exercises Quorum ChunkedRef BLOBs!
                if badge_payload.len() < 2400 {
                    badge_payload.resize(2400, b' ');
                }
                let badge_manifest = client
                    .upload_blob("application/json", badge_payload)
                    .await?;

                // 2. Write schemaless NoSQL integration trace document
                client
                    .nosql_put(
                        "integration_logs",
                        &format!("welcome_{user_id}"),
                        serde_json::json!({
                            "event_type": "user.welcome.completed",
                            "user_id": user_id,
                            "email": email,
                            "badge_blob_id": badge_manifest.blob_id,
                            "trigger_lsn": ev.lsn
                        }),
                    )
                    .await?;

                // 3. Insert SQL dispatch record binding `BlobManifestDto` directly into `badge_blob BLOB`!
                let dispatch_id = Uuid::now_v7().to_string();
                let _ = client
                    .sql_mutate(
                        format!("welcome-sql-{user_id}"),
                        "INSERT INTO welcome_dispatches (id, user_id, dispatched_by, badge_blob, processed_at)
                         VALUES ($1, $2, $3, $4, :hlc_now)
                         ON CONFLICT DO NOTHING",
                        serde_json::json!([
                            dispatch_id,
                            user_id,
                            worker_label,
                            serde_json::to_value(&badge_manifest)?
                        ]),
                    )
                    .await?;

                let n = processed.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
                if n == 1 || n % 15 == 0 || n >= 50 {
                    tracing::info!(
                        processed = n,
                        lsn = ev.lsn,
                        "Side-App processed unified history changefeed event"
                    );
                }
                Ok(())
            }
        })
        .await;

    if let Err(ref e) = bounded_res {
        tracing::error!("Side-App worker error: {e:#}");
    }
    bounded_res?;

    Ok(processed.load(std::sync::atomic::Ordering::Relaxed))
}
