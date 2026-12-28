#![forbid(unsafe_code)]

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use dd_domain::ports::{
    AuditEntry, BudgetRecord, IpReputation, MitigationRecord, PortResult, StateStore,
};
use dd_domain::{Incident, IncidentDossier, IncidentState, SecurityEvent, Severity, Surface};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use uuid::Uuid;

#[derive(Clone)]
pub struct SqliteStore {
    conn: Arc<Mutex<Connection>>,
}

impl SqliteStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, String> {
        if let Some(parent) = path.as_ref().parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| format!("create db dir: {e}"))?;
            }
        }
        let conn = Connection::open(path).map_err(|e| format!("open sqlite: {e}"))?;
        Self::init_with_conn(conn)
    }

    pub fn open_in_memory() -> Result<Self, String> {
        let conn = Connection::open_in_memory().map_err(|e| format!("open memory sqlite: {e}"))?;
        Self::init_with_conn(conn)
    }

    fn init_with_conn(conn: Connection) -> Result<Self, String> {
        conn.execute_batch(
            "
            PRAGMA journal_mode=WAL;
            PRAGMA foreign_keys=ON;
            PRAGMA busy_timeout=5000;

            CREATE TABLE IF NOT EXISTS incidents (
                id TEXT PRIMARY KEY,
                rule_id TEXT NOT NULL,
                surface TEXT NOT NULL,
                severity TEXT NOT NULL,
                client_ip TEXT,
                state TEXT NOT NULL,
                event_count INTEGER NOT NULL,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                summary TEXT NOT NULL,
                dossier_json TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_incidents_lookup
                ON incidents (client_ip, rule_id, state, last_seen);

            CREATE TABLE IF NOT EXISTS ip_reputation (
                ip TEXT PRIMARY KEY,
                incident_count INTEGER NOT NULL DEFAULT 0,
                canary_hits INTEGER NOT NULL DEFAULT 0,
                last_seen TEXT NOT NULL,
                score INTEGER NOT NULL DEFAULT 0,
                notes TEXT NOT NULL DEFAULT ''
            );

            CREATE TABLE IF NOT EXISTS active_mitigations (
                id TEXT PRIMARY KEY,
                incident_id TEXT NOT NULL,
                actuator TEXT NOT NULL,
                action_json TEXT NOT NULL,
                target TEXT NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                status TEXT NOT NULL,
                external_ref TEXT,
                FOREIGN KEY (incident_id) REFERENCES incidents(id)
            );

            CREATE TABLE IF NOT EXISTS budget_ledger (
                id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                agent_name TEXT NOT NULL,
                model TEXT NOT NULL,
                estimated_cost_usd REAL NOT NULL,
                tokens_in INTEGER NOT NULL,
                tokens_out INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS audit_log (
                id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                incident_id TEXT,
                actor TEXT NOT NULL,
                event TEXT NOT NULL,
                details_json TEXT NOT NULL
            );
            ",
        )
        .map_err(|e| format!("init schema: {e}"))?;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    fn lock_conn(&self) -> Result<std::sync::MutexGuard<'_, Connection>, String> {
        self.conn.lock().map_err(|_| "sqlite mutex poisoned".to_string())
    }

    /// Reads, changes and writes an incident as one step, so concurrent writers cannot overwrite
    /// each other: the write lock is taken before reading, also across processes. `change` returns
    /// whether there is something to write. Returns the stored incident and that flag.
    fn modify_incident(
        &self,
        id: Uuid,
        change: impl FnOnce(&mut Incident) -> bool,
    ) -> Result<Option<(Incident, bool)>, String> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("begin incident update: {e}"))?;
        let Some(mut incident) = read_incident(&tx, id)? else {
            return Ok(None);
        };
        let changed = change(&mut incident);
        if changed {
            let dossier_json = serde_json::to_string(&incident.dossier)
                .map_err(|e| format!("serialize dossier: {e}"))?;
            tx.execute(
                "UPDATE incidents
                 SET severity = ?2, state = ?3, event_count = ?4, last_seen = ?5, dossier_json = ?6
                 WHERE id = ?1",
                params![
                    id.to_string(),
                    incident.severity.to_string(),
                    incident.state.to_string(),
                    incident.event_count as i64,
                    incident.last_seen.to_rfc3339(),
                    dossier_json,
                ],
            )
            .map_err(|e| format!("update incident: {e}"))?;
            tx.commit()
                .map_err(|e| format!("commit incident update: {e}"))?;
        }
        Ok(Some((incident, changed)))
    }
}

fn read_incident(conn: &Connection, id: Uuid) -> Result<Option<Incident>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT id, rule_id, surface, severity, client_ip, state,
                    event_count, first_seen, last_seen, summary, dossier_json
             FROM incidents WHERE id = ?1",
        )
        .map_err(|e| format!("prepare get_incident: {e}"))?;
    let mut rows = stmt
        .query(params![id.to_string()])
        .map_err(|e| format!("query get_incident: {e}"))?;
    match rows.next().map_err(|e| e.to_string())? {
        Some(row) => Ok(Some(row_to_incident(row)?)),
        None => Ok(None),
    }
}

fn parse_surface(s: &str) -> Result<Surface, String> {
    serde_json::from_str(&format!("\"{s}\"")).map_err(|e| format!("parse surface '{s}': {e}"))
}

fn parse_severity(s: &str) -> Result<Severity, String> {
    serde_json::from_str(&format!("\"{s}\"")).map_err(|e| format!("parse severity '{s}': {e}"))
}

fn parse_state(s: &str) -> Result<IncidentState, String> {
    serde_json::from_str(&format!("\"{s}\"")).map_err(|e| format!("parse state '{s}': {e}"))
}

fn parse_dt(s: &str) -> Result<DateTime<Utc>, String> {
    DateTime::parse_from_rfc3339(s)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|e| format!("parse datetime '{s}': {e}"))
}

fn row_to_incident(row: &rusqlite::Row<'_>) -> Result<Incident, String> {
    let id_str: String = row.get(0).map_err(|e| e.to_string())?;
    let rule_id: String = row.get(1).map_err(|e| e.to_string())?;
    let surface_str: String = row.get(2).map_err(|e| e.to_string())?;
    let severity_str: String = row.get(3).map_err(|e| e.to_string())?;
    let ip_str: Option<String> = row.get(4).map_err(|e| e.to_string())?;
    let state_str: String = row.get(5).map_err(|e| e.to_string())?;
    let event_count: i64 = row.get(6).map_err(|e| e.to_string())?;
    let first_seen_str: String = row.get(7).map_err(|e| e.to_string())?;
    let last_seen_str: String = row.get(8).map_err(|e| e.to_string())?;
    let summary: String = row.get(9).map_err(|e| e.to_string())?;
    let dossier_json: String = row.get(10).map_err(|e| e.to_string())?;

    let id = Uuid::parse_str(&id_str).map_err(|e| format!("uuid: {e}"))?;
    let client_ip = ip_str
        .map(|s| s.parse::<IpAddr>().map_err(|e| format!("ip '{s}': {e}")))
        .transpose()?;
    let dossier: IncidentDossier =
        serde_json::from_str(&dossier_json).map_err(|e| format!("dossier json: {e}"))?;

    Ok(Incident {
        id,
        rule_id,
        surface: parse_surface(&surface_str)?,
        severity: parse_severity(&severity_str)?,
        client_ip,
        state: parse_state(&state_str)?,
        event_count: event_count.max(0) as u64,
        first_seen: parse_dt(&first_seen_str)?,
        last_seen: parse_dt(&last_seen_str)?,
        summary,
        dossier,
    })
}

#[async_trait]
impl StateStore for SqliteStore {
    async fn insert_incident(&self, incident: &Incident) -> PortResult<()> {
        let conn = self.lock_conn()?;
        let dossier_json = serde_json::to_string(&incident.dossier)
            .map_err(|e| format!("serialize dossier: {e}"))?;
        conn.execute(
            "INSERT INTO incidents (
                id, rule_id, surface, severity, client_ip, state,
                event_count, first_seen, last_seen, summary, dossier_json
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                incident.id.to_string(),
                incident.rule_id,
                incident.surface.to_string(),
                incident.severity.to_string(),
                incident.client_ip.map(|ip| ip.to_string()),
                incident.state.to_string(),
                incident.event_count as i64,
                incident.first_seen.to_rfc3339(),
                incident.last_seen.to_rfc3339(),
                incident.summary,
                dossier_json,
            ],
        )
        .map_err(|e| format!("insert incident: {e}"))?;
        Ok(())
    }

    async fn transition_incident(
        &self,
        id: Uuid,
        next: IncidentState,
    ) -> PortResult<Option<Incident>> {
        self.modify_incident(id, |incident| incident.transition(next).is_ok())
            .map(|found| found.map(|(incident, _)| incident))
    }

    async fn coalesce_event(
        &self,
        id: Uuid,
        event: &SecurityEvent,
    ) -> PortResult<Option<Incident>> {
        let found = self.modify_incident(id, |incident| {
            !incident.state.is_terminal() && incident.coalesce(event).is_ok()
        })?;
        Ok(found.and_then(|(incident, changed)| changed.then_some(incident)))
    }

    async fn get_incident(&self, id: Uuid) -> PortResult<Option<Incident>> {
        let conn = self.lock_conn()?;
        read_incident(&conn, id)
    }

    async fn list_recent_incidents(&self, limit: usize) -> PortResult<Vec<Incident>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, rule_id, surface, severity, client_ip, state,
                        event_count, first_seen, last_seen, summary, dossier_json
                 FROM incidents
                 ORDER BY last_seen DESC
                 LIMIT ?1",
            )
            .map_err(|e| format!("prepare list_recent_incidents: {e}"))?;

        let mut rows = stmt
            .query(params![limit as i64])
            .map_err(|e| format!("query list_recent_incidents: {e}"))?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().map_err(|e| e.to_string())? {
            out.push(row_to_incident(row)?);
        }
        Ok(out)
    }

    async fn find_active_incident_by_key(
        &self,
        ip: Option<IpAddr>,
        rule_id: &str,
    ) -> PortResult<Option<Incident>> {
        let conn = self.lock_conn()?;
        let ip_str = ip.map(|i| i.to_string());
        let mut stmt = conn
            .prepare(
                "SELECT id, rule_id, surface, severity, client_ip, state,
                        event_count, first_seen, last_seen, summary, dossier_json
                 FROM incidents
                 WHERE rule_id = ?1
                   AND ((client_ip IS NULL AND ?2 IS NULL) OR client_ip = ?2)
                   AND state NOT IN ('expired', 'rolled_back', 'closed')
                 ORDER BY last_seen DESC
                 LIMIT 1",
            )
            .map_err(|e| format!("prepare find_active_incident: {e}"))?;

        let mut rows = stmt
            .query(params![rule_id, ip_str])
            .map_err(|e| format!("query find_active_incident: {e}"))?;
        match rows.next().map_err(|e| e.to_string())? {
            Some(row) => Ok(Some(row_to_incident(row)?)),
            None => Ok(None),
        }
    }

    async fn record_ip_hit(
        &self,
        ip: IpAddr,
        is_canary: bool,
        score_delta: i64,
        note: &str,
    ) -> PortResult<()> {
        let conn = self.lock_conn()?;
        let canary_inc: i64 = if is_canary { 1 } else { 0 };
        let now = Utc::now().to_rfc3339();
        conn.execute(
            "INSERT INTO ip_reputation (ip, incident_count, canary_hits, last_seen, score, notes)
             VALUES (?1, 1, ?2, ?3, ?4, ?5)
             ON CONFLICT(ip) DO UPDATE SET
                incident_count = ip_reputation.incident_count + 1,
                canary_hits = ip_reputation.canary_hits + excluded.canary_hits,
                last_seen = excluded.last_seen,
                score = ip_reputation.score + excluded.score,
                notes = CASE
                    WHEN excluded.notes = '' THEN ip_reputation.notes
                    ELSE excluded.notes
                END",
            params![ip.to_string(), canary_inc, now, score_delta, note],
        )
        .map_err(|e| format!("record_ip_hit: {e}"))?;
        Ok(())
    }

    async fn get_ip_reputation(&self, ip: IpAddr) -> PortResult<Option<IpReputation>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT ip, incident_count, canary_hits, last_seen, score, notes
                 FROM ip_reputation WHERE ip = ?1",
            )
            .map_err(|e| format!("prepare get_ip_reputation: {e}"))?;

        let row = stmt
            .query_row(params![ip.to_string()], |row| {
                let ip_s: String = row.get(0)?;
                let incident_count: i64 = row.get(1)?;
                let canary_hits: i64 = row.get(2)?;
                let last_seen_s: String = row.get(3)?;
                let score: i64 = row.get(4)?;
                let notes: String = row.get(5)?;
                Ok((ip_s, incident_count, canary_hits, last_seen_s, score, notes))
            })
            .optional()
            .map_err(|e| format!("query get_ip_reputation: {e}"))?;

        match row {
            None => Ok(None),
            Some((ip_s, incident_count, canary_hits, last_seen_s, score, notes)) => {
                Ok(Some(IpReputation {
                    ip: ip_s.parse().map_err(|e| format!("parse ip: {e}"))?,
                    incident_count: incident_count.max(0) as u64,
                    canary_hits: canary_hits.max(0) as u64,
                    last_seen: parse_dt(&last_seen_s)?,
                    score,
                    notes,
                }))
            }
        }
    }

    async fn list_top_ips(&self, limit: usize) -> PortResult<Vec<IpReputation>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT ip, incident_count, canary_hits, last_seen, score, notes
                 FROM ip_reputation
                 ORDER BY score DESC, last_seen DESC
                 LIMIT ?1",
            )
            .map_err(|e| format!("prepare list_top_ips: {e}"))?;

        let mut rows = stmt
            .query(params![limit as i64])
            .map_err(|e| format!("query list_top_ips: {e}"))?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().map_err(|e| e.to_string())? {
            let ip_s: String = row.get(0).map_err(|e| e.to_string())?;
            let incident_count: i64 = row.get(1).map_err(|e| e.to_string())?;
            let canary_hits: i64 = row.get(2).map_err(|e| e.to_string())?;
            let last_seen_s: String = row.get(3).map_err(|e| e.to_string())?;
            let score: i64 = row.get(4).map_err(|e| e.to_string())?;
            let notes: String = row.get(5).map_err(|e| e.to_string())?;
            out.push(IpReputation {
                ip: ip_s.parse().map_err(|e| format!("parse ip: {e}"))?,
                incident_count: incident_count.max(0) as u64,
                canary_hits: canary_hits.max(0) as u64,
                last_seen: parse_dt(&last_seen_s)?,
                score,
                notes,
            });
        }
        Ok(out)
    }

    async fn record_audit(&self, entry: &AuditEntry) -> PortResult<()> {
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO audit_log (id, timestamp, incident_id, actor, event, details_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                entry.id.to_string(),
                entry.timestamp.to_rfc3339(),
                entry.incident_id.map(|u| u.to_string()),
                entry.actor,
                entry.event,
                entry.details_json,
            ],
        )
        .map_err(|e| format!("record_audit: {e}"))?;
        Ok(())
    }

    async fn list_audit_entries(&self, limit: usize) -> PortResult<Vec<AuditEntry>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, timestamp, incident_id, actor, event, details_json
                 FROM audit_log
                 ORDER BY timestamp DESC
                 LIMIT ?1",
            )
            .map_err(|e| format!("prepare list_audit_entries: {e}"))?;

        let mut rows = stmt
            .query(params![limit as i64])
            .map_err(|e| format!("query list_audit_entries: {e}"))?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().map_err(|e| e.to_string())? {
            let id_s: String = row.get(0).map_err(|e| e.to_string())?;
            let ts_s: String = row.get(1).map_err(|e| e.to_string())?;
            let inc_s: Option<String> = row.get(2).map_err(|e| e.to_string())?;
            let actor: String = row.get(3).map_err(|e| e.to_string())?;
            let event: String = row.get(4).map_err(|e| e.to_string())?;
            let details_json: String = row.get(5).map_err(|e| e.to_string())?;

            out.push(AuditEntry {
                id: Uuid::parse_str(&id_s).map_err(|e| format!("uuid: {e}"))?,
                timestamp: parse_dt(&ts_s)?,
                incident_id: inc_s
                    .map(|s| Uuid::parse_str(&s).map_err(|e| format!("uuid: {e}")))
                    .transpose()?,
                actor,
                event,
                details_json,
            });
        }
        Ok(out)
    }

    async fn record_mitigation(&self, record: &MitigationRecord) -> PortResult<()> {
        let conn = self.lock_conn()?;
        let action_json = serde_json::to_string(&record.action)
            .map_err(|e| format!("serialize action: {e}"))?;
        conn.execute(
            "INSERT INTO active_mitigations (
                id, incident_id, actuator, action_json, target,
                created_at, expires_at, status, external_ref
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                record.id.to_string(),
                record.incident_id.to_string(),
                record.actuator,
                action_json,
                record.target,
                record.created_at.to_rfc3339(),
                record.expires_at.to_rfc3339(),
                record.status,
                record.external_ref,
            ],
        )
        .map_err(|e| format!("record_mitigation: {e}"))?;
        Ok(())
    }

    async fn get_mitigation(&self, id: Uuid) -> PortResult<Option<MitigationRecord>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, incident_id, actuator, action_json, target, created_at, expires_at, status, external_ref
                 FROM active_mitigations WHERE id = ?1",
            )
            .map_err(|e| format!("prepare get_mitigation: {e}"))?;

        let mut rows = stmt
            .query(params![id.to_string()])
            .map_err(|e| format!("query get_mitigation: {e}"))?;
        match rows.next().map_err(|e| e.to_string())? {
            Some(row) => Ok(Some(row_to_mitigation(row)?)),
            None => Ok(None),
        }
    }

    async fn mark_mitigation_status(&self, id: Uuid, status: &str) -> PortResult<()> {
        let conn = self.lock_conn()?;
        conn.execute(
            "UPDATE active_mitigations SET status = ?1 WHERE id = ?2",
            params![status, id.to_string()],
        )
        .map_err(|e| format!("mark_mitigation_status: {e}"))?;
        Ok(())
    }

    async fn list_active_mitigations(&self, limit: usize) -> PortResult<Vec<MitigationRecord>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, incident_id, actuator, action_json, target, created_at, expires_at, status, external_ref
                 FROM active_mitigations
                 WHERE status = 'active'
                 ORDER BY created_at DESC
                 LIMIT ?1",
            )
            .map_err(|e| format!("prepare list_active_mitigations: {e}"))?;

        let mut rows = stmt
            .query(params![limit as i64])
            .map_err(|e| format!("query list_active_mitigations: {e}"))?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().map_err(|e| e.to_string())? {
            out.push(row_to_mitigation(row)?);
        }
        Ok(out)
    }

    async fn list_expired_mitigations(
        &self,
        now: DateTime<Utc>,
    ) -> PortResult<Vec<MitigationRecord>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, incident_id, actuator, action_json, target, created_at, expires_at, status, external_ref
                 FROM active_mitigations
                 WHERE status = 'active' AND expires_at <= ?1",
            )
            .map_err(|e| format!("prepare list_expired_mitigations: {e}"))?;

        let mut rows = stmt
            .query(params![now.to_rfc3339()])
            .map_err(|e| format!("query list_expired_mitigations: {e}"))?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().map_err(|e| e.to_string())? {
            out.push(row_to_mitigation(row)?);
        }
        Ok(out)
    }

    async fn record_budget_usage(&self, record: &BudgetRecord) -> PortResult<()> {
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO budget_ledger (
                id, timestamp, agent_name, model, estimated_cost_usd, tokens_in, tokens_out
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                record.id.to_string(),
                record.timestamp.to_rfc3339(),
                record.agent_name,
                record.model,
                record.estimated_cost_usd,
                record.tokens_in as i64,
                record.tokens_out as i64,
            ],
        )
        .map_err(|e| format!("record_budget_usage: {e}"))?;
        Ok(())
    }

    async fn sum_budget_since(&self, since: DateTime<Utc>) -> PortResult<f64> {
        let conn = self.lock_conn()?;
        let total: f64 = conn
            .query_row(
                "SELECT COALESCE(SUM(estimated_cost_usd), 0.0)
                 FROM budget_ledger
                 WHERE timestamp >= ?1",
                params![since.to_rfc3339()],
                |row| row.get(0),
            )
            .map_err(|e| format!("sum_budget_since: {e}"))?;
        Ok(total)
    }
}

fn row_to_mitigation(row: &rusqlite::Row<'_>) -> Result<MitigationRecord, String> {
    let id_s: String = row.get(0).map_err(|e| e.to_string())?;
    let inc_s: String = row.get(1).map_err(|e| e.to_string())?;
    let actuator: String = row.get(2).map_err(|e| e.to_string())?;
    let action_json: String = row.get(3).map_err(|e| e.to_string())?;
    let target: String = row.get(4).map_err(|e| e.to_string())?;
    let created_s: String = row.get(5).map_err(|e| e.to_string())?;
    let expires_s: String = row.get(6).map_err(|e| e.to_string())?;
    let status: String = row.get(7).map_err(|e| e.to_string())?;
    let external_ref: Option<String> = row.get(8).map_err(|e| e.to_string())?;

    Ok(MitigationRecord {
        id: Uuid::parse_str(&id_s).map_err(|e| format!("uuid: {e}"))?,
        incident_id: Uuid::parse_str(&inc_s).map_err(|e| format!("uuid: {e}"))?,
        actuator,
        action: serde_json::from_str(&action_json).map_err(|e| format!("action_json: {e}"))?,
        target,
        created_at: parse_dt(&created_s)?,
        expires_at: parse_dt(&expires_s)?,
        status,
        external_ref,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[tokio::test]
    async fn sqlite_store_persists_incidents_reputation_and_audit() {
        let store = SqliteStore::open_in_memory().unwrap();
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));

        let mut ev = SecurityEvent::new(Surface::Http, "honeypot", Severity::High, "canary_hit", "hit /.env");
        ev.client_ip = Some(ip);
        let inc = Incident::from_event("canary_hit", Severity::High, "Canary /.env hit", &ev);

        store.insert_incident(&inc).await.unwrap();
        let active = store
            .find_active_incident_by_key(Some(ip), "canary_hit")
            .await
            .unwrap()
            .expect("active incident should exist");
        assert_eq!(active.id, inc.id);

        store.coalesce_event(inc.id, &ev).await.unwrap().unwrap();
        let reloaded = store.get_incident(inc.id).await.unwrap().unwrap();
        assert_eq!(reloaded.event_count, 2);

        store.record_ip_hit(ip, true, 50, "canary /.env").await.unwrap();
        let rep = store.get_ip_reputation(ip).await.unwrap().unwrap();
        assert_eq!(rep.canary_hits, 1);
        assert_eq!(rep.score, 50);

        store
            .record_audit(&AuditEntry {
                id: Uuid::new_v4(),
                timestamp: Utc::now(),
                incident_id: Some(inc.id),
                actor: "correlator".into(),
                event: "incident_detected".into(),
                details_json: "{}".into(),
            })
            .await
            .unwrap();
        let audits = store.list_audit_entries(10).await.unwrap();
        assert_eq!(audits.len(), 1);
        assert!(store.list_expired_mitigations(Utc::now()).await.unwrap().is_empty());

        let now = Utc::now();
        let mit_id = Uuid::new_v4();
        let mit = MitigationRecord {
            id: mit_id,
            incident_id: inc.id,
            actuator: "mock".into(),
            action: dd_domain::ActionCommand::TempBanIp {
                ip,
                ttl_secs: 600,
                reason: "canary".into(),
            },
            target: ip.to_string(),
            created_at: now - chrono::Duration::seconds(120),
            expires_at: now - chrono::Duration::seconds(10),
            status: "active".into(),
            external_ref: Some("cf-rule-1".into()),
        };
        store.record_mitigation(&mit).await.unwrap();
        assert_eq!(store.list_active_mitigations(10).await.unwrap().len(), 1);
        assert_eq!(store.list_expired_mitigations(now).await.unwrap().len(), 1);

        store.mark_mitigation_status(mit_id, "expired").await.unwrap();
        assert!(store.list_active_mitigations(10).await.unwrap().is_empty());
        assert!(store.list_expired_mitigations(now).await.unwrap().is_empty());
        assert_eq!(store.get_mitigation(mit_id).await.unwrap().unwrap().status, "expired");

        store
            .record_budget_usage(&BudgetRecord {
                id: Uuid::new_v4(),
                timestamp: now,
                agent_name: "web-agent-hunter".into(),
                model: "gpt-4o-mini".into(),
                estimated_cost_usd: 0.015,
                tokens_in: 400,
                tokens_out: 120,
            })
            .await
            .unwrap();
        let spent = store
            .sum_budget_since(now - chrono::Duration::minutes(5))
            .await
            .unwrap();
        assert!((spent - 0.015).abs() < 1e-6);
    }

    fn new_incident() -> (Incident, SecurityEvent) {
        let mut ev = SecurityEvent::new(Surface::Http, "honeypot", Severity::High, "canary_hit", "hit");
        ev.client_ip = Some("198.51.100.77".parse().unwrap());
        let inc = Incident::from_event("canary_hit", Severity::High, "hit", &ev);
        (inc, ev)
    }

    #[tokio::test]
    async fn stale_reader_cannot_move_a_mitigated_incident_back() {
        let store = SqliteStore::open_in_memory().unwrap();
        let (inc, ev) = new_incident();
        store.insert_incident(&inc).await.unwrap();

        // The correlator picks the incident while it is still `detected`...
        let picked = store
            .find_active_incident_by_key(inc.client_ip, &inc.rule_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(picked.state, IncidentState::Detected);
        // ...the broker mitigates it...
        store.transition_incident(inc.id, IncidentState::AgentRunning).await.unwrap();
        store.transition_incident(inc.id, IncidentState::Mitigated).await.unwrap();
        // ...and only then the correlator adds its event.
        store.coalesce_event(picked.id, &ev).await.unwrap().unwrap();

        let stored = store.get_incident(inc.id).await.unwrap().unwrap();
        assert_eq!(stored.state, IncidentState::Mitigated);
        assert_eq!(stored.event_count, 2);

        // A whole-row overwrite is not possible either.
        assert!(store.insert_incident(&picked).await.is_err());
        assert_eq!(store.get_incident(inc.id).await.unwrap().unwrap(), stored);
    }

    #[tokio::test]
    async fn forbidden_moves_and_terminal_incidents_stay_unchanged() {
        let store = SqliteStore::open_in_memory().unwrap();
        let (inc, ev) = new_incident();
        store.insert_incident(&inc).await.unwrap();

        store.transition_incident(inc.id, IncidentState::Mitigated).await.unwrap();
        let after = store
            .transition_incident(inc.id, IncidentState::AgentRunning)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(after.state, IncidentState::Mitigated);

        store.transition_incident(inc.id, IncidentState::Closed).await.unwrap();
        assert!(store.coalesce_event(inc.id, &ev).await.unwrap().is_none());
        let stored = store.get_incident(inc.id).await.unwrap().unwrap();
        assert_eq!((stored.state, stored.event_count), (IncidentState::Closed, 1));

        let missing = Uuid::new_v4();
        assert!(store.coalesce_event(missing, &ev).await.unwrap().is_none());
        assert!(store
            .transition_incident(missing, IncidentState::Closed)
            .await
            .unwrap()
            .is_none());
    }

    #[test]
    fn concurrent_writers_on_one_file_lose_no_update() {
        const WRITERS: u64 = 4;
        const EVENTS: u64 = 50;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.db");
        let store = SqliteStore::open(&path).unwrap();
        let (inc, ev) = new_incident();
        let block_on = |f: std::pin::Pin<Box<dyn std::future::Future<Output = ()> + '_>>| {
            tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(f)
        };
        block_on(Box::pin(async { store.insert_incident(&inc).await.unwrap() }));

        // Each writer has its own connection, as separate processes do.
        std::thread::scope(|scope| {
            for writer in 0..WRITERS {
                let (path, ev, id) = (&path, &ev, inc.id);
                scope.spawn(move || {
                    let store = SqliteStore::open(path).unwrap();
                    block_on(Box::pin(async {
                        for n in 0..EVENTS {
                            store.coalesce_event(id, ev).await.unwrap().unwrap();
                            if writer == 0 && n == EVENTS / 2 {
                                store
                                    .transition_incident(id, IncidentState::Mitigated)
                                    .await
                                    .unwrap();
                            }
                        }
                    }));
                });
            }
        });

        block_on(Box::pin(async {
            let stored = store.get_incident(inc.id).await.unwrap().unwrap();
            assert_eq!(stored.event_count, 1 + WRITERS * EVENTS);
            assert_eq!(stored.state, IncidentState::Mitigated);
        }));
    }
}
