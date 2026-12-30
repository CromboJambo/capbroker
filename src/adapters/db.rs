//! DB query adapter (P2, spec §11): bounded reads against operator-
//! allowlisted user databases with schema-filtered delivery
//! (`RedactedOutput`, §5.2).
//!
//! Trust model: the allowlist file is operator-managed and owner-only (0600)
//! — same discipline as the vault (§9.1). It reveals database paths and
//! schema layout, so group/world-readable content refuses startup. Database
//! KEYS (never paths) appear in ops; the adapter resolves key → path through
//! the allowlist by exact match. Connections open `SQLITE_OPEN_READ_ONLY` —
//! a missing file is an error, never an accidental creation. Queries select
//! only allowlisted columns (never `SELECT *`) with the limit bound as a SQL
//! parameter; identifiers are charset-validated at the op layer AND matched
//! by exact equality against the allowlist, with quoting as a third layer.
//!
//! Delivery note: blobs are hex-encoded on the wire (lossless, no raw bytes
//! in JSON). Numeric/NULL/TEXT pass through as JSON scalars.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use rusqlite::{Connection, OpenFlags};
use serde::Deserialize;

use crate::error::CapbrokerError;
use crate::operation::{OpId, MAX_DB_QUERY_LIMIT};

/// Operator-managed allowlist: which database KEYS exist, which absolute
/// files they map to, and per table which columns are deliverable.
#[derive(Debug, Deserialize)]
pub struct DbAllowlist {
    pub databases: BTreeMap<String, DbEntry>,
}

#[derive(Debug, Deserialize)]
pub struct DbEntry {
    /// Absolute path to the SQLite file. Relative paths are refused at load
    /// (CWD-relative resolution is ambiguous and a confusion vector).
    pub path: PathBuf,
    /// table → deliverable columns, in allowlist order.
    pub tables: BTreeMap<String, Vec<String>>,
}

impl DbAllowlist {
    /// Load with §9.1-style enforcement: owner-only file, parseable content,
    /// absolute database paths, charset-safe identifiers throughout (they are
    /// quoted into SQL — the charset keeps quoting unambiguous).
    pub fn load(path: &Path) -> Result<Self, CapbrokerError> {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::metadata(path).map_err(|_| {
            CapbrokerError::Internal(format!("db allowlist {} does not exist", path.display()))
        })?;
        let mode = meta.permissions().mode();
        if mode & 0o077 != 0 {
            return Err(CapbrokerError::Internal(format!(
                "db allowlist {} is group/world accessible (mode {mode:o}); \
                 refusing to start — owner-only required (§9.1 discipline)",
                path.display()
            )));
        }
        let text = std::fs::read_to_string(path)
            .map_err(|e| CapbrokerError::Internal(format!("db allowlist unreadable: {e}")))?;
        let allowlist: Self = serde_json::from_str(&text).map_err(|e| {
            CapbrokerError::Internal(format!(
                "db allowlist {} is not valid config: {e}",
                path.display()
            ))
        })?;

        // Content validation — fail closed at startup, not at query time.
        for (name, entry) in &allowlist.databases {
            crate::operation::check_identifier(name, "database key")
                .map_err(CapbrokerError::Internal)?;
            if !entry.path.is_absolute() {
                return Err(CapbrokerError::Internal(format!(
                    "db allowlist: database '{name}' path must be absolute"
                )));
            }
            for (table, columns) in &entry.tables {
                crate::operation::check_identifier(table, "table key")
                    .map_err(CapbrokerError::Internal)?;
                if columns.is_empty() {
                    return Err(CapbrokerError::Internal(format!(
                        "db allowlist: table '{name}.{table}' has an empty column set"
                    )));
                }
                for col in columns {
                    crate::operation::check_identifier(col, "column")
                        .map_err(CapbrokerError::Internal)?;
                }
            }
        }
        Ok(allowlist)
    }
}

/// One filtered result set. `columns` is the allowlisted subset in allowlist
/// order — never `SELECT *`. Values are JSON scalars; blobs are hex-encoded.
#[derive(Debug, Clone, PartialEq)]
pub struct QueryRows {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<serde_json::Value>>,
}

#[derive(Debug)]
pub struct DbAdapter {
    allowlist: Option<DbAllowlist>,
}

impl DbAdapter {
    /// `None` allowlist = fail-closed: every query denied with a clear reason.
    /// A present-but-bad allowlist is a startup error (§9.1 discipline), not
    /// a silent degradation.
    pub fn new(allowlist_path: Option<PathBuf>) -> Result<Self, CapbrokerError> {
        match allowlist_path {
            Some(p) => Ok(Self {
                allowlist: Some(DbAllowlist::load(&p)?),
            }),
            None => Ok(Self { allowlist: None }),
        }
    }

    /// Whether an allowlist is configured (startup logging).
    pub fn is_configured(&self) -> bool {
        self.allowlist.is_some()
    }

    /// Execute a `DbQuery` against the allowlisted database. Read-only,
    /// column-filtered, limit-bounded. This handler is exercised by unit
    /// tests; wire delivery (the `RedactedOutput` data field) lands with the
    /// approval-resolution flow — until then declares pend at the gate and
    /// no db_query capability can exist.
    pub fn query(&self, op: &OpId) -> Result<QueryRows, CapbrokerError> {
        let OpId::DbQuery {
            database,
            table,
            limit,
        } = op
        else {
            return Err(CapbrokerError::Denied(
                "db adapter received a non-DbQuery op".into(),
            ));
        };
        // Limit re-checked here regardless of the op payload (defense in
        // depth — op.validate() already rejected out-of-bounds at declare).
        if *limit < 1 || *limit > MAX_DB_QUERY_LIMIT {
            return Err(CapbrokerError::Denied(format!(
                "query limit {limit} out of bounds [1, {MAX_DB_QUERY_LIMIT}]"
            )));
        }
        let allowlist = self.allowlist.as_ref().ok_or_else(|| {
            CapbrokerError::Denied(
                "no db allowlist configured; db_query denied (fail-closed)".into(),
            )
        })?;
        let entry = allowlist.databases.get(database).ok_or_else(|| {
            CapbrokerError::NotFound(format!("database '{database}' not in allowlist"))
        })?;
        let columns = entry.tables.get(table).ok_or_else(|| {
            CapbrokerError::NotFound(format!(
                "table '{table}' not allowlisted for database '{database}'"
            ))
        })?;

        // Identifiers: charset-validated at the op layer, exact-matched
        // against the allowlist here, quoted into SQL as a third layer.
        let col_list = columns
            .iter()
            .map(|c| format!("\"{c}\""))
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!("SELECT {col_list} FROM \"{table}\" LIMIT ?1");

        // READ_ONLY open: a missing or unreadable file is an error, never a
        // creation. Never use bare Connection::open here.
        let conn = Connection::open_with_flags(&entry.path, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|_| {
                CapbrokerError::Adapter(format!(
                    "cannot open database '{database}' read-only at {path}",
                    path = entry.path.display()
                ))
            })?;
        let mut stmt = conn.prepare(&sql).map_err(|e| {
            CapbrokerError::Adapter(format!(
                "query preparation failed for '{database}.{table}': {e}"
            ))
        })?;
        let mut rows_out = Vec::new();
        let mapped = stmt
            .query_map([i64::from(*limit)], |row| {
                let mut out = Vec::with_capacity(columns.len());
                for i in 0..columns.len() {
                    out.push(to_json(row.get::<_, rusqlite::types::Value>(i)?));
                }
                Ok(out)
            })
            .map_err(|e| CapbrokerError::Adapter(format!("query execution failed: {e}")))?;
        for row in mapped {
            rows_out
                .push(row.map_err(|e| CapbrokerError::Adapter(format!("row read failed: {e}")))?);
        }
        Ok(QueryRows {
            columns: columns.clone(),
            rows: rows_out,
        })
    }
}

/// SQLite value → JSON scalar. Blobs are hex-encoded (lossless; raw bytes
/// never ride the wire in P2).
fn to_json(v: rusqlite::types::Value) -> serde_json::Value {
    match v {
        rusqlite::types::Value::Null => serde_json::Value::Null,
        rusqlite::types::Value::Integer(i) => serde_json::json!(i),
        rusqlite::types::Value::Real(r) => serde_json::json!(r),
        rusqlite::types::Value::Text(t) => serde_json::Value::String(t),
        rusqlite::types::Value::Blob(b) => serde_json::Value::String(hex::encode(b)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_db(dir: &Path) -> PathBuf {
        let db_path = dir.join("groceries.sqlite");
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE items (name TEXT, quantity INTEGER, note TEXT);
             INSERT INTO items VALUES ('milk', 2, 'full-fat');
             INSERT INTO items VALUES ('bread', 1, NULL);",
        )
        .unwrap();
        drop(conn);
        db_path
    }

    fn allowlist_file(dir: &Path, db_path: &Path) -> PathBuf {
        let p = dir.join("allowlist.json");
        std::fs::write(
            &p,
            serde_json::json!({
                "databases": {
                    "groceries": {
                        "path": db_path,
                        "tables": { "items": ["name", "quantity"] }
                    }
                }
            })
            .to_string(),
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        p
    }

    fn query_op(database: &str, table: &str, limit: u32) -> OpId {
        OpId::DbQuery {
            database: database.into(),
            table: table.into(),
            limit,
        }
    }

    #[test]
    fn test_query_returns_only_allowlisted_columns() {
        let dir = tempfile::tempdir().unwrap();
        let db = fixture_db(dir.path());
        let al = allowlist_file(dir.path(), &db);
        let adapter = DbAdapter::new(Some(al)).unwrap();

        let rows = adapter.query(&query_op("groceries", "items", 10)).unwrap();
        assert_eq!(rows.columns, vec!["name", "quantity"]);
        assert_eq!(rows.rows.len(), 2);
        assert_eq!(
            rows.rows[0],
            vec![serde_json::json!("milk"), serde_json::json!(2)]
        );
        assert_eq!(
            rows.rows[1],
            vec![serde_json::json!("bread"), serde_json::json!(1)]
        );
        // The non-allowlisted `note` column never appears — schema filtering
        // is structural (explicit column list), not post-hoc redaction.
    }

    #[test]
    fn test_limit_is_enforced_as_bound_parameter() {
        let dir = tempfile::tempdir().unwrap();
        let db = fixture_db(dir.path());
        let al = allowlist_file(dir.path(), &db);
        let adapter = DbAdapter::new(Some(al)).unwrap();

        let rows = adapter.query(&query_op("groceries", "items", 1)).unwrap();
        assert_eq!(rows.rows.len(), 1);
    }

    #[test]
    fn test_unallowlisted_table_denied() {
        let dir = tempfile::tempdir().unwrap();
        let db = fixture_db(dir.path());
        let al = allowlist_file(dir.path(), &db);
        let adapter = DbAdapter::new(Some(al)).unwrap();

        let err = adapter
            .query(&query_op("groceries", "secrets", 10))
            .unwrap_err();
        assert!(matches!(err, CapbrokerError::NotFound(_)), "{err}");
    }

    #[test]
    fn test_unknown_database_denied() {
        let dir = tempfile::tempdir().unwrap();
        let db = fixture_db(dir.path());
        let al = allowlist_file(dir.path(), &db);
        let adapter = DbAdapter::new(Some(al)).unwrap();

        let err = adapter
            .query(&query_op("payroll", "items", 10))
            .unwrap_err();
        assert!(matches!(err, CapbrokerError::NotFound(_)), "{err}");
    }

    #[test]
    fn test_no_allowlist_fail_closed() {
        let adapter = DbAdapter::new(None).unwrap();
        assert!(!adapter.is_configured());
        let err = adapter
            .query(&query_op("groceries", "items", 10))
            .unwrap_err();
        assert!(matches!(err, CapbrokerError::Denied(_)), "{err}");
    }

    #[test]
    fn test_limit_bounds_rechecked_at_adapter() {
        // Op payloads bypassing validate() (constructed directly) must still
        // be rejected — the adapter does not trust its input.
        let dir = tempfile::tempdir().unwrap();
        let db = fixture_db(dir.path());
        let al = allowlist_file(dir.path(), &db);
        let adapter = DbAdapter::new(Some(al)).unwrap();

        assert!(adapter.query(&query_op("groceries", "items", 0)).is_err());
        assert!(adapter
            .query(&query_op("groceries", "items", MAX_DB_QUERY_LIMIT + 1))
            .is_err());
    }

    #[test]
    fn test_world_readable_allowlist_refused() {
        let dir = tempfile::tempdir().unwrap();
        let db = fixture_db(dir.path());
        let al = allowlist_file(dir.path(), &db);
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&al, std::fs::Permissions::from_mode(0o644)).unwrap();

        let err = DbAdapter::new(Some(al)).unwrap_err();
        assert!(err.to_string().contains("group/world accessible"), "{err}");
    }

    #[test]
    fn test_relative_db_path_refused_at_load() {
        let dir = tempfile::tempdir().unwrap();
        let al = dir.path().join("allowlist.json");
        std::fs::write(
            &al,
            serde_json::json!({
                "databases": { "groceries": { "path": "relative.sqlite", "tables": { "items": ["name"] } } }
            })
            .to_string(),
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&al, std::fs::Permissions::from_mode(0o600)).unwrap();

        let err = DbAdapter::new(Some(al)).unwrap_err();
        assert!(err.to_string().contains("absolute"), "{err}");
    }

    #[test]
    fn test_missing_db_file_fails_closed_without_creating() {
        let dir = tempfile::tempdir().unwrap();
        let ghost = dir.path().join("ghost.sqlite");
        let al = allowlist_file(dir.path(), &ghost);
        let adapter = DbAdapter::new(Some(al)).unwrap();

        assert!(adapter.query(&query_op("groceries", "items", 10)).is_err());
        // READ_ONLY open must never materialize the file.
        assert!(!ghost.exists());
    }

    #[test]
    fn test_wrong_adapter_for_op_denied() {
        let adapter = DbAdapter::new(None).unwrap();
        let prove = OpId::VaultProve {
            secret_name: "x".into(),
        };
        assert!(adapter.query(&prove).is_err());
    }
}
