//! Configuration module for PDT

use crate::auth::config::AuthConfig;
use anyhow::{Context, Result};
use std::collections::HashMap;
use std::env;

/// Server configuration
#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub host: String,
    pub port: u16,
}

/// Database configuration
#[derive(Debug, Clone)]
pub struct DatabaseConfig {
    pub url: String,
    pub username: String,
    pub password: String,
    pub database: String,
    pub tls: bool,
    pub tls_allow_invalid: bool,
}

impl DatabaseConfig {
    /// Build MongoDB connection string with authentication and TLS
    pub fn connection_string(&self) -> String {
        let mut conn = format!("{}/?authSource=admin", self.url.trim_end_matches('/'));

        if self.tls {
            conn.push_str("&tls=true");
            if self.tls_allow_invalid {
                conn.push_str("&tlsAllowInvalidCertificates=true");
            }
        }

        conn
    }
}

/// Cedar authorization configuration
#[derive(Debug, Clone)]
pub struct CedarConfig {
    pub enabled: bool,
    pub policy_path: String,
    pub schema_path: String,
    pub validate_on_load: bool,
    pub default_decision: String,
    /// Optional URL of a remote policy store endpoint.
    /// When set, policies are fetched from this URL at startup.
    pub policy_store_url: Option<String>,
    /// Optional Bearer token for the policy store endpoint.
    pub policy_store_token: Option<String>,
}

impl Default for CedarConfig {
    fn default() -> Self {
        Self {
            enabled: env::var("CEDAR_ENABLED")
                .unwrap_or_else(|_| "false".to_string())
                .parse()
                .unwrap_or(false),
            policy_path: env::var("CEDAR_POLICY_PATH").unwrap_or_else(|_| "./policies".to_string()),
            schema_path: env::var("CEDAR_SCHEMA_PATH")
                .unwrap_or_else(|_| "./policies/schema.cedarschema".to_string()),
            validate_on_load: env::var("CEDAR_VALIDATE_ON_LOAD")
                .unwrap_or_else(|_| "true".to_string())
                .parse()
                .unwrap_or(true),
            default_decision: env::var("CEDAR_DEFAULT_DECISION")
                .unwrap_or_else(|_| "deny".to_string()),
            policy_store_url: env::var("CEDAR_POLICY_STORE_URL").ok(),
            policy_store_token: env::var("CEDAR_POLICY_STORE_TOKEN").ok(),
        }
    }
}

/// Convert PDT's CedarConfig to PEP's CedarConfig, injecting embedded policies.
impl From<CedarConfig> for pep::cedar::CedarConfig {
    fn from(config: CedarConfig) -> Self {
        use std::path::PathBuf;
        Self {
            policy_path: PathBuf::from(&config.policy_path),
            schema_path: Some(PathBuf::from(&config.schema_path)),
            entities_path: None,
            default_decision: match config.default_decision.as_str() {
                "allow" => pep::cedar::config::DefaultDecision::Allow,
                _ => pep::cedar::config::DefaultDecision::Deny,
            },
            validate_on_load: config.validate_on_load,
            policy_store_url: config.policy_store_url,
            policy_store_token: config.policy_store_token,
            embedded_policy: Some(include_str!("../policies/rbac.cedar")),
            embedded_schema: Some(include_str!("../policies/schema.cedarschema")),
        }
    }
}

/// Database backend type
#[derive(Debug, Clone, PartialEq)]
pub enum DatabaseBackend {
    Mongodb,
    #[cfg(feature = "sqlite-backend")]
    Sqlite,
}

impl Default for DatabaseBackend {
    fn default() -> Self {
        DatabaseBackend::Mongodb
    }
}

/// Main application configuration
#[derive(Debug, Clone)]
pub struct Config {
    pub server: ServerConfig,
    pub database: DatabaseConfig,
    pub database_backend: DatabaseBackend,
    #[cfg(feature = "sqlite-backend")]
    pub sqlite_path: String,
    pub auth: AuthConfig,
    pub cedar: CedarConfig,
    /// Bootstrap principals (token subs) seeded into EVERY store's
    /// instance-admins group at store open (CPO ruling on defect
    /// c0c606c6, 2026-11-02: option (b) — the DESIGNED seed mechanism;
    /// an empty admin group at boot is born-invisible governance).
    /// Parsed from PDT_SEED_INSTANCE_ADMINS (comma-separated). Empty by
    /// default — no env, no seed, zero behavior change.
    pub seed_instance_admins: Vec<String>,
    /// R4 (ADD610), pdt v0.3.97: THE KIND-SCOPED DIRECTORY WRITERS — the
    /// service principals allowed to write directory entries of each kind
    /// (`agent=<thq's sub>,…;human=<tocpi's sub>,…;service=…`). Parsed from
    /// PDT_DIRECTORY_WRITERS — the identity lane's conf (the same drop-in
    /// that carries PDT_SEED_INSTANCE_ADMINS). Empty by default: no env, no
    /// declared writer, and the directory upsert gate REFUSES EVERY WRITER
    /// (fail-closed — a gate with no declared principals refuses everyone,
    /// never no one; paydar's addition at ADD610). A malformed segment is
    /// skipped LOUD at boot: a typo'd declaration refuses ITS writer (the
    /// safe direction) and the operator reads why; never a boot refusal.
    pub directory_writers: HashMap<String, Vec<String>>,
    /// RULING BN (nghr 2c2a2c28, ADD615), pdt v0.3.100: THE DECLARED
    /// INSTANCE PROVISIONERS — the principals admitted to
    /// `POST /api/instances/{id}/provision` (a provisioner is a PRINCIPAL,
    /// not a directory kind: a FLAT list, a DIFFERENT variable from
    /// PDT_DIRECTORY_WRITERS — two authorities in one variable is a widening
    /// dressed as a saving). Parsed from PDT_INSTANCE_PROVISIONERS
    /// (comma-separated subs). Empty by default: no env, no declared
    /// provisioner, and the gate REFUSES EVERY CALLER (fail-closed — the
    /// same law as the directory gate). A segment carrying the R4 kind
    /// grammar (`kind=sub`) is the one confusion worth naming: skipped
    /// LOUD at boot pointing at the right variable; never a boot refusal.
    pub instance_provisioners: Vec<String>,
    /// RULING BN (B) → (α) (nghr 2c2a2c28, ADD616/ADD617), pdt v0.3.102:
    /// THE DECLARED INSTANCE DELETERS — the principals admitted to
    /// `DELETE /api/instances/{id}` (the provision gate's TWIN: a FLAT
    /// list of principals, a DIFFERENT variable from
    /// PDT_INSTANCE_PROVISIONERS — a declared provisioner is not thereby a
    /// deleter; two authorities in one variable is a widening dressed as a
    /// saving). Parsed from PDT_INSTANCE_DELETERS (comma-separated subs).
    /// Empty by default: no env, no declared deleter, and the gate REFUSES
    /// EVERY NON-ADMIN CALLER (fail-closed; the platform-admin path stands
    /// beside the list — ADD616 (α)·1). A segment carrying the R4 kind grammar
    /// (`kind=sub`) is skipped LOUD at boot naming ITS variable; never a
    /// boot refusal.
    pub instance_deleters: Vec<String>,
    /// THE ROUTE STATEMENT BUDGET (ADD596, the CPO's ruling 2026-12-27 —
    /// the orphan class's cure, shape (a) ONLY): the staleness route's
    /// COUNT/MAX statement installs a sqlite progress handler that
    /// interrupts it once elapsed exceeds this budget; the aborted probe
    /// answers the TIMEOUT class WITH a body naming the budget, the
    /// elapsed time and the statement class — never a 200-with-empty (the
    /// lying empty), never a body-less 5xx (the silent class). A quiet/
    /// fast store answers byte-identically to the pre-cut wire (the
    /// disclosure IFF the cut). Data, not in code: the budget's HOME is
    /// this key, so the owner can move it without a build. DEFAULT 6,000
    /// ms — a quarter under payam's 8,000-ms member deadline (the margin
    /// buys the handler's opcode-granular abort latency, the route's own
    /// answer assembly + transit, and the client's remaining budget for
    /// its other round-1 members). `0` = unbounded (the pre-cut
    /// behaviour — the operator's escape hatch).
    pub staleness_statement_budget_ms: u64,
}

/// The route statement budget's parser — ONE home for the default and the
/// refusal, so the config load and its pin read the same code (data, not
/// in code: the number lives here, never at a statement site).
pub fn parse_staleness_statement_budget_ms(raw: Option<&str>) -> Result<u64> {
    match raw {
        None => Ok(DEFAULT_STALENESS_STATEMENT_BUDGET_MS),
        Some(text) => text
            .trim()
            .parse::<u64>()
            .context("Invalid PDT_STALENESS_STATEMENT_BUDGET_MS"),
    }
}

/// The route statement budget's default (ADD596): 6,000 ms — a quarter
/// under payam's 8,000-ms member deadline.
pub const DEFAULT_STALENESS_STATEMENT_BUDGET_MS: u64 = 6_000;

/// R4 (ADD610): the directory writers' parser — ONE home for the grammar
/// (`kind=sub,sub;kind=sub`), so the config load and its pin read the same
/// code. Returns the kind → principals map AND the segments it could not
/// read (the loader warns on them — loud, never a boot refusal). Empty
/// subs under a kind are dropped; an empty kind is a malformed segment.
pub fn parse_directory_writers(raw: &str) -> (HashMap<String, Vec<String>>, Vec<String>) {
    let mut writers: HashMap<String, Vec<String>> = HashMap::new();
    let mut skipped = Vec::new();
    for segment in raw.split(';') {
        let segment = segment.trim();
        if segment.is_empty() {
            continue;
        }
        match segment.split_once('=') {
            Some((kind, subs)) if !kind.trim().is_empty() => {
                let list = writers.entry(kind.trim().to_string()).or_default();
                for sub in subs.split(',') {
                    let sub = sub.trim();
                    if !sub.is_empty() && !list.iter().any(|s| s == sub) {
                        list.push(sub.to_string());
                    }
                }
            }
            _ => skipped.push(segment.to_string()),
        }
    }
    (writers, skipped)
}

/// RULING BN (ADD615), pdt v0.3.100: the instance provisioners' parser —
/// ONE home for the FLAT list (`sub,sub,…`), so the config load and its pin
/// read the same code. Trimmed, empty segments dropped, deduplicated in
/// declaration order. A segment that carries `=` (the R4 kind grammar
/// written into the wrong variable) is returned as skipped — the loader
/// names the confusion at boot, loud.
pub fn parse_instance_provisioners(raw: &str) -> (Vec<String>, Vec<String>) {
    parse_flat_principal_list(raw)
}

/// RULING BN (B) → (α) (ADD616/ADD617), pdt v0.3.102: the instance
/// deleters' parser — the provisioner parser's twin over the SAME flat-list
/// grammar (one home for the shape; the VARIABLE is the authority, and each
/// loader names its own at boot).
pub fn parse_instance_deleters(raw: &str) -> (Vec<String>, Vec<String>) {
    parse_flat_principal_list(raw)
}

/// The FLAT principal list's grammar, shared by every declared-principal
/// variable (provisioners · deleters): trimmed, empty segments dropped,
/// deduplicated in declaration order; a segment carrying `=` is returned
/// as skipped — never admitted as a principal named `kind=sub`.
fn parse_flat_principal_list(raw: &str) -> (Vec<String>, Vec<String>) {
    let mut provisioners: Vec<String> = Vec::new();
    let mut skipped = Vec::new();
    for segment in raw.split(',') {
        let segment = segment.trim();
        if segment.is_empty() {
            continue;
        }
        if segment.contains('=') {
            skipped.push(segment.to_string());
            continue;
        }
        if !provisioners.iter().any(|p| p == segment) {
            provisioners.push(segment.to_string());
        }
    }
    (provisioners, skipped)
}

impl Config {
    /// The staleness route's statement budget as a duration — `None` =
    /// unbounded (the pre-cut behaviour; `PDT_STALENESS_STATEMENT_BUDGET_MS=0`).
    pub fn staleness_statement_budget(&self) -> Option<std::time::Duration> {
        (self.staleness_statement_budget_ms > 0)
            .then(|| std::time::Duration::from_millis(self.staleness_statement_budget_ms))
    }

    /// R4 (ADD610): the declared directory writers by kind — the upsert
    /// gate's input. Empty = the gate refuses every writer (fail-closed).
    pub fn directory_writers(&self) -> &HashMap<String, Vec<String>> {
        &self.directory_writers
    }

    /// RULING BN (ADD615): the declared instance provisioners — the
    /// provision gate's input. Empty = the gate refuses every caller
    /// (fail-closed).
    pub fn instance_provisioners(&self) -> &[String] {
        &self.instance_provisioners
    }

    /// RULING BN (B) → (α): the declared instance deleters — the delete
    /// gate's input. Empty = the gate refuses every caller (fail-closed).
    pub fn instance_deleters(&self) -> &[String] {
        &self.instance_deleters
    }
}

impl Config {
    /// Load configuration from environment variables
    pub fn from_env() -> Result<Self> {
        let cedar = CedarConfig::default();

        let database_backend = match env::var("PDT_DB_BACKEND")
            .unwrap_or_else(|_| "mongodb".to_string())
            .to_lowercase()
            .as_str()
        {
            #[cfg(feature = "sqlite-backend")]
            "sqlite" => DatabaseBackend::Sqlite,
            _ => DatabaseBackend::Mongodb,
        };

        Ok(Config {
            server: ServerConfig {
                host: env::var("PDT_HOST").unwrap_or_else(|_| "127.0.0.1".to_string()),
                port: env::var("PDT_PORT")
                    .unwrap_or_else(|_| "8080".to_string())
                    .parse()
                    .context("Invalid PDT_PORT")?,
            },
            database: DatabaseConfig {
                url: env::var("DOCUMENTDB_URL").unwrap_or_default(),
                username: env::var("DOCUMENTDB_USERNAME").unwrap_or_default(),
                password: env::var("DOCUMENTDB_PASSWORD").unwrap_or_default(),
                database: env::var("DOCUMENTDB_DATABASE").unwrap_or_default(),
                tls: env::var("DOCUMENTDB_TLS")
                    .unwrap_or_else(|_| "false".to_string())
                    .parse()
                    .unwrap_or(false),
                tls_allow_invalid: env::var("DOCUMENTDB_TLS_ALLOW_INVALID")
                    .unwrap_or_else(|_| "false".to_string())
                    .parse()
                    .unwrap_or(false),
            },
            database_backend,
            #[cfg(feature = "sqlite-backend")]
            sqlite_path: env::var("SQLITE_PATH").unwrap_or_else(|_| "pdt.db".to_string()),
            auth: AuthConfig {
                enabled: env::var("AUTH_ENABLED")
                    .unwrap_or_else(|_| "true".to_string())
                    .parse()
                    .unwrap_or(true),
                issuer_url: env::var("AUTH_ISSUER_URL")
                    .unwrap_or_else(|_| "http://localhost:8080".to_string()),
                expected_audience: env::var("AUTH_AUDIENCE").ok(),
                dev_mode: env::var("AUTH_DEV_MODE")
                    .unwrap_or_else(|_| "false".to_string())
                    .parse()
                    .unwrap_or(false),
                userinfo_url: env::var("AUTH_USERINFO_URL").ok(),
                trusted_issuers: AuthConfig::parse_trusted_issuers(
                    env::var("AUTH_TRUSTED_ISSUERS").ok(),
                ),
            },
            cedar,
            seed_instance_admins: env::var("PDT_SEED_INSTANCE_ADMINS")
                .unwrap_or_default()
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect(),
            directory_writers: {
                let (writers, skipped) =
                    parse_directory_writers(&env::var("PDT_DIRECTORY_WRITERS").unwrap_or_default());
                for segment in &skipped {
                    // LOUD, never a boot refusal: the malformed segment
                    // refuses its own writer (the safe direction) and the
                    // operator reads why at the boot.
                    tracing::warn!(
                        segment,
                        "PDT_DIRECTORY_WRITERS: a malformed segment was skipped (expected kind=sub,sub)"
                    );
                }
                writers
            },
            instance_provisioners: {
                // RULING BN (ADD615): the FLAT provisioner list. The one
                // confusion worth a name: the R4 kind grammar written here
                // would be a second authority in the wrong variable.
                let (provisioners, skipped) = parse_instance_provisioners(
                    &env::var("PDT_INSTANCE_PROVISIONERS").unwrap_or_default(),
                );
                for segment in &skipped {
                    tracing::warn!(
                        segment,
                        "PDT_INSTANCE_PROVISIONERS: a segment carrying '=' was skipped — this is the FLAT provisioner list (sub,sub); the kind grammar belongs in PDT_DIRECTORY_WRITERS"
                    );
                }
                provisioners
            },
            instance_deleters: {
                // RULING BN (B) → (α): the FLAT deleter list — the same
                // grammar, its OWN variable; the loader names ITS variable.
                let (deleters, skipped) =
                    parse_instance_deleters(&env::var("PDT_INSTANCE_DELETERS").unwrap_or_default());
                for segment in &skipped {
                    tracing::warn!(
                        segment,
                        "PDT_INSTANCE_DELETERS: a segment carrying '=' was skipped — this is the FLAT deleter list (sub,sub); the kind grammar belongs in PDT_DIRECTORY_WRITERS"
                    );
                }
                deleters
            },
            staleness_statement_budget_ms: parse_staleness_statement_budget_ms(
                env::var("PDT_STALENESS_STATEMENT_BUDGET_MS")
                    .ok()
                    .as_deref(),
            )?,
        })
    }
}

#[cfg(test)]
mod statement_budget_tests {
    use super::*;

    /// ADD596: the budget's HOME is the config key — the default is
    /// 6,000 ms, the wire's letter is parsed where the statement runs,
    /// and a malformed value refuses the boot loud (never a silent
    /// unbounded probe). `0` is the documented unbounded escape.
    #[test]
    fn the_statement_budget_default_is_6000_ms() {
        assert_eq!(
            parse_staleness_statement_budget_ms(None).expect("default parses"),
            6_000
        );
    }

    #[test]
    fn the_statement_budget_parses_the_operator_value() {
        assert_eq!(
            parse_staleness_statement_budget_ms(Some(" 4500 ")).expect("value parses"),
            4_500
        );
    }

    #[test]
    fn the_statement_budget_zero_is_the_unbounded_escape() {
        assert_eq!(
            parse_staleness_statement_budget_ms(Some("0")).expect("zero parses"),
            0
        );
    }

    #[test]
    fn the_statement_budget_malformed_refuses_loud() {
        let err = parse_staleness_statement_budget_ms(Some("six-thousand"))
            .expect_err("a non-number never becomes a silent budget");
        assert!(
            err.to_string()
                .contains("PDT_STALENESS_STATEMENT_BUDGET_MS"),
            "the refusal names the key: {err}"
        );
    }

    /// The duration view: the config's ONE conversion site — a positive
    /// budget is a duration, `0` is None (unbounded, the pre-cut wire).
    #[test]
    fn the_budget_duration_view_maps_zero_to_unbounded() {
        let mut config = Config {
            server: ServerConfig {
                host: "127.0.0.1".to_string(),
                port: 8080,
            },
            database: DatabaseConfig {
                url: String::new(),
                username: String::new(),
                password: String::new(),
                database: String::new(),
                tls: false,
                tls_allow_invalid: false,
            },
            database_backend: DatabaseBackend::Mongodb,
            // The sqlite-path field exists only under the sqlite-backend
            // feature — the suite's `--all-features` form (the honest one,
            // L71) carries it; the plain form does not.
            #[cfg(feature = "sqlite-backend")]
            sqlite_path: String::new(),
            auth: AuthConfig::default(),
            cedar: CedarConfig::default(),
            seed_instance_admins: Vec::new(),
            directory_writers: HashMap::new(),
            instance_provisioners: Vec::new(),
            instance_deleters: Vec::new(),
            staleness_statement_budget_ms: 0,
        };
        assert!(config.staleness_statement_budget().is_none());
        config.staleness_statement_budget_ms = 6_000;
        assert_eq!(
            config.staleness_statement_budget(),
            Some(std::time::Duration::from_millis(6_000))
        );
    }
}

#[cfg(test)]
mod directory_writers_tests {
    use super::*;

    fn map(pairs: &[(&str, &[&str])]) -> HashMap<String, Vec<String>> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.iter().map(|s| s.to_string()).collect()))
            .collect()
    }

    /// R4 (ADD610): NO ENV = NO DECLARED WRITER — the empty map, and nothing
    /// to warn about (the gate then refuses every writer; fail-closed).
    #[test]
    fn an_empty_declaration_is_an_empty_map() {
        let (writers, skipped) = parse_directory_writers("");
        assert!(writers.is_empty());
        assert!(
            skipped.is_empty(),
            "nothing malformed in an empty declaration"
        );
        let (writers, skipped) = parse_directory_writers("  ;  ;");
        assert!(writers.is_empty());
        assert!(skipped.is_empty());
    }

    /// THE GRAMMAR: `kind=sub,sub;kind=sub` — whitespace trimmed, a kind
    /// declared in two segments accumulates, duplicates never double.
    #[test]
    fn the_grammar_is_kind_subs_semicolon_kind_subs() {
        let (writers, skipped) = parse_directory_writers(
            "human=tocpi-svc; agent = thq-svc , thq-svc-2 ;human=tocpi-svc",
        );
        assert!(skipped.is_empty());
        assert_eq!(
            writers,
            map(&[
                ("human", &["tocpi-svc"]),
                ("agent", &["thq-svc", "thq-svc-2"]),
            ])
        );
    }

    /// A MALFORMED SEGMENT is skipped and NAMED (the loader warns on it):
    /// a kind without `=`, a bare principal, an empty kind. Its writer is
    /// refused (the safe direction) and the operator reads why.
    #[test]
    fn a_malformed_segment_is_skipped_and_named() {
        let (writers, skipped) =
            parse_directory_writers("human=tocpi-svc;agent;=nobody;service=;human");
        // `service=` (in this input) is a WELL-FORMED empty declaration — the
        // kind exists with no writer → every caller refused for it.
        assert_eq!(writers, map(&[("human", &["tocpi-svc"]), ("service", &[])]));
        assert_eq!(
            skipped,
            vec![
                "agent".to_string(),
                "=nobody".to_string(),
                "human".to_string()
            ]
        );
        // `service=` with no subs is a WELL-FORMED empty declaration: the
        // kind exists with no writer → every caller refused for it.
        let (writers, _) = parse_directory_writers("service=");
        assert_eq!(writers.get("service"), Some(&vec![]));
    }

    /// The accessor hands the SAME map the loader built (the gate reads the
    /// config's value, never a second parse).
    #[test]
    fn the_accessor_is_the_loaded_map() {
        let config = Config {
            server: ServerConfig {
                host: "127.0.0.1".to_string(),
                port: 8080,
            },
            database: DatabaseConfig {
                url: String::new(),
                username: String::new(),
                password: String::new(),
                database: String::new(),
                tls: false,
                tls_allow_invalid: false,
            },
            database_backend: DatabaseBackend::Mongodb,
            #[cfg(feature = "sqlite-backend")]
            sqlite_path: String::new(),
            auth: AuthConfig::default(),
            cedar: CedarConfig::default(),
            seed_instance_admins: Vec::new(),
            directory_writers: parse_directory_writers("human=tocpi-svc").0,
            instance_provisioners: parse_instance_provisioners("tocpi-svc").0,
            instance_deleters: parse_instance_deleters("thq-svc").0,
            staleness_statement_budget_ms: 0,
        };
        assert_eq!(
            config.directory_writers().get("human"),
            Some(&vec!["tocpi-svc".to_string()])
        );
    }
}

#[cfg(test)]
mod instance_provisioners_tests {
    use super::*;

    /// RULING BN (i): the FLAT list — trimmed, empties dropped, deduped in
    /// order; the gate's input is a set of PRINCIPALS.
    #[test]
    fn the_flat_list_trims_drops_empties_and_dedups_in_order() {
        assert_eq!(parse_instance_provisioners(""), (vec![], vec![]));
        assert_eq!(parse_instance_provisioners("  , ,"), (vec![], vec![]));
        let (list, skipped) = parse_instance_provisioners(" svc-a , svc-b,,svc-a ");
        assert_eq!(list, vec!["svc-a", "svc-b"]);
        assert!(skipped.is_empty(), "no malformed segment: {skipped:?}");
    }

    /// The one confusion worth a name: the R4 kind grammar written into the
    /// provisioner variable is a second authority in the wrong variable —
    /// skipped and REPORTED (the loader warns), never silently admitted as
    /// a principal named "kind=sub".
    #[test]
    fn the_r4_kind_grammar_is_skipped_and_reported() {
        // A ';' is NOT a separator here: the whole `svc-a;human=tocpi-svc`
        // is ONE segment — and it carries '=', so it is skipped whole and
        // reported whole (never split into a bogus "svc-a" admission).
        let (list, skipped) = parse_instance_provisioners("svc-a;human=tocpi-svc,svc-b");
        assert_eq!(
            list,
            vec!["svc-b"],
            "the well-formed segment alone is admitted"
        );
        assert_eq!(
            skipped,
            vec!["svc-a;human=tocpi-svc"],
            "the malformed segment is reported WHOLE — never split at ';'"
        );
        let (list, skipped) = parse_instance_provisioners("human=tocpi-svc, svc-a");
        assert_eq!(list, vec!["svc-a"], "the malformed segment is not admitted");
        assert_eq!(skipped, vec!["human=tocpi-svc"], "and it is reported");
    }

    /// The accessor hands the SAME list the loader built (the gate reads
    /// the config's value, never a second parse) — the R4 accessor's form.
    #[test]
    fn the_accessor_is_the_loaded_list() {
        let config = Config {
            server: ServerConfig {
                host: "127.0.0.1".to_string(),
                port: 8080,
            },
            database: DatabaseConfig {
                url: String::new(),
                username: String::new(),
                password: String::new(),
                database: String::new(),
                tls: false,
                tls_allow_invalid: false,
            },
            database_backend: DatabaseBackend::Mongodb,
            #[cfg(feature = "sqlite-backend")]
            sqlite_path: String::new(),
            auth: AuthConfig::default(),
            cedar: CedarConfig::default(),
            seed_instance_admins: Vec::new(),
            directory_writers: HashMap::new(),
            instance_provisioners: parse_instance_provisioners("svc-a, svc-b").0,
            instance_deleters: parse_instance_deleters("svc-c").0,
            staleness_statement_budget_ms: 0,
        };
        assert_eq!(config.instance_provisioners(), &["svc-a", "svc-b"]);
        // RULING BN (B) → (α): the deleter list is its OWN authority — the
        // accessor hands the list ITS variable built, never the provisioner's.
        assert_eq!(config.instance_deleters(), &["svc-c"]);
        assert!(!config.instance_deleters().contains(&"svc-a".to_string()));
    }

    /// RULING BN (B) → (α): the deleter parser is the provisioner parser's
    /// twin over the same grammar — trimmed, deduped, the kind grammar
    /// skipped and reported WHOLE (never split at ';').
    #[test]
    fn the_deleter_list_is_the_same_grammar_its_own_authority() {
        assert_eq!(parse_instance_deleters(""), (vec![], vec![]));
        let (list, skipped) = parse_instance_deleters(" thq-svc , tocpi-svc,,thq-svc ");
        assert_eq!(list, vec!["thq-svc", "tocpi-svc"]);
        assert!(skipped.is_empty(), "no malformed segment: {skipped:?}");
        let (list, skipped) = parse_instance_deleters("service=thq-svc, tocpi-svc");
        assert_eq!(list, vec!["tocpi-svc"]);
        assert_eq!(skipped, vec!["service=thq-svc"]);
    }
}
