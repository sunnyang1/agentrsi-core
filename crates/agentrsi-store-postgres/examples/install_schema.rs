//! Install (or re-affirm) the PostgreSQL store schema, RLS policies and
//! restricted app role. Intended for a migration/owner connection, never
//! for the application role used in production.
//!
//! Usage: cargo run -p agentrsi-store-postgres --example install_schema -- <url>

use postgres::{Client, NoTls};

fn main() {
    let url = std::env::args().nth(1).unwrap_or_else(|| {
        eprintln!("usage: install_schema <postgres-url>");
        std::process::exit(2);
    });
    let mut client = Client::connect(&url, NoTls).expect("connect PostgreSQL admin database");
    agentrsi_store_postgres::install_schema(&mut client).expect("install schema");
    println!(
        "{}",
        serde_json::json!({"status": "pass", "schema_version": agentrsi_store_postgres::SCHEMA_VERSION})
    );
}
