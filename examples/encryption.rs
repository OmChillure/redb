//! Transparent encryption example.
//!
//! Run with:
//! ```text
//! cargo run --example encryption --features encryption
//! ```

#[cfg(feature = "encryption")]
fn main() -> Result<(), redb::Error> {
    use redb::{ReadableDatabase, TableDefinition};

    const TABLE: TableDefinition<&str, &str> = TableDefinition::new("secrets");

    let path = {
        #[cfg(not(target_os = "wasi"))]
        {
            tempfile::NamedTempFile::new()?.into_temp_path()
        }
        #[cfg(target_os = "wasi")]
        {
            tempfile::NamedTempFile::new_in("/tmp")?.into_temp_path()
        }
    };

    // Create an encrypted database with a passphrase
    let db = redb::Builder::new()
        .encryption_passphrase("correct horse battery staple")
        .create(&path)?;

    let write_txn = db.begin_write()?;
    {
        let mut table = write_txn.open_table(TABLE)?;
        table.insert("api_token", "super-secret-value")?;
    }
    write_txn.commit()?;
    drop(db);

    // Re-open with the same passphrase
    {
        let db = redb::Builder::new()
            .encryption_passphrase("correct horse battery staple")
            .open(&path)?;
        let read_txn = db.begin_read()?;
        let table = read_txn.open_table(TABLE)?;
        assert_eq!(
            table.get("api_token")?.unwrap().value(),
            "super-secret-value"
        );
        println!("Read encrypted value successfully");
    }

    // Wrong passphrase fails clearly (DB must be closed first — exclusive file lock)
    let err = redb::Builder::new()
        .encryption_passphrase("wrong passphrase")
        .open(&path)
        .unwrap_err();
    println!("Wrong passphrase: {err}");

    Ok(())
}

#[cfg(not(feature = "encryption"))]
fn main() {
    eprintln!(
        "This example requires the `encryption` feature:\n  cargo run --example encryption --features encryption"
    );
}
