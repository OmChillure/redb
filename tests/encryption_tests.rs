#![cfg(feature = "encryption")]

use redb::{Database, DatabaseError, ReadableDatabase, TableDefinition};
use std::fs;
use std::sync::Arc;
use std::sync::Barrier;
use std::thread;
use tempfile::NamedTempFile;

const TABLE: TableDefinition<&str, u64> = TableDefinition::new("data");
const STR_TABLE: TableDefinition<&str, &str> = TableDefinition::new("strings");

fn tempfile() -> NamedTempFile {
    #[cfg(not(target_os = "wasi"))]
    {
        NamedTempFile::new().unwrap()
    }
    #[cfg(target_os = "wasi")]
    {
        NamedTempFile::new_in("/tmp").unwrap()
    }
}

#[test]
fn encrypted_database_roundtrip() {
    let tmp = tempfile();
    let key = [0x11u8; 32];

    {
        let db = redb::Builder::new()
            .encryption_key(key)
            .create(tmp.path())
            .unwrap();
        let txn = db.begin_write().unwrap();
        {
            let mut table = txn.open_table(TABLE).unwrap();
            table.insert("answer", &42u64).unwrap();
        }
        txn.commit().unwrap();
    }

    let db = redb::Builder::new()
        .encryption_key(key)
        .open(tmp.path())
        .unwrap();
    let txn = db.begin_read().unwrap();
    let table = txn.open_table(TABLE).unwrap();
    assert_eq!(table.get("answer").unwrap().unwrap().value(), 42);
}

#[test]
fn wrong_key_returns_clear_error() {
    let tmp = tempfile();
    let key = [0x22u8; 32];

    {
        let db = redb::Builder::new()
            .encryption_key(key)
            .create(tmp.path())
            .unwrap();
        let txn = db.begin_write().unwrap();
        {
            let mut table = txn.open_table(TABLE).unwrap();
            table.insert("x", &1u64).unwrap();
        }
        txn.commit().unwrap();
    }

    let err = redb::Builder::new()
        .encryption_key([0x33u8; 32])
        .open(tmp.path())
        .unwrap_err();
    assert!(
        matches!(err, DatabaseError::IncorrectEncryptionKey),
        "unexpected error: {err}"
    );
    assert!(err.to_string().contains("Incorrect encryption key"));
}

#[test]
fn encrypted_db_requires_key() {
    let tmp = tempfile();
    {
        let db = redb::Builder::new()
            .encryption_key([0x44u8; 32])
            .create(tmp.path())
            .unwrap();
        drop(db);
    }

    let err = Database::open(tmp.path()).unwrap_err();
    assert!(
        matches!(err, DatabaseError::EncryptionKeyRequired),
        "unexpected error: {err}"
    );
}

#[test]
fn key_on_unencrypted_db_fails() {
    let tmp = tempfile();
    {
        let db = Database::create(tmp.path()).unwrap();
        let txn = db.begin_write().unwrap();
        {
            let mut table = txn.open_table(TABLE).unwrap();
            table.insert("a", &1u64).unwrap();
        }
        txn.commit().unwrap();
    }

    let err = redb::Builder::new()
        .encryption_key([0x55u8; 32])
        .open(tmp.path())
        .unwrap_err();
    assert!(
        matches!(err, DatabaseError::EncryptionNotEnabled),
        "unexpected error: {err}"
    );
}

#[test]
fn unencrypted_still_works() {
    let tmp = tempfile();
    {
        let db = Database::create(tmp.path()).unwrap();
        let txn = db.begin_write().unwrap();
        {
            let mut table = txn.open_table(TABLE).unwrap();
            table.insert("plain", &7u64).unwrap();
        }
        txn.commit().unwrap();
    }
    let db = Database::open(tmp.path()).unwrap();
    let txn = db.begin_read().unwrap();
    let table = txn.open_table(TABLE).unwrap();
    assert_eq!(table.get("plain").unwrap().unwrap().value(), 7);
}

#[test]
fn passphrase_roundtrip() {
    let tmp = tempfile();
    let passphrase = "test-passphrase-for-redb";

    {
        let db = redb::Builder::new()
            .encryption_passphrase(passphrase)
            .create(tmp.path())
            .unwrap();
        let txn = db.begin_write().unwrap();
        {
            let mut table = txn.open_table(STR_TABLE).unwrap();
            table.insert("msg", "hello").unwrap();
        }
        txn.commit().unwrap();
    }

    {
        let db = redb::Builder::new()
            .encryption_passphrase(passphrase)
            .open(tmp.path())
            .unwrap();
        let txn = db.begin_read().unwrap();
        let table = txn.open_table(STR_TABLE).unwrap();
        assert_eq!(table.get("msg").unwrap().unwrap().value(), "hello");
    }

    let err = redb::Builder::new()
        .encryption_passphrase("wrong")
        .open(tmp.path())
        .unwrap_err();
    assert!(
        matches!(err, DatabaseError::IncorrectEncryptionKey),
        "{err:?}"
    );
}

#[test]
fn file_contents_not_plaintext() {
    let tmp = tempfile();
    let secret = "this-is-a-unique-secret-string-xyzzy";

    {
        let db = redb::Builder::new()
            .encryption_key([0x66u8; 32])
            .create(tmp.path())
            .unwrap();
        let txn = db.begin_write().unwrap();
        {
            let mut table = txn.open_table(STR_TABLE).unwrap();
            table.insert("k", secret).unwrap();
        }
        txn.commit().unwrap();
    }

    let bytes = fs::read(tmp.path()).unwrap();
    assert!(
        !bytes.windows(secret.len()).any(|w| w == secret.as_bytes()),
        "plaintext secret found in encrypted database file"
    );
    // Encrypted magic present
    assert_eq!(&bytes[..9], b"redbenc\x1a\n");
}

#[test]
fn encrypted_read_only_open() {
    let tmp = tempfile();
    let key = [0x77u8; 32];
    {
        let db = redb::Builder::new()
            .encryption_key(key)
            .create(tmp.path())
            .unwrap();
        let txn = db.begin_write().unwrap();
        {
            let mut table = txn.open_table(TABLE).unwrap();
            table.insert("ro", &99u64).unwrap();
        }
        txn.commit().unwrap();
    }

    let db = redb::Builder::new()
        .encryption_key(key)
        .open_read_only(tmp.path())
        .unwrap();
    let txn = db.begin_read().unwrap();
    let table = txn.open_table(TABLE).unwrap();
    assert_eq!(table.get("ro").unwrap().unwrap().value(), 99);
}

#[test]
fn encrypted_multimap_and_savepoint() {
    let tmp = tempfile();
    let key = [0x88u8; 32];
    let mm: redb::MultimapTableDefinition<&str, u64> = redb::MultimapTableDefinition::new("mm");

    let db = redb::Builder::new()
        .encryption_key(key)
        .create(tmp.path())
        .unwrap();

    let txn = db.begin_write().unwrap();
    {
        let mut table = txn.open_multimap_table(mm).unwrap();
        table.insert("a", &1u64).unwrap();
        table.insert("a", &2u64).unwrap();
    }
    txn.commit().unwrap();

    let txn = db.begin_write().unwrap();
    let sp = txn.ephemeral_savepoint().unwrap();
    {
        let mut table = txn.open_multimap_table(mm).unwrap();
        table.insert("a", &3u64).unwrap();
    }
    txn.commit().unwrap();

    let mut txn = db.begin_write().unwrap();
    txn.restore_savepoint(&sp).unwrap();
    txn.commit().unwrap();

    let txn = db.begin_read().unwrap();
    let table = txn.open_multimap_table(mm).unwrap();
    let mut vals = Vec::new();
    for v in table.get("a").unwrap() {
        vals.push(v.unwrap().value());
    }
    assert_eq!(vals, vec![1, 2]);
}

#[test]
fn concurrent_readers_encrypted() {
    let tmp = tempfile();
    let key = [0x99u8; 32];
    let db = Arc::new(
        redb::Builder::new()
            .encryption_key(key)
            .create(tmp.path())
            .unwrap(),
    );

    {
        let txn = db.begin_write().unwrap();
        {
            let mut table = txn.open_table(TABLE).unwrap();
            for i in 0..100u64 {
                let key = format!("k{i}");
                table.insert(key.as_str(), &i).unwrap();
            }
        }
        txn.commit().unwrap();
    }

    let barrier = Arc::new(Barrier::new(4));
    let mut handles = vec![];
    for _ in 0..4 {
        let db = db.clone();
        let barrier = barrier.clone();
        handles.push(thread::spawn(move || {
            barrier.wait();
            let txn = db.begin_read().unwrap();
            let table = txn.open_table(TABLE).unwrap();
            for i in 0..100u64 {
                let key = format!("k{i}");
                assert_eq!(table.get(key.as_str()).unwrap().unwrap().value(), i);
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
}

#[test]
fn create_with_backend_encrypted() {
    let key = [0xAAu8; 32];
    let db = redb::Builder::new()
        .encryption_key(key)
        .create_with_backend(redb::backends::InMemoryBackend::new())
        .unwrap();
    let txn = db.begin_write().unwrap();
    {
        let mut table = txn.open_table(TABLE).unwrap();
        table.insert("mem", &5u64).unwrap();
    }
    txn.commit().unwrap();
    let txn = db.begin_read().unwrap();
    let table = txn.open_table(TABLE).unwrap();
    assert_eq!(table.get("mem").unwrap().unwrap().value(), 5);
}
