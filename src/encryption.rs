//! Transparent at-rest encryption for redb database files.
//!
//! When enabled via [`Builder::encryption_key`] or [`Builder::encryption_passphrase`],
//! all database content is encrypted with AES-256-CTR before it is written to the
//! underlying [`StorageBackend`] and decrypted on read. Application code using
//! tables and transactions is unchanged.
//!
//! # On-disk format
//!
//! Encrypted databases begin with a plaintext header (see `HEADER_SIZE`) that stores
//! a distinct magic number, KDF parameters, a random salt, and an AES-GCM key-check
//! blob. Logical database bytes follow the header and are encrypted with AES-256-CTR
//! using a position-based counter so arbitrary-offset reads and writes work.
//!
//! Unencrypted databases are unaffected: opening them without encryption configured
//! continues to work exactly as before.

use crate::db::StorageBackend;
use crate::{DatabaseError, StorageError};
use aes::Aes256;
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use ctr::Ctr128BE;
use ctr::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use sha2::{Digest, Sha256};
use std::fmt;
use std::io;
use std::sync::Mutex;

/// Magic number identifying an encrypted redb database file.
/// Distinct from the unencrypted database magic so encrypted files are detected
/// even when no key is supplied.
pub(crate) const ENCRYPTION_MAGIC: [u8; 9] = [b'r', b'e', b'd', b'b', b'e', b'n', b'c', 0x1A, 0x0A];

// Mirrors `tree_store::page_store::header::MAGICNUMBER` (unencrypted databases).
const UNENCRYPTED_MAGIC: [u8; 9] = [b'r', b'e', b'd', b'b', 0x1A, 0x0A, 0xA9, 0x0D, 0x0A];

const HEADER_VERSION: u8 = 1;
const KDF_RAW: u8 = 0;
const KDF_ARGON2ID: u8 = 1;

// Header layout (128 bytes):
//  0..9   magic
//  9      version
// 10      kdf id
// 11      reserved
// 12..16  argon2 memory cost (KiB, u32 LE)
// 16..20  argon2 time cost (u32 LE)
// 20..24  argon2 parallelism (u32 LE)
// 24..40  salt (16 bytes)
// 40..52  key-check nonce (12 bytes)
// 52..79  key-check ciphertext+tag (11 + 16 = 27 bytes)
// 79..128 padding
const HEADER_SIZE: usize = 128;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const KEY_CHECK_PLAINTEXT: &[u8] = b"redb-key-ok";
// AES-GCM ciphertext is plaintext len + 16-byte tag
const KEY_CHECK_CT_LEN: usize = KEY_CHECK_PLAINTEXT.len() + 16;

const OFF_VERSION: usize = 9;
const OFF_KDF: usize = 10;
const OFF_M_COST: usize = 12;
const OFF_T_COST: usize = 16;
const OFF_P_COST: usize = 20;
const OFF_SALT: usize = 24;
const OFF_NONCE: usize = 40;
const OFF_KEY_CHECK: usize = 52;

/// Default Argon2id parameters (OWASP 2023 minimum for interactive logins).
const DEFAULT_M_COST_KIB: u32 = 19_456;
const DEFAULT_T_COST: u32 = 2;
const DEFAULT_P_COST: u32 = 1;

type Aes256Ctr = Ctr128BE<Aes256>;

/// Secret material used to open or create an encrypted database.
#[derive(Clone)]
pub(crate) enum EncryptionSecret {
    /// A raw 256-bit key.
    Key([u8; 32]),
    /// A passphrase; the file header stores Argon2id parameters and salt used to
    /// derive the key.
    Passphrase(Vec<u8>),
}

impl fmt::Debug for EncryptionSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EncryptionSecret::Key(_) => f.write_str("EncryptionSecret::Key([redacted])"),
            EncryptionSecret::Passphrase(_) => {
                f.write_str("EncryptionSecret::Passphrase([redacted])")
            }
        }
    }
}

/// Returns true if `magic` is the encrypted-database magic number.
pub(crate) fn is_encrypted_magic(magic: &[u8]) -> bool {
    magic.len() >= ENCRYPTION_MAGIC.len() && magic[..ENCRYPTION_MAGIC.len()] == ENCRYPTION_MAGIC
}

/// Peek at the backend and wrap it with encryption if required.
///
/// * When `secret` is `Some`, the backend is opened or created as encrypted.
/// * When `secret` is `None` but the file has the encrypted magic, returns
///   [`DatabaseError::EncryptionKeyRequired`].
/// * Unencrypted files with no secret pass through unchanged.
pub(crate) fn wrap_backend(
    backend: Box<dyn StorageBackend>,
    secret: Option<&EncryptionSecret>,
    allow_initialize: bool,
) -> Result<Box<dyn StorageBackend>, DatabaseError> {
    let len = backend.len()?;
    let mut magic = [0u8; ENCRYPTION_MAGIC.len()];
    if len >= ENCRYPTION_MAGIC.len() as u64 {
        backend.read(0, &mut magic)?;
    }

    match secret {
        Some(secret) => {
            if len == 0 {
                if !allow_initialize {
                    return Err(
                        StorageError::Io(io::Error::from(io::ErrorKind::InvalidData)).into(),
                    );
                }
                Ok(Box::new(EncryptedBackend::create(backend, secret)?))
            } else if is_encrypted_magic(&magic) {
                Ok(Box::new(EncryptedBackend::open(backend, secret)?))
            } else if magic == UNENCRYPTED_MAGIC {
                Err(DatabaseError::EncryptionNotEnabled)
            } else {
                Err(StorageError::Io(io::Error::from(io::ErrorKind::InvalidData)).into())
            }
        }
        None => {
            if len > 0 && is_encrypted_magic(&magic) {
                Err(DatabaseError::EncryptionKeyRequired)
            } else {
                Ok(backend)
            }
        }
    }
}

struct EncryptedBackend {
    inner: Box<dyn StorageBackend>,
    ctr_key: [u8; 32],
    /// AES-CTR IV (the per-file salt).
    iv: [u8; 16],
    /// Serialize `set_len` growth writes that need RMW of encrypted zeros.
    grow_lock: Mutex<()>,
}

impl fmt::Debug for EncryptedBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptedBackend").finish_non_exhaustive()
    }
}

impl EncryptedBackend {
    fn create(
        inner: Box<dyn StorageBackend>,
        secret: &EncryptionSecret,
    ) -> Result<Self, DatabaseError> {
        let mut salt = [0u8; SALT_LEN];
        getrandom::getrandom(&mut salt).map_err(|e| {
            StorageError::Io(io::Error::other(format!(
                "failed to generate encryption salt: {e}"
            )))
        })?;

        let (master_key, kdf, m_cost, t_cost, p_cost) = match secret {
            EncryptionSecret::Key(key) => (*key, KDF_RAW, 0, 0, 0),
            EncryptionSecret::Passphrase(pass) => {
                let key = derive_argon2(
                    pass,
                    &salt,
                    DEFAULT_M_COST_KIB,
                    DEFAULT_T_COST,
                    DEFAULT_P_COST,
                )?;
                (
                    key,
                    KDF_ARGON2ID,
                    DEFAULT_M_COST_KIB,
                    DEFAULT_T_COST,
                    DEFAULT_P_COST,
                )
            }
        };

        let (ctr_key, gcm_key) = derive_subkeys(&master_key, &salt);
        let (nonce, key_check) = seal_key_check(&gcm_key)?;

        let mut header = [0u8; HEADER_SIZE];
        header[..ENCRYPTION_MAGIC.len()].copy_from_slice(&ENCRYPTION_MAGIC);
        header[OFF_VERSION] = HEADER_VERSION;
        header[OFF_KDF] = kdf;
        header[OFF_M_COST..OFF_M_COST + 4].copy_from_slice(&m_cost.to_le_bytes());
        header[OFF_T_COST..OFF_T_COST + 4].copy_from_slice(&t_cost.to_le_bytes());
        header[OFF_P_COST..OFF_P_COST + 4].copy_from_slice(&p_cost.to_le_bytes());
        header[OFF_SALT..OFF_SALT + SALT_LEN].copy_from_slice(&salt);
        header[OFF_NONCE..OFF_NONCE + NONCE_LEN].copy_from_slice(&nonce);
        header[OFF_KEY_CHECK..OFF_KEY_CHECK + KEY_CHECK_CT_LEN].copy_from_slice(&key_check);

        inner.set_len(HEADER_SIZE as u64)?;
        inner.write(0, &header)?;
        inner.sync_data()?;

        Ok(Self {
            inner,
            ctr_key,
            iv: salt,
            grow_lock: Mutex::new(()),
        })
    }

    fn open(
        inner: Box<dyn StorageBackend>,
        secret: &EncryptionSecret,
    ) -> Result<Self, DatabaseError> {
        let len = inner.len()?;
        if len < HEADER_SIZE as u64 {
            return Err(StorageError::Corrupted(
                "Encrypted database header is truncated".to_string(),
            )
            .into());
        }

        let mut header = [0u8; HEADER_SIZE];
        inner.read(0, &mut header)?;

        if !is_encrypted_magic(&header) {
            return Err(StorageError::Io(io::Error::from(io::ErrorKind::InvalidData)).into());
        }
        if header[OFF_VERSION] != HEADER_VERSION {
            return Err(StorageError::Corrupted(format!(
                "Unsupported encryption header version {}",
                header[OFF_VERSION]
            ))
            .into());
        }

        let kdf = header[OFF_KDF];
        let m_cost = u32::from_le_bytes(header[OFF_M_COST..OFF_M_COST + 4].try_into().unwrap());
        let t_cost = u32::from_le_bytes(header[OFF_T_COST..OFF_T_COST + 4].try_into().unwrap());
        let p_cost = u32::from_le_bytes(header[OFF_P_COST..OFF_P_COST + 4].try_into().unwrap());
        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(&header[OFF_SALT..OFF_SALT + SALT_LEN]);
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&header[OFF_NONCE..OFF_NONCE + NONCE_LEN]);
        let key_check = &header[OFF_KEY_CHECK..OFF_KEY_CHECK + KEY_CHECK_CT_LEN];

        let master_key = match (kdf, secret) {
            (KDF_RAW, EncryptionSecret::Key(key)) => *key,
            (KDF_ARGON2ID, EncryptionSecret::Passphrase(pass)) => {
                derive_argon2(pass, &salt, m_cost, t_cost, p_cost)?
            }
            (KDF_RAW, EncryptionSecret::Passphrase(_))
            | (KDF_ARGON2ID, EncryptionSecret::Key(_)) => {
                return Err(DatabaseError::IncorrectEncryptionKey);
            }
            _ => {
                return Err(
                    StorageError::Corrupted(format!("Unknown encryption KDF id {kdf}")).into(),
                );
            }
        };

        let (ctr_key, gcm_key) = derive_subkeys(&master_key, &salt);
        if !verify_key_check(&gcm_key, &nonce, key_check) {
            return Err(DatabaseError::IncorrectEncryptionKey);
        }

        Ok(Self {
            inner,
            ctr_key,
            iv: salt,
            grow_lock: Mutex::new(()),
        })
    }

    fn apply_keystream(&self, logical_offset: u64, data: &mut [u8]) {
        let mut cipher = Aes256Ctr::new((&self.ctr_key).into(), (&self.iv).into());
        cipher.seek(logical_offset);
        cipher.apply_keystream(data);
    }

    fn physical_offset(logical: u64) -> u64 {
        logical + HEADER_SIZE as u64
    }
}

impl StorageBackend for EncryptedBackend {
    fn len(&self) -> Result<u64, io::Error> {
        let physical = self.inner.len()?;
        Ok(physical.saturating_sub(HEADER_SIZE as u64))
    }

    fn read(&self, offset: u64, out: &mut [u8]) -> Result<(), io::Error> {
        self.inner.read(Self::physical_offset(offset), out)?;
        self.apply_keystream(offset, out);
        Ok(())
    }

    fn set_len(&self, len: u64) -> Result<(), io::Error> {
        let _guard = self.grow_lock.lock().unwrap_or_else(|e| e.into_inner());
        let old_len = self.len()?;
        let physical = Self::physical_offset(len);
        self.inner.set_len(physical)?;

        // New positions must appear as plaintext zeros once decrypted.
        if len > old_len {
            const CHUNK: usize = 64 * 1024;
            let mut offset = old_len;
            let mut buf = vec![0u8; CHUNK];
            while offset < len {
                let n = usize::try_from(len - offset).unwrap_or(CHUNK).min(CHUNK);
                buf[..n].fill(0);
                self.apply_keystream(offset, &mut buf[..n]);
                self.inner.write(Self::physical_offset(offset), &buf[..n])?;
                offset += n as u64;
            }
        }
        Ok(())
    }

    fn sync_data(&self) -> Result<(), io::Error> {
        self.inner.sync_data()
    }

    fn write(&self, offset: u64, data: &[u8]) -> Result<(), io::Error> {
        let mut buf = data.to_vec();
        self.apply_keystream(offset, &mut buf);
        self.inner.write(Self::physical_offset(offset), &buf)
    }

    fn close(&self) -> Result<(), io::Error> {
        self.inner.close()
    }
}

fn derive_argon2(
    passphrase: &[u8],
    salt: &[u8; SALT_LEN],
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<[u8; 32], DatabaseError> {
    let params = Params::new(m_cost, t_cost, p_cost, Some(32)).map_err(|e| {
        StorageError::Corrupted(format!(
            "Invalid Argon2 parameters in encryption header: {e}"
        ))
    })?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; 32];
    argon2
        .hash_password_into(passphrase, salt, &mut out)
        .map_err(|e| {
            StorageError::Io(io::Error::other(format!(
                "Argon2 key derivation failed: {e}"
            )))
        })?;
    Ok(out)
}

fn derive_subkeys(master: &[u8; 32], salt: &[u8; SALT_LEN]) -> ([u8; 32], [u8; 32]) {
    let ctr_key = keyed_hash(master, salt, b"redb-ctr-v1");
    let gcm_key = keyed_hash(master, salt, b"redb-gcm-v1");
    (ctr_key, gcm_key)
}

fn keyed_hash(master: &[u8; 32], salt: &[u8; SALT_LEN], label: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(master);
    hasher.update(salt);
    hasher.update(label);
    hasher.finalize().into()
}

fn seal_key_check(
    gcm_key: &[u8; 32],
) -> Result<([u8; NONCE_LEN], [u8; KEY_CHECK_CT_LEN]), DatabaseError> {
    let mut nonce_bytes = [0u8; NONCE_LEN];
    getrandom::getrandom(&mut nonce_bytes).map_err(|e| {
        StorageError::Io(io::Error::other(format!(
            "failed to generate encryption nonce: {e}"
        )))
    })?;

    let cipher = Aes256Gcm::new(gcm_key.into());
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ct = cipher
        .encrypt(nonce, KEY_CHECK_PLAINTEXT)
        .map_err(|_| StorageError::Io(io::Error::other("failed to seal encryption key check")))?;
    assert_eq!(ct.len(), KEY_CHECK_CT_LEN);
    let mut out = [0u8; KEY_CHECK_CT_LEN];
    out.copy_from_slice(&ct);
    Ok((nonce_bytes, out))
}

fn verify_key_check(gcm_key: &[u8; 32], nonce_bytes: &[u8; NONCE_LEN], ct: &[u8]) -> bool {
    let cipher = Aes256Gcm::new(gcm_key.into());
    let nonce = Nonce::from_slice(nonce_bytes);
    match cipher.decrypt(nonce, ct) {
        Ok(plaintext) => plaintext == KEY_CHECK_PLAINTEXT,
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backends::InMemoryBackend;

    #[test]
    fn roundtrip_raw_key() {
        let key = [42u8; 32];
        let secret = EncryptionSecret::Key(key);
        let backend = Box::new(InMemoryBackend::new());
        let enc = EncryptedBackend::create(backend, &secret).unwrap();

        let data = b"hello encrypted redb world!!!!";
        enc.set_len(data.len() as u64).unwrap();
        enc.write(0, data).unwrap();

        let mut out = vec![0u8; data.len()];
        enc.read(0, &mut out).unwrap();
        assert_eq!(&out, data);

        // Physical storage must not contain the plaintext.
        let mut physical = vec![0u8; HEADER_SIZE + data.len()];
        enc.inner.read(0, &mut physical).unwrap();
        assert!(!physical.windows(data.len()).any(|w| w == data));
    }

    #[test]
    fn wrong_key_fails() {
        let backend = Box::new(InMemoryBackend::new());
        let enc = EncryptedBackend::create(backend, &EncryptionSecret::Key([1u8; 32])).unwrap();
        // Extract inner by recreating from written bytes
        let len = enc.inner.len().unwrap();
        let mut bytes = vec![0u8; usize::try_from(len).unwrap()];
        enc.inner.read(0, &mut bytes).unwrap();

        let backend2 = Box::new(InMemoryBackend::new());
        backend2.set_len(len).unwrap();
        backend2.write(0, &bytes).unwrap();

        let err = EncryptedBackend::open(backend2, &EncryptionSecret::Key([2u8; 32])).unwrap_err();
        assert!(matches!(err, DatabaseError::IncorrectEncryptionKey));
    }

    #[test]
    fn unaligned_read_write() {
        let secret = EncryptionSecret::Key([7u8; 32]);
        let enc = EncryptedBackend::create(Box::new(InMemoryBackend::new()), &secret).unwrap();
        enc.set_len(1000).unwrap();

        let data = [0xABu8; 100];
        enc.write(3, &data).unwrap();
        // Non-overlapping write further along the file
        enc.write(200, &[0xCD; 17]).unwrap();

        let mut out = [0u8; 100];
        enc.read(3, &mut out).unwrap();
        assert_eq!(out, data);

        let mut out2 = [0u8; 17];
        enc.read(200, &mut out2).unwrap();
        assert_eq!(out2, [0xCD; 17]);

        // Unwritten region decrypts to zeros (from set_len initialization).
        let mut z = [1u8; 3];
        enc.read(0, &mut z).unwrap();
        assert_eq!(z, [0, 0, 0]);
    }
}
