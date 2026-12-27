//! V1 has fixed KDF parameters. Authenticate the whole stream before decompression.
//! Names are logical keys only. The importer constructs every destination itself.
use super::Result;
use flate2::read::ZlibDecoder;
#[cfg(any(windows, test))]
use flate2::{write::ZlibEncoder, Compression};
#[cfg(any(windows, test))]
use ring::rand::{SecureRandom, SystemRandom};
use ring::{aead, pbkdf2};
use std::{collections::BTreeMap, io::Read, num::NonZeroU32};
use zeroize::Zeroizing;

pub type Bytes = Zeroizing<Vec<u8>>;
pub type Entries = BTreeMap<String, Bytes>;
pub const LIMIT: usize = 192 * 1024 * 1024;
pub const INVALID: &str = "迁移包内容不完整或格式错误";
pub const LARGE: &str = "迁移包过大或文件过多";
const MAGIC: &[u8; 8] = b"NETDOCK\x01";
const HEADER: usize = 8 + 16 + 12;
const LOCK: &str = "无法加密迁移包";
const AUTH: &str = "密码不正确或迁移包已损坏，未更改配置";

fn key(password: &str, header: &[u8]) -> Result<(aead::LessSafeKey, aead::Nonce)> {
    let mut raw = Zeroizing::new([0u8; 32]);
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(600_000).unwrap(),
        &header[8..24],
        password.as_bytes(),
        raw.as_mut(),
    );
    let key = aead::UnboundKey::new(&aead::AES_256_GCM, raw.as_ref()).map_err(|_| LOCK)?;
    let nonce = aead::Nonce::try_assume_unique_for_key(&header[24..]).map_err(|_| LOCK)?;
    Ok((aead::LessSafeKey::new(key), nonce))
}

#[cfg(any(windows, test))]
pub fn seal(entries: &Entries, password: &str, out: &mut impl std::io::Write) -> Result<()> {
    use std::io::Write;
    if entries.is_empty() {
        return Err("没有找到所选的已保存配置".into());
    }
    if entries.len() > 256 {
        return Err(LARGE.into());
    }
    let mut body = Bytes::default();
    let mut encoder = ZlibEncoder::new(&mut *body, Compression::fast());
    let mut remaining = LIMIT;
    for (name, bytes) in entries {
        remaining = remaining
            .checked_sub(name.len() + bytes.len() + 5)
            .ok_or(LARGE)?;
        if name.is_empty() || name.len() > 100 || bytes.len() > 64 * 1024 * 1024 {
            return Err(LARGE.into());
        }
        encoder
            .write_all(&[name.len() as u8])
            .and_then(|_| encoder.write_all(name.as_bytes()))
            .and_then(|_| encoder.write_all(&(bytes.len() as u32).to_le_bytes()))
            .and_then(|_| encoder.write_all(bytes))
            .map_err(|_| LOCK)?;
    }
    encoder.finish().map_err(|_| LOCK)?;
    if body.len() + HEADER + 16 > LIMIT {
        return Err(LARGE.into());
    }
    let mut header = [0u8; HEADER];
    header[..8].copy_from_slice(MAGIC);
    SystemRandom::new()
        .fill(&mut header[8..])
        .map_err(|_| LOCK)?;
    let (key, nonce) = key(password, &header)?;
    key.seal_in_place_append_tag(nonce, aead::Aad::from(header), &mut *body)
        .map_err(|_| LOCK)?;
    out.write_all(&header)
        .and_then(|_| out.write_all(&body))
        .map_err(|_| "迁移包写入失败".into())
}

pub fn open(mut data: Bytes, password: &str) -> Result<Entries> {
    if data.len() < HEADER + 16 || !data.starts_with(MAGIC) {
        return Err("无法识别迁移包，请使用兼容版本的 NetDock".into());
    }
    let (header, body) = data.split_at_mut(HEADER);
    let (key, nonce) = key(password, header)?;
    let plain = key
        .open_in_place(nonce, aead::Aad::from(&*header), body)
        .map_err(|_| AUTH)?;
    let mut decoder = ZlibDecoder::new(&*plain);
    let mut entries = Entries::new();
    let mut remaining = LIMIT;
    let mut size = [0u8; 1];
    while decoder.read(&mut size).map_err(|_| INVALID)? != 0 {
        let n = usize::from(size[0]);
        if n == 0 || n > 100 || entries.len() >= 256 {
            return Err(INVALID.into());
        }
        let mut name = vec![0u8; n];
        let mut len = [0u8; 4];
        decoder
            .read_exact(&mut name)
            .and_then(|_| decoder.read_exact(&mut len))
            .map_err(|_| INVALID)?;
        let name = String::from_utf8(name).map_err(|_| INVALID)?;
        let len = u32::from_le_bytes(len) as usize;
        remaining = remaining.checked_sub(len + n + 5).ok_or(LARGE)?;
        if len > 64 * 1024 * 1024 || entries.contains_key(&name) {
            return Err(INVALID.into());
        }
        let mut bytes = Zeroizing::new(vec![0u8; len]);
        decoder.read_exact(&mut bytes).map_err(|_| INVALID)?;
        entries.insert(name, bytes);
    }
    if entries.is_empty() || decoder.total_in() != plain.len() as u64 {
        return Err(INVALID.into());
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn authenticated_roundtrip() {
        let mut entries = Entries::new();
        entries.insert(
            "settings".into(),
            Zeroizing::new(b"private fixture".to_vec()),
        );
        let mut data = vec![];
        let pass = "test passphrase 中文";
        seal(&entries, pass, &mut data).unwrap();
        let mut other = vec![];
        seal(&entries, pass, &mut other).unwrap();
        assert_ne!(data, other);
        assert!(!data.windows(7).any(|s| s == b"private"));
        assert_eq!(open(Zeroizing::new(data.clone()), pass).unwrap(), entries);
        assert!(open(Zeroizing::new(data.clone()), "wrong").is_err());
        data[HEADER + 1] ^= 1;
        assert!(open(Zeroizing::new(data), pass).is_err());
        assert!(open(Zeroizing::new(other[..32].to_vec()), pass).is_err());
    }
}
