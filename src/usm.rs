//! USM container parsing and the CRI cipher, ported 1:1 from WannaCRI
//! (`wannacri/usm/tools.py`): same key schedule, same video/audio packet crypto.

/// Payloads of every data chunk of one stream type, in file order. Walking the chunk
/// list and selecting from it is one pass: nothing else ever wanted the other chunks.
pub fn stream<'a>(data: &'a [u8], want: &[u8; 4]) -> Vec<&'a [u8]> {
    chunks(data, want, 0).into_iter().map(|(_, p)| p).collect()
}

/// `(frame_time, payload)` of every chunk of one stream type and chunk type (0 is
/// data, 1 the stream header). The frame time is the u32 at chunk offset 0x10; the
/// AES scheme builds each chunk's counter from it.
pub fn chunks<'a>(data: &'a [u8], want: &[u8; 4], kind: u8) -> Vec<(u32, &'a [u8])> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + 32 <= data.len() {
        let sig = &data[pos..pos + 4];
        match sig {
            b"CRID" | b"@SFV" | b"@SFA" | b"@SBT" | b"@ALP" | b"@USR" => {}
            _ => break,
        }
        let size = u32::from_be_bytes(data[pos + 4..pos + 8].try_into().unwrap()) as usize;
        let off = data[pos + 9] as usize;
        let pad = u16::from_be_bytes([data[pos + 10], data[pos + 11]]) as usize;
        if size < off + pad || pos + 8 + size > data.len() {
            break;
        }
        if sig == want && data[pos + 15] == kind {
            let start = pos + 8 + off;
            let time = u32::from_be_bytes(data[pos + 16..pos + 20].try_into().unwrap());
            out.push((time, &data[start..start + size - off - pad]));
        }
        pos += 8 + size;
    }
    out
}

/// An integer column of the first row of an `@UTF` table, wherever it is stored
/// (per row or as a constant in the schema). Strings, blobs and floats are skipped.
pub fn utf_int(table: &[u8], column: &str) -> Option<u64> {
    let be = |at: usize, n: usize| -> Option<u64> {
        let b = table.get(at..at + n)?;
        Some(b.iter().fold(0u64, |v, &x| (v << 8) | x as u64))
    };
    if table.get(..4)? != b"@UTF" {
        return None;
    }
    let base = 8;
    let rows = base + be(base + 2, 2)? as usize;
    let strings = base + be(base + 4, 4)? as usize;
    let ncols = be(base + 16, 2)? as usize;
    let (mut schema, mut row) = (base + 24, rows);
    for _ in 0..ncols {
        let flag = *table.get(schema)?;
        let name_at = strings + be(schema + 1, 4)? as usize;
        schema += 5;
        let name = table.get(name_at..)?.split(|&b| b == 0).next()?;
        // Sizes by type: ints are 1/2/4/8, float 4, double 8, string an offset, blob
        // offset + length.
        let (size, int) = match flag & 0x0F {
            0 | 1 => (1, true),
            2 | 3 => (2, true),
            4 | 5 => (4, true),
            6 | 7 => (8, true),
            8 | 0xA => (4, false),
            9 | 0xB => (8, false),
            _ => return None,
        };
        let at = match flag & 0xF0 {
            0x10 => None, // zero, nothing stored
            0x30 | 0x70 => {
                schema += size;
                Some(schema - size)
            }
            0x50 => {
                row += size;
                Some(row - size)
            }
            _ => return None,
        };
        if name == column.as_bytes() {
            return match (int, at) {
                (true, Some(at)) => be(at, size),
                (true, None) => Some(0),
                _ => None,
            };
        }
    }
    None
}

/// The per-file AES nonce, from the video stream header. Files from before the AES
/// scheme have no such column, which is what tells the two formats apart.
pub fn video_nonce(data: &[u8]) -> Option<u64> {
    chunks(data, b"@SFV", 1).iter().find_map(|(_, p)| utf_int(p, "nonce"))
}

/// The 0x20-byte key table. Note only bytes 0..=6 of the key are ever read,
/// so the top byte of a 64-bit key has no effect on decryption whatsoever.
pub fn key_table(key: u64) -> [u8; 0x20] {
    let c = key.to_le_bytes();
    let mut k = [0u8; 0x20];
    k[0x00] = c[0];
    k[0x01] = c[1];
    k[0x02] = c[2];
    k[0x03] = c[3].wrapping_sub(0x34);
    k[0x04] = c[4].wrapping_add(0xF9);
    k[0x05] = c[5] ^ 0x13;
    k[0x06] = c[6].wrapping_add(0x61);
    k[0x07] = k[0x00] ^ 0xFF;
    k[0x08] = k[0x01].wrapping_add(k[0x02]);
    k[0x09] = k[0x01].wrapping_sub(k[0x07]);
    k[0x0A] = k[0x02] ^ 0xFF;
    k[0x0B] = k[0x01] ^ 0xFF;
    k[0x0C] = k[0x0B].wrapping_add(k[0x09]);
    k[0x0D] = k[0x08].wrapping_sub(k[0x03]);
    k[0x0E] = k[0x0D] ^ 0xFF;
    k[0x0F] = k[0x0A].wrapping_sub(k[0x0B]);
    k[0x10] = k[0x08].wrapping_sub(k[0x0F]);
    k[0x11] = k[0x10] ^ k[0x07];
    k[0x12] = k[0x0F] ^ 0xFF;
    k[0x13] = k[0x03] ^ 0x10;
    k[0x14] = k[0x04].wrapping_sub(0x32);
    k[0x15] = k[0x05].wrapping_add(0xED);
    k[0x16] = k[0x06] ^ 0xF3;
    k[0x17] = k[0x13].wrapping_sub(k[0x0F]);
    k[0x18] = k[0x15].wrapping_add(k[0x07]);
    k[0x19] = 0x21u8.wrapping_sub(k[0x13]);
    k[0x1A] = k[0x14] ^ k[0x17];
    k[0x1B] = k[0x16].wrapping_add(k[0x16]);
    k[0x1C] = k[0x17].wrapping_add(0x44);
    k[0x1D] = k[0x03].wrapping_add(k[0x04]);
    k[0x1E] = k[0x05].wrapping_sub(k[0x16]);
    k[0x1F] = k[0x1D] ^ k[0x13];
    k
}

pub fn video_key(k: &[u8; 0x20]) -> [u8; 0x40] {
    let mut v = [0u8; 0x40];
    for i in 0..0x20 {
        v[i] = k[i];
        v[0x20 + i] = k[i] ^ 0xFF;
    }
    v
}

pub fn audio_key(k: &[u8; 0x20]) -> [u8; 0x20] {
    let t = b"URUC";
    let mut a = [0u8; 0x20];
    for i in 0..0x20 {
        a[i] = if i % 2 != 0 { t[(i >> 1) % 4] } else { k[i] ^ 0xFF };
    }
    a
}

/// In-place video packet decryption. Packets under 0x240 bytes are stored plain.
pub fn decrypt_video(data: &mut [u8], vk: &[u8; 0x40]) {
    decrypt_video_prefix(data, vk, usize::MAX)
}

/// Decrypt only the first `limit` bytes past the plaintext header -- enough to read a
/// frame's own header without touching the rest. `limit` must be at least 0x200,
/// because the second pass folds bytes 0x140..0x240 back into the register.
pub fn decrypt_video_prefix(data: &mut [u8], vk: &[u8; 0x40], limit: usize) {
    if data.len() < 0x240 {
        return;
    }
    let n = (data.len() - 0x40).min(limit.max(0x200));
    let (mask1, mask2): (&[u8; 0x20], &[u8; 0x20]) =
        (vk[..0x20].try_into().unwrap(), vk[0x20..].try_into().unwrap());
    // The register rolls inside its own lane, so a whole 0x20-byte stripe is 32
    // independent xors -- written this way it vectorises instead of running a
    // byte at a time through a modulo.
    let (head, tail) = data.split_at_mut(0x140);
    let mut r = *mask2;
    let mut stripes = tail[..n - 0x100].chunks_exact_mut(0x20);
    for stripe in &mut stripes {
        // Fixed-size view so the body compiles to whole-register xors.
        let s: &mut [u8; 0x20] = stripe.try_into().unwrap();
        for k in 0..0x20 {
            let plain = s[k] ^ r[k];
            s[k] = plain;
            r[k] = plain ^ mask2[k];
        }
    }
    for (k, b) in stripes.into_remainder().iter_mut().enumerate() {
        *b ^= r[k];
    }
    // Second pass folds the freshly decrypted 0x140..0x240 back over 0x40..0x140.
    let mut r = *mask1;
    for (s, stripe) in tail[..0x100].chunks_exact(0x20).enumerate() {
        let src: &[u8; 0x20] = stripe.try_into().unwrap();
        let dst: &mut [u8; 0x20] =
            (&mut head[0x40 + s * 0x20..0x60 + s * 0x20]).try_into().unwrap();
        for k in 0..0x20 {
            r[k] ^= src[k];
            dst[k] ^= r[k];
        }
    }
}

/// In-place audio packet decryption (plain XOR past the first 0x140 bytes).
pub fn decrypt_audio(data: &mut [u8], ak: &[u8; 0x20]) {
    if data.len() > 0x140 {
        for i in 0x140..data.len() {
            data[i] ^= ak[i % 0x20];
        }
    }
}

#[cfg(test)]
mod bench {
    use super::*;
    use std::time::Instant;

    /// Byte-at-a-time reference, kept only to A/B the striped version against.
    fn decrypt_ref(data: &mut [u8], vk: &[u8; 0x40]) {
        if data.len() < 0x240 {
            return;
        }
        let n = data.len() - 0x40;
        let mut r = *vk;
        for i in 0x100..n {
            let m = 0x20 + i % 0x20;
            data[0x40 + i] ^= r[m];
            r[m] = data[0x40 + i] ^ vk[m];
        }
        for i in 0..0x100 {
            r[i % 0x20] ^= data[0x140 + i];
            data[0x40 + i] ^= r[i % 0x20];
        }
    }

    /// Sample clip, if whoever is running the tests happens to have one.
    fn packets() -> Option<(Vec<Vec<u8>>, [u8; 0x40])> {
        let data = std::fs::read("../USM/RAB_CharacterLevel_Training.usm").ok()?;
        let pkts = stream(&data, b"@SFV").iter().map(|p| p.to_vec()).collect();
        Some((pkts, video_key(&key_table(1984481390028583463))))
    }

    /// The striped rewrite must agree with the byte-at-a-time original, byte for byte.
    #[test]
    fn striped_matches_reference() {
        let Some((pkts, vk)) = packets() else { return };
        for p in &pkts {
            let (mut a, mut b) = (p.clone(), p.clone());
            decrypt_ref(&mut a, &vk);
            decrypt_video(&mut b, &vk);
            assert_eq!(a, b, "striped decrypt disagrees with the reference");
        }
    }

    #[test]
    #[ignore]
    fn striped_vs_bytewise() {
        let Some((pkts, vk)) = packets() else { return };
        let bytes: usize = pkts.iter().map(Vec::len).sum();
        for (name, f) in [
            ("bytewise", decrypt_ref as fn(&mut [u8], &[u8; 0x40])),
            ("striped ", decrypt_video as fn(&mut [u8], &[u8; 0x40])),
        ] {
            let mut best = f64::MAX;
            for _ in 0..7 {
                let mut bufs: Vec<Vec<u8>> = pkts.clone();
                let t = Instant::now();
                for b in &mut bufs {
                    f(b, &vk);
                }
                let mbs = bytes as f64 / t.elapsed().as_secs_f64() / 1e6;
                best = best.min(t.elapsed().as_secs_f64());
                std::hint::black_box(&bufs);
                let _ = mbs;
            }
            println!("{name}: {:.0} MB/s", bytes as f64 / best / 1e6);
        }
    }
}
