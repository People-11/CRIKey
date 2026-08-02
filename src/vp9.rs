//! Just enough VP9 to tell a decrypted frame from a corrupted one, without ffmpeg.
//!
//! Only the *uncompressed* frame header is parsed: plain bit reads, no bool coder and
//! no probability tables. It yields where the tile data starts, and a tile begins with
//! its own bool decoder whose first bit must be zero -- a byte deep in the encrypted
//! region. Superframes give more: their later sub-frames start in there too, so their
//! whole header has to check out as well.

struct Bits<'a> {
    data: &'a [u8],
    pos: usize, // in bits
}

impl<'a> Bits<'a> {
    fn f(&mut self, n: usize) -> Option<u32> {
        if self.pos + n > self.data.len() * 8 {
            return None;
        }
        let mut v = 0u32;
        for _ in 0..n {
            v = (v << 1) | ((self.data[self.pos >> 3] >> (7 - (self.pos & 7))) & 1) as u32;
            self.pos += 1;
        }
        Some(v)
    }
    /// Value plus sign bit, as the spec's su(n).
    fn s(&mut self, n: usize) -> Option<u32> {
        let v = self.f(n)?;
        self.f(1)?;
        Some(v)
    }
    fn delta_q(&mut self) -> Option<()> {
        if self.f(1)? == 1 {
            self.s(4)?;
        }
        Some(())
    }
}

fn color_config(b: &mut Bits, profile: u32) -> Option<()> {
    if profile >= 2 {
        b.f(1)?;
    }
    let color_space = b.f(3)?;
    if color_space != 7 {
        b.f(1)?;
        if profile == 1 || profile == 3 {
            b.f(3)?; // subsampling x, y, reserved
        }
    } else if profile == 1 || profile == 3 {
        b.f(1)?;
    }
    Some(())
}

fn frame_size(b: &mut Bits) -> Option<(u32, u32)> {
    let w = b.f(16)? + 1;
    let h = b.f(16)? + 1;
    Some((w, h))
}

fn render_size(b: &mut Bits) -> Option<()> {
    if b.f(1)? == 1 {
        b.f(32)?;
    }
    Some(())
}

/// Returned instead of an offset by frames that legitimately carry no tile data.
pub const NO_TILES: usize = usize::MAX;

/// Byte offset of the tile data within `frame`, or `None` if the header is not
/// a well-formed VP9 uncompressed header.
pub fn tile_offset(frame: &[u8], seq_width: u32) -> Option<(usize, usize)> {
    let mut b = Bits { data: frame, pos: 0 };
    if b.f(2)? != 2 {
        return None; // frame marker
    }
    let profile = b.f(1)? | (b.f(1)? << 1);
    if profile == 3 && b.f(1)? != 0 {
        return None;
    }
    if b.f(1)? == 1 {
        return Some((NO_TILES, 0)); // show_existing_frame: valid, carries no tile data
    }
    let key_frame = b.f(1)? == 0;
    let show_frame = b.f(1)? == 1;
    let error_res = b.f(1)? == 1;

    let sync = |b: &mut Bits| -> Option<()> {
        if b.f(8)? == 0x49 && b.f(8)? == 0x83 && b.f(8)? == 0x42 {
            Some(())
        } else {
            None
        }
    };

    let (width, height);
    if key_frame {
        sync(&mut b)?;
        color_config(&mut b, profile)?;
        (width, height) = frame_size(&mut b)?;
        render_size(&mut b)?;
    } else {
        let intra_only = if show_frame { 0 } else { b.f(1)? };
        if !error_res {
            b.f(2)?; // reset_frame_context
        }
        if intra_only == 1 {
            sync(&mut b)?;
            if profile > 0 {
                color_config(&mut b, profile)?;
            }
            b.f(8)?; // refresh_frame_flags
            (width, height) = frame_size(&mut b)?;
            render_size(&mut b)?;
        } else {
            b.f(8)?; // refresh_frame_flags
            b.f(12)?; // 3 x (ref_frame_idx f(3) + sign_bias f(1))
            // frame_size_with_refs: sizes come from a reference unless none matches
            let mut found = false;
            for _ in 0..3 {
                if b.f(1)? == 1 {
                    found = true;
                    break;
                }
            }
            if found {
                // Size inherited from the reference: for these clips that is the
                // stream width the caller read off the IVF header.
                render_size(&mut b)?;
                b.f(1)?; // allow_high_precision_mv
                if b.f(1)? == 0 {
                    b.f(2)?; // raw_interpolation_filter
                }
                return finish(&mut b, error_res, seq_width, frame.len());
            }
            (width, height) = frame_size(&mut b)?;
            render_size(&mut b)?;
            b.f(1)?; // allow_high_precision_mv
            if b.f(1)? == 0 {
                b.f(2)?; // raw_interpolation_filter
            }
        }
    }
    let _ = height;
    finish(&mut b, error_res, width, frame.len())
}

fn finish(b: &mut Bits, error_res: bool, width: u32, len: usize) -> Option<(usize, usize)> {
    if !error_res {
        b.f(2)?; // refresh_frame_context, frame_parallel_decoding_mode
    }
    b.f(2)?; // frame_context_idx

    // loop filter params
    b.f(9)?; // level f(6), sharpness f(3)
    if b.f(1)? == 1 && b.f(1)? == 1 {
        for _ in 0..4 {
            if b.f(1)? == 1 {
                b.s(6)?;
            }
        }
        for _ in 0..2 {
            if b.f(1)? == 1 {
                b.s(6)?;
            }
        }
    }

    // quantization params
    b.f(8)?;
    b.delta_q()?;
    b.delta_q()?;
    b.delta_q()?;

    // segmentation params
    if b.f(1)? == 1 {
        if b.f(1)? == 1 {
            for _ in 0..7 {
                if b.f(1)? == 1 {
                    b.f(8)?;
                }
            }
            if b.f(1)? == 1 {
                for _ in 0..3 {
                    if b.f(1)? == 1 {
                        b.f(8)?;
                    }
                }
            }
        }
        if b.f(1)? == 1 {
            b.f(1)?; // abs_or_delta_update
            const BITS: [usize; 4] = [8, 6, 2, 0];
            const SIGNED: [bool; 4] = [true, true, false, false];
            for _ in 0..8 {
                for j in 0..4 {
                    if b.f(1)? == 1 && BITS[j] > 0 {
                        if SIGNED[j] {
                            b.s(BITS[j])?;
                        } else {
                            b.f(BITS[j])?;
                        }
                    }
                }
            }
        }
    }

    // tile info -- the column count depends on the frame width, which an inter frame
    // inherits from a reference; the caller supplies the stream width for that case.
    let sb64_cols = ((width as usize + 7) / 8 + 7) / 8;
    let mut min_log2 = 0;
    while (64usize << min_log2) < sb64_cols {
        min_log2 += 1;
    }
    let mut max_log2 = 0;
    while (sb64_cols >> (max_log2 + 1)) >= 4 {
        max_log2 += 1;
    }
    let mut cols_log2 = min_log2;
    while cols_log2 < max_log2 {
        if b.f(1)? == 1 {
            cols_log2 += 1;
        } else {
            break;
        }
    }
    let mut rows_log2 = b.f(1)?;
    if rows_log2 == 1 {
        rows_log2 += b.f(1)?;
    }

    let header_size = b.f(16)? as usize;
    if header_size == 0 {
        return None;
    }
    let tile = (b.pos + 7) / 8 + header_size;
    if tile >= len {
        return None;
    }
    Some((tile, 1usize << (cols_log2 + rows_log2)))
}

/// Coded width of the stream, read off the opening key frame. The IVF header carries
/// the *render* size, which VP9 is free to differ from, and tile geometry follows the
/// coded one.
pub fn stream_width(first_payload: &[u8]) -> Option<u32> {
    let skip = if first_payload.starts_with(b"DKIF") { 44 } else { 12 };
    let frame = first_payload.get(skip..)?;
    let mut b = Bits { data: frame, pos: 0 };
    if b.f(2)? != 2 {
        return None;
    }
    let profile = b.f(1)? | (b.f(1)? << 1);
    if profile == 3 {
        b.f(1)?;
    }
    if b.f(1)? == 1 || b.f(1)? != 0 {
        return None; // show_existing_frame, or not a key frame
    }
    b.f(2)?; // show_frame, error_resilient
    if b.f(8)? != 0x49 || b.f(8)? != 0x83 || b.f(8)? != 0x42 {
        return None;
    }
    color_config(&mut b, profile)?;
    Some(frame_size(&mut b)?.0)
}

/// Sub-frame header prefixes the encoder emits in fixed pairs: a hidden alt-ref frame
/// carrying one of these is always followed by a visible frame carrying its partner.
/// That is four bytes of known plaintext per superframe, at an offset the index hands
/// us -- and the *first* prefix sits in the packet's plaintext prologue, so choosing
/// which pair to expect costs no key at all. Only these two occur across the corpus
/// (198 of 198 superframes); an unrecognised prefix simply skips the check.
const HEADER_PAIRS: [([u8; 4], [u8; 4]); 2] = [
    ([0x84, 0x00, 0x80, 0x49], [0x86, 0x00, 0x40, 0x96]),
    ([0x84, 0x00, 0x40, 0x85], [0x86, 0x00, 0x41, 0x0E]),
];

/// Check every sub-frame of a superframe, or the frame itself when there is no index.
/// Walked rather than collected: `frame_ok` runs on every frame of every candidate,
/// so a Vec per frame here would be the probe's biggest allocation.
fn subframes_ok(frame: &[u8], width: u32) -> bool {
    let Some(&last) = frame.last() else { return false };
    let mag = (((last >> 3) & 3) + 1) as usize;
    let n = ((last & 7) + 1) as usize;
    let sz = 2 + mag * n;
    if last & 0xE0 != 0xC0 || sz > frame.len() || frame[frame.len() - sz] != last {
        return subframe_ok(frame, width); // no index, so the frame stands alone
    }
    let idx = &frame[frame.len() - sz + 1..];
    let expect = HEADER_PAIRS.iter().find(|(a, _)| frame.starts_with(a)).map(|&(_, b)| b);
    let (mut at, end) = (0usize, frame.len() - sz);
    for i in 0..n {
        let mut size = 0usize;
        for q in 0..mag {
            size |= (idx[i * mag + q] as usize) << (8 * q);
        }
        if at + size > end {
            return false;
        }
        let sub = &frame[at..at + size];
        if i == 1 && expect.is_some_and(|want| !sub.starts_with(&want)) {
            return false;
        }
        if !subframe_ok(sub, width) {
            return false;
        }
        at += size;
    }
    at == end
}

/// Does this decrypted video payload look like real VP9? `payload` carries its 12-byte
/// IVF frame header, preceded by the 32-byte IVF file header on the very first one.
pub fn frame_ok(payload: &[u8], width: u32) -> bool {
    let skip = if payload.starts_with(b"DKIF") { 44 } else { 12 };
    if payload.len() < skip + 1 {
        return false;
    }
    subframes_ok(&payload[skip..], width)
}

fn subframe_ok(frame: &[u8], width: u32) -> bool {
    let Some((tile, tiles)) = tile_offset(frame, width) else {
        return false;
    };
    if tile == NO_TILES {
        return true;
    }
    // Every tile starts its own bool decoder, whose first bit (the marker) is zero.
    // With more than one tile they are chained by 4-byte big-endian sizes, and a
    // corrupted size almost never fits in what is left of the frame.
    let mut at = tile;
    for i in 0..tiles {
        if i + 1 < tiles {
            if at + 4 > frame.len() {
                return false;
            }
            let size = u32::from_be_bytes(frame[at..at + 4].try_into().unwrap()) as usize;
            at += 4;
            if size == 0 || at + size > frame.len() {
                return false;
            }
            if frame[at] & 0x80 != 0 {
                return false;
            }
            at += size;
        } else if at >= frame.len() || frame[at] & 0x80 != 0 {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::usm::{decrypt_video, key_table, stream, video_key};

    fn pass_rate(path: &str, key: u64) -> Option<(usize, usize)> {
        let data = std::fs::read(path).ok()?;
        let video = stream(&data, b"@SFV");
        let vk = video_key(&key_table(key));
        let width = stream_width(video[0])?;
        let (mut ok, mut total) = (0, 0);
        for p in &video {
            let mut b = p.to_vec();
            decrypt_video(&mut b, &vk);
            total += 1;
            ok += usize::from(frame_ok(&b, width));
        }
        Some((ok, total))
    }

    /// The parser must accept a correctly decrypted clip and reject a near miss --
    /// a key one column off still "decrypts", it just corrupts 1/32 of every frame.
    #[test]
    fn separates_right_key_from_near_miss() {
        for (path, key) in [
            ("../USM/RAB_CharacterLevel_Training.usm", 1984481390028583463u64),
            ("../USM/RAB_CharacterLevel_GetReward.usm", 7594837766035039342),
        ] {
            let Some((ok, total)) = pass_rate(path, key) else { continue };
            assert!(ok == total, "{path}: only {ok}/{total} frames parsed with the real key");
            // One column off: only the frames whose tile offset happens to land in that
            // column break, so the test is "any frame fails", not "most frames fail".
            let (bad, _) = pass_rate(path, key ^ 0xFF).unwrap();
            assert!(bad < total, "{path}: near miss passed every frame");
        }
    }
}
