//! Key recovery for CRI/WannaCRI-encrypted USM video.
//!
//! The cipher only ever touches stream byte `i` with key table byte `K[i % 0x20]`,
//! and its feedback register rolls inside that same lane -- so the 32 mask bytes are
//! *independent*. That turns 2^64 into 32 x 256 guesses. Only 7 bytes of the key ever
//! reach the schedule (the top byte is dead), and each of them drives several table
//! bytes, so all 32 columns vote on all 7.
//!
//! Candidates are scored on three things: a generic byte model of VP9 payloads (weak,
//! the bitstream is nearly uniform), the concentration of each frame's final byte
//! pooled across all 32 columns (model-free, so it survives clips whose statistics
//! differ), and the VP9 superframe index, whose sub-frame sizes must add up exactly.
//! `crack` returns a ranked list for the caller to verify, not a single answer.

use crate::model::{GENERIC, TAIL};
use crate::usm::key_table;
use rayon::prelude::*;

const NCOL: usize = 0x20;
const TAILN: usize = 8; // how many bytes at the end of a packet get their own model

/// Which of the 7 effective key bytes each key table byte depends on (bitmask).
const DEPS: [u8; NCOL] = [
    0b0000001, 0b0000010, 0b0000100, 0b0001000, 0b0010000, 0b0100000, 0b1000000, 0b0000001,
    0b0000110, 0b0000011, 0b0000100, 0b0000010, 0b0000011, 0b0001110, 0b0001110, 0b0000110,
    0b0000110, 0b0000111, 0b0000110, 0b0001000, 0b0010000, 0b0100000, 0b1000000, 0b0001110,
    0b0100001, 0b0001000, 0b0011110, 0b1000000, 0b0001110, 0b0011000, 0b1100000, 0b0011000,
];
const ORDER: [usize; 7] = [1, 2, 3, 0, 4, 5, 6]; // 1 and 2 are swept jointly first
const BEAM: usize = 1024;

pub fn key_of(ck: &[u8; 7]) -> u64 {
    u64::from_le_bytes([ck[0], ck[1], ck[2], ck[3], ck[4], ck[5], ck[6], 0])
}

/// Video payloads big enough to actually be encrypted.
pub fn encrypted_packets<'a>(video: &[&'a [u8]]) -> Vec<&'a [u8]> {
    video.iter().copied().filter(|p| p.len() >= 0x240).collect()
}

/// `scores[j][v]` = log-likelihood of column j's plaintext assuming `K[j] == v`.
/// Two terms: a generic byte model over the payload, and a per-offset model of the
/// last `TAILN` bytes. The tail term is what actually separates keys.
type Scores = (Vec<[f64; 256]>, Vec<[f64; 256]>);

fn column_scores(pkts: &[&[u8]], tail_model: &[[f64; 256]]) -> Scores {
    (0..NCOL)
        .into_par_iter()
        .map(|j| {
            let mut konst = 0.0f64;
            let mut even = [0.0f64; 256];
            // (offset from packet end, whether t is even, running xor of the column)
            let mut samples: Vec<(usize, bool, u8)> = Vec::with_capacity(pkts.len());
            for p in pkts {
                let body = &p[0x40..];
                let n = body.len();
                if n <= 0x100 + j {
                    continue;
                }
                let count = (n - 0x100 - j + 0x1F) / 0x20;
                if count < 9 {
                    continue;
                }
                let last = 0x100 + j + (count - 1) * 0x20;
                let from_end = n - last;
                let mut x = 0u8;
                let mut x8 = [0u8; 8];
                let mut t = 0usize;
                let mut i = 0x100 + j;
                while i < n {
                    x ^= body[i];
                    if t < 8 {
                        x8[t] = x;
                    }
                    // plaintext p_t = X_t ^ (V2 on even t), so only even t sees the key
                    if i == last && from_end <= TAILN {
                        samples.push((from_end, t % 2 == 0, x));
                    } else if t % 2 == 1 {
                        konst += GENERIC[x as usize];
                    } else {
                        even[x as usize] += 1.0;
                    }
                    t += 1;
                    i += 0x20;
                }
                // Region 2 in closed form. Its plaintext is
                //   c2[m] ^ pref(m) ^ (V2 ^ 0xFF),
                // and V2 enters pref once per even step, so it cancels for m in
                // {0,1,4,5} and survives for {2,3,6,7}. Both halves then look exactly
                // like the region 1 terms already accumulated -- constant, or a lookup
                // at base ^ V2 -- so the whole 256 x 8 inner loop disappears.
                let mut p = 0u8;
                for m in 0..8 {
                    p ^= x8[m];
                    let base = body[j + m * 0x20] ^ p ^ 0xFF;
                    if matches!(m, 0 | 1 | 4 | 5) {
                        konst += GENERIC[base as usize];
                    } else {
                        even[base as usize] += 1.0;
                    }
                }
            }

            let mut body = [0.0f64; 256];
            let mut tail = [0.0f64; 256];
            for v2 in 0..256usize {
                let mut acc = konst;
                for b in 0..256usize {
                    if even[b] != 0.0 {
                        acc += even[b] * GENERIC[b ^ v2];
                    }
                }
                body[v2 ^ 0xFF] = acc;
                tail[v2 ^ 0xFF] = samples
                    .iter()
                    .map(|&(off, is_even, x)| {
                        tail_model[off - 1][if is_even { x as usize ^ v2 } else { x as usize }]
                    })
                    .sum();
            }
            (body, tail)
        })
        .collect::<Vec<_>>()
        .into_iter()
        .unzip()
}

/// Key-independent view of a packet's last 0x20 bytes. Flat arrays, not a Vec: `walk`
/// reads these millions of times, and `mask` indexes a 33-entry table whose last slot
/// is zero, making the key a lookup rather than a branch.
pub struct Tail {
    frame_len: u64,
    x: [u8; NCOL],
    mask: [u8; NCOL],
}

const NO_MASK: u8 = NCOL as u8;

pub fn tails(pkts: &[&[u8]]) -> Vec<Tail> {
    pkts.iter()
        .map(|p| {
            let region = &p[0x140..];
            // Striped so the xor accumulation vectorises. The final 0x20 bytes hold
            // each lane's last element exactly once, which is all the check needs.
            let mut acc = [0u8; NCOL];
            let mut stripes = region.chunks_exact(NCOL);
            for stripe in &mut stripes {
                let s: &[u8; NCOL] = stripe.try_into().unwrap();
                for k in 0..NCOL {
                    acc[k] ^= s[k];
                }
            }
            let rest = stripes.remainder();
            for (k, &b) in rest.iter().enumerate() {
                acc[k] ^= b;
            }
            let full = region.len() / NCOL;
            let (mut x, mut mask) = ([0u8; NCOL], [0u8; NCOL]);
            for (slot, i) in (region.len() - NCOL..region.len()).enumerate() {
                let c = i % NCOL;
                let count = full + usize::from(c < rest.len());
                x[slot] = acc[c];
                // Only even steps of the rolling cipher see the key.
                mask[slot] = if (count - 1) % 2 == 0 { c as u8 } else { NO_MASK };
            }
            Tail { frame_len: (p.len() - 12) as u64, x, mask }
        })
        .collect()
}

/// One pass over the frame ends, doing both jobs: histogram of the final bytes for the
/// concentration score, and the superframe check. `lut` folds the histogram straight
/// into log-likelihood.
fn walk(tails: &[Tail], v2: &[u8; NCOL], lut: Option<&[Vec<f64>]>) -> (f64, u32, u32) {
    let mut vv = [0u8; NCOL + 1];
    vv[..NCOL].copy_from_slice(v2);
    let mut cnt = [0u32; 256];
    let (mut zeros, mut supers) = (0u32, 0u32);
    for t in tails {
        let len = NCOL;
        let at = |from_end: usize| -> u8 {
            let slot = len - from_end;
            t.x[slot] ^ vv[t.mask[slot] as usize]
        };
        let last = at(1);
        cnt[last as usize] += 1;
        if last == 0 {
            zeros += 1;
            continue;
        }
        if last & 0xE0 != 0xC0 {
            continue;
        }
        let mag = (((last >> 3) & 3) + 1) as usize;
        let frames = ((last & 7) + 1) as usize;
        let sz = 2 + mag * frames;
        if sz > len || at(sz) != last {
            continue;
        }
        let mut sum = 0u64;
        for i in 0..frames {
            let mut v = 0u64;
            for q in 0..mag {
                v |= (at(sz - 1 - i * mag - q) as u64) << (8 * q);
            }
            sum += v;
        }
        if sum + sz as u64 == t.frame_len {
            supers += 1;
        }
    }
    let ll = lut.map_or(0.0, |l| (0..256).map(|b| l[b][cnt[b] as usize]).sum());
    (ll, supers, zeros)
}

/// Model-free evidence: pool every frame's final byte across all 32 columns and score
/// how *concentrated* the result is, fitting the distribution fresh per candidate (the
/// global model kept only as a `PRIOR`-frame prior so short clips cannot overfit).
/// Clips differ wildly -- one ends 52% of its frames on 0x00, another 22% -- so a fixed
/// distribution votes for the wrong key; concentration is the invariant.
const PRIOR: f64 = 20.0;

/// `lut[b][c]` = the log-likelihood contribution of seeing byte `b` exactly `c` times,
/// precomputed so the inner search never calls `ln`.
fn profile_lut(n: usize, prior: &[f64; 256]) -> Vec<Vec<f64>> {
    (0..256)
        .map(|b| {
            (0..=n)
                .map(|c| c as f64 * ((c as f64 + PRIOR * prior[b]) / (n as f64 + PRIOR)).ln())
                .collect()
        })
        .collect()
}

/// Recompute only the key table entries one key byte can reach, in dependency order.
/// Hoisted out of the 256-wide fan-out: the prefix's table is built once per beam
/// entry, each branch then touches four to fourteen bytes instead of all 32.
fn refresh(k: &mut [u8; 0x20], ck: &[u8; 7], bi: usize) {
    match bi {
        0 => {
            k[0x00] = ck[0];
            k[0x07] = k[0x00] ^ 0xFF;
            k[0x09] = k[0x01].wrapping_sub(k[0x07]);
            k[0x0C] = k[0x0B].wrapping_add(k[0x09]);
            k[0x11] = k[0x10] ^ k[0x07];
            k[0x18] = k[0x15].wrapping_add(k[0x07]);
        }
        1 => {
            k[0x01] = ck[1];
            k[0x08] = k[0x01].wrapping_add(k[0x02]);
            k[0x09] = k[0x01].wrapping_sub(k[0x07]);
            k[0x0B] = k[0x01] ^ 0xFF;
            k[0x0C] = k[0x0B].wrapping_add(k[0x09]);
            k[0x0D] = k[0x08].wrapping_sub(k[0x03]);
            k[0x0E] = k[0x0D] ^ 0xFF;
            k[0x0F] = k[0x0A].wrapping_sub(k[0x0B]);
            k[0x10] = k[0x08].wrapping_sub(k[0x0F]);
            k[0x11] = k[0x10] ^ k[0x07];
            k[0x12] = k[0x0F] ^ 0xFF;
            k[0x17] = k[0x13].wrapping_sub(k[0x0F]);
            k[0x1A] = k[0x14] ^ k[0x17];
            k[0x1C] = k[0x17].wrapping_add(0x44);
        }
        2 => {
            k[0x02] = ck[2];
            k[0x08] = k[0x01].wrapping_add(k[0x02]);
            k[0x0A] = k[0x02] ^ 0xFF;
            k[0x0D] = k[0x08].wrapping_sub(k[0x03]);
            k[0x0E] = k[0x0D] ^ 0xFF;
            k[0x0F] = k[0x0A].wrapping_sub(k[0x0B]);
            k[0x10] = k[0x08].wrapping_sub(k[0x0F]);
            k[0x11] = k[0x10] ^ k[0x07];
            k[0x12] = k[0x0F] ^ 0xFF;
            k[0x17] = k[0x13].wrapping_sub(k[0x0F]);
            k[0x1A] = k[0x14] ^ k[0x17];
            k[0x1C] = k[0x17].wrapping_add(0x44);
        }
        3 => {
            k[0x03] = ck[3].wrapping_sub(0x34);
            k[0x0D] = k[0x08].wrapping_sub(k[0x03]);
            k[0x0E] = k[0x0D] ^ 0xFF;
            k[0x13] = k[0x03] ^ 0x10;
            k[0x17] = k[0x13].wrapping_sub(k[0x0F]);
            k[0x19] = 0x21u8.wrapping_sub(k[0x13]);
            k[0x1A] = k[0x14] ^ k[0x17];
            k[0x1C] = k[0x17].wrapping_add(0x44);
            k[0x1D] = k[0x03].wrapping_add(k[0x04]);
            k[0x1F] = k[0x1D] ^ k[0x13];
        }
        4 => {
            k[0x04] = ck[4].wrapping_add(0xF9);
            k[0x14] = k[0x04].wrapping_sub(0x32);
            k[0x1A] = k[0x14] ^ k[0x17];
            k[0x1D] = k[0x03].wrapping_add(k[0x04]);
            k[0x1F] = k[0x1D] ^ k[0x13];
        }
        5 => {
            k[0x05] = ck[5] ^ 0x13;
            k[0x15] = k[0x05].wrapping_add(0xED);
            k[0x18] = k[0x15].wrapping_add(k[0x07]);
            k[0x1E] = k[0x05].wrapping_sub(k[0x16]);
        }
        _ => {
            k[0x06] = ck[6].wrapping_add(0x61);
            k[0x16] = k[0x06] ^ 0xF3;
            k[0x1B] = k[0x16].wrapping_add(k[0x16]);
            k[0x1E] = k[0x05].wrapping_sub(k[0x16]);
        }
    }
}

/// A beam entry. Deliberately small: a quarter-million get shuffled at every stage, so
/// bytes cost more than the key schedule they could have cached.
type Step = (f64, [u8; 7]);

/// Beam search over the 7 effective key bytes; every column votes, derived ones included.
///
/// Key bytes 1 and 2 are enumerated together as one 2^16 sweep: taken alone, either is
/// judged on two columns, far too little to prune on without losing the real key.
fn beam_search(body: &[[f64; 256]], tail: &[[f64; 256]]) -> Vec<[u8; 7]> {
    let col: Vec<[f64; 256]> = (0..NCOL)
        .map(|j| std::array::from_fn(|v| body[j][v] + tail[j][v]))
        .collect();
    let columns_for = |known: u8| -> Vec<usize> {
        (0..NCOL).filter(|&j| DEPS[j] & !known == 0).collect()
    };
    // Only the top BEAM matter and their order does not: the caller rescores the whole
    // beam anyway. Quickselect instead of sorting a quarter-million candidates.
    let prune = |mut cand: Vec<Step>| {
        if cand.len() > BEAM {
            cand.select_nth_unstable_by(BEAM, |a, b| b.0.partial_cmp(&a.0).unwrap());
            cand.truncate(BEAM);
        }
        cand
    };

    let mut known = (1 << 1) | (1 << 2);
    let cols = columns_for(known);
    let mut beam = prune(
        (0..1u32 << 16)
            .into_par_iter()
            .map(|v| {
                let mut ck = [0u8; 7];
                ck[1] = v as u8;
                ck[2] = (v >> 8) as u8;
                let k = key_table(key_of(&ck));
                let s = cols.iter().map(|&j| col[j][k[j] as usize]).sum::<f64>();
                (s, ck)
            })
            .collect(),
    );
    for &bi in &ORDER[2..] {
        let before = known;
        known |= 1 << bi;
        // Columns already scored cannot move: nothing they read depends on a free byte.
        let fresh: Vec<usize> =
            columns_for(known).into_iter().filter(|j| DEPS[*j] & !before != 0).collect();
        let (fresh, col) = (&fresh, &col);
        beam = prune(
            beam.par_iter()
                .flat_map_iter(|&(score, ck)| {
                    let base = key_table(key_of(&ck));
                    (0..256u16).map(move |v| {
                        let mut ck = ck;
                        ck[bi] = v as u8;
                        let mut k = base;
                        refresh(&mut k, &ck, bi);
                        let s = fresh.iter().map(|&j| col[j][k[j] as usize]).sum::<f64>();
                        (score + s, ck)
                    })
                })
                .collect(),
        );
    }
    beam.into_iter().map(|(_, c)| c).collect()
}

/// A superframe index surviving the sum check by luck costs a wrong key roughly
/// 1/8 (marker bits) * 1/256 (marker repeat) * 2^-16 (sizes add up) -- call it 18 nats
/// of evidence. The flush-byte statistic is *not* added here: the tail model in
/// `column_scores` already accounts for it, and double counting would skew the search.
const SUPERFRAME_BONUS: f64 = 60.0;
const ZERO_BONUS: f64 = 5.0;
const RESTARTS: usize = 8;
const REFINE: usize = 160; // frames the refinement objective looks at
const ALTS: usize = 24; // runners-up offered to the decoder


pub struct Cracked {
    pub key: u64,
    /// Ranked runners-up, for the caller to verify if `key` turns out wrong.
    pub candidates: Vec<u64>,
}

fn search(
    pkts: &[&[u8]],
    tl: &[Tail],
    tail_model: &[[f64; 256]],
    thorough: bool,
) -> ([u8; 7], (f64, u32, u32), f64, Vec<u64>) {
    let (body, tail) = column_scores(pkts, tail_model);
    let mut prior = [0.0f64; 256];
    for b in 0..256 {
        prior[b] = TAIL[0][b].exp();
    }
    // The refinement objective looks at a bounded slice: past a couple hundred frames
    // the extra evidence changes nothing, and the 2-opt sweep evaluates it 1.4M times.
    let refine = &tl[..tl.len().min(REFINE)];
    let lut = profile_lut(refine.len(), &prior);
    let objective = |ck: &[u8; 7]| -> (f64, u32, u32) {
        let k = key_table(key_of(ck));
        let mut v2 = [0u8; NCOL];
        let mut ll = 0.0;
        for j in 0..NCOL {
            v2[j] = k[j] ^ 0xFF;
            ll += body[j][k[j] as usize];
        }
        let (profile, supers, zeros) = walk(refine, &v2, Some(&lut));
        (ll + profile + SUPERFRAME_BONUS * supers as f64 + ZERO_BONUS * zeros as f64,
         supers, zeros)
    };
    let worse = |a: &(f64, u32, u32), b: &(f64, u32, u32)| a.0.partial_cmp(&b.0).unwrap();

    let mut ranked: Vec<((f64, u32, u32), [u8; 7])> =
        beam_search(&body, &tail).par_iter().map(|ck| (objective(ck), *ck)).collect();
    ranked.sort_unstable_by(|a, b| worse(&b.0, &a.0));

    // Hill-climb each free key byte from several beam entries -- one start often
    // stalls in a local optimum that is a single column away from the real key.
    let climbed = ranked
        .par_iter()
        .take(RESTARTS)
        .map(|&(start, ck)| {
            let (mut best, mut ck) = (start, ck);
            loop {
                let mut improved = false;
                for bi in 0..7 {
                    let found = (0..256u16)
                        .map(|v| {
                            let mut c = ck;
                            c[bi] = v as u8;
                            (objective(&c), c)
                        })
                        .max_by(|a, b| worse(&a.0, &b.0))
                        .unwrap();
                    if found.0 .0 > best.0 {
                        (best, ck, improved) = (found.0, found.1, true);
                    }
                }
                if !improved {
                    return (best, ck);
                }
            }
        })
        .collect::<Vec<_>>();

    let (mut best, mut ck) = climbed.iter().copied().max_by(|a, b| worse(&a.0, &b.0)).unwrap();

    if !thorough {
        return (ck, best, 0.0, Vec::new());
    }

    // Single-byte moves stall whenever two key bytes are wrong together (they share
    // derived columns), so sweep every pair exhaustively, harvesting runners-up on the
    // way through: a near miss is nearly always one or two bytes off.
    let pairs: Vec<(usize, usize)> = (0..7).flat_map(|a| (a + 1..7).map(move |b| (a, b))).collect();
    let mut alts = Vec::new();
    loop {
        let mut improved = false;
        alts.clear();
        // Improvements are applied pair by pair, not once per full sweep: converging in
        // two or three sweeps instead of dozens is worth more than a tidier loop.
        for &(a, b) in &pairs {
            let found: Vec<(f64, [u8; 7])> = (0..1u32 << 16)
                .into_par_iter()
                .map(|v| {
                    let mut c = ck;
                    c[a] = v as u8;
                    c[b] = (v >> 8) as u8;
                    c
                })
                .fold(Vec::new, |acc, c| keep_best(acc, (objective(&c).0, c)))
                .reduce(Vec::new, |a, b| b.into_iter().fold(a, keep_best));
            if found[0].0 > best.0 {
                (best, ck, improved) = (objective(&found[0].1), found[0].1, true);
            }
            alts.extend(found);
        }
        if !improved {
            break;
        }
    }
    alts.sort_unstable_by(|x, y| y.0.partial_cmp(&x.0).unwrap());
    alts.dedup_by_key(|(_, c)| *c);
    alts.truncate(ALTS);
    let candidates = alts.iter().map(|(_, c)| key_of(c)).collect();
    let runner_up = alts.iter().find(|(_, c)| c[..] != ck[..]).map_or(f64::NEG_INFINITY, |x| x.0);
    (ck, best, best.0 - runner_up, candidates)
}

fn keep_best(mut acc: Vec<(f64, [u8; 7])>, item: (f64, [u8; 7])) -> Vec<(f64, [u8; 7])> {
    if acc.len() < ALTS || item.0 > acc[acc.len() - 1].0 {
        acc.push(item);
        acc.sort_unstable_by(|x, y| y.0.partial_cmp(&x.0).unwrap());
        acc.truncate(ALTS);
    }
    acc
}

/// `thorough` turns on the expensive half -- an exhaustive 2-opt sweep and a ranked
/// candidate list. Most clips are solved without it, so the caller only pays for it
/// once the cheap answer has been rejected.
pub fn crack(pkts: &[&[u8]], thorough: bool) -> Option<Cracked> {
    if pkts.len() < 8 {
        return None;
    }
    let tl = tails(pkts);
    let (ck, _hard, _margin, candidates) = search(pkts, &tl, &TAIL, thorough);
    Some(Cracked {
        key: key_of(&ck),
        candidates,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The incremental refresh must land on exactly the table a full rebuild gives,
    /// following the same byte order the beam search walks.
    #[test]
    fn incremental_table_matches_full_rebuild() {
        let mut seed = 0x243F_6A88_85A3_08D3u64;
        for _ in 0..5000 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let b = seed.to_le_bytes();
            let mut ck = [0u8; 7];
            ck[1] = b[1];
            ck[2] = b[2];
            let mut k = key_table(key_of(&ck));
            for &bi in &ORDER[2..] {
                ck[bi] = b[bi];
                refresh(&mut k, &ck, bi);
                assert_eq!(k, key_table(key_of(&ck)), "diverged after byte {bi}");
            }
        }
    }
    use crate::usm::{decrypt_video, video_key};

    /// Round-trip the cipher: encrypting is the same walk with the feedback taken
    /// from the plaintext, so decrypt(encrypt(x)) must be x.
    #[test]
    fn cipher_round_trip() {
        let vk = video_key(&key_table(1984481390028583463));
        let mut data: Vec<u8> = (0..0x500u32).map(|i| (i * 37 % 251) as u8).collect();
        let orig = data.clone();
        // encrypt (WannaCRI's encrypt_video_packet)
        let n = data.len() - 0x40;
        let mut r = vk;
        for i in 0..0x100 {
            r[i % 0x20] ^= data[0x140 + i];
            data[0x40 + i] ^= r[i % 0x20];
        }
        for i in 0x100..n {
            let m = 0x20 + i % 0x20;
            let plain = data[0x40 + i];
            data[0x40 + i] ^= r[m];
            r[m] = plain ^ vk[m];
        }
        assert_ne!(data, orig);
        decrypt_video(&mut data, &vk);
        assert_eq!(data, orig);
    }
}

#[cfg(test)]
mod bench {
    use super::*;
    use crate::usm::stream;
    use std::time::Instant;

    fn timed<T>(name: &str, reps: u32, mut f: impl FnMut() -> T) {
        let mut best = f64::MAX;
        for _ in 0..reps {
            let t = Instant::now();
            std::hint::black_box(f());
            best = best.min(t.elapsed().as_secs_f64());
        }
        println!("  {name:22} {:8.1} ms", best * 1e3);
    }

    #[test]
    #[ignore]
    fn where_the_time_goes() {
        for name in ["RAB_CharacterLevel_Training.usm", "GachaPopup_Remielle_Start.usm"] {
            let Ok(data) = std::fs::read(format!("../USM/{name}")) else { continue };
            let video = stream(&data, b"@SFV");
            let pkts = encrypted_packets(&video);
            let bytes: usize = pkts.iter().map(|p| p.len()).sum();
            println!("{name}: {} packets, {:.1} MB", pkts.len(), bytes as f64 / 1e6);
            timed("column_scores", 20, || column_scores(&pkts, &TAIL));
            timed("tails", 20, || tails(&pkts));
            let (body, tail) = column_scores(&pkts, &TAIL);
            timed("beam_search", 20, || beam_search(&body, &tail));
            timed("crack (fast)", 10, || crack(&pkts, false));
            timed("crack (deep)", 3, || crack(&pkts, true));
            timed("fs::read", 20, || std::fs::read(format!("../USM/{name}")).unwrap());
        }
    }
}
