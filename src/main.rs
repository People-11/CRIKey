//! crikey -- recover the decryption key of CRI USM video and convert it to mp4.
//!
//! Double-clicked, it works on the USM folder next to the exe: keys already listed in
//! Key.json are used as they are, everything else is cracked. Clips it cannot verify
//! are left unconverted and simply named in output/failed.json.

mod aes;
mod crack;
mod model;
mod ui;
mod usm;
mod vp9;

use rayon::prelude::*;
use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use ui::{Kind, Ui};

/// Share of a 1905-clip corpus settled, measured against the game's own key table.
const ACCURACY: &str = "98%";

fn usage() -> String {
    format!(
        "\
crikey -- recover the decryption key of CRI USM (WannaCRI) video
Full explanation of the method, and the numbers behind it, in the README.

  Usage
    crikey.exe                     every .usm in the USM folder next to this exe
    crikey.exe video.usm [more...] those files
    crikey.exe video.usm --key N   decrypt with a key you supply (decimal or 0x
                                   hex), and report whether it parses as VP9
    --keys-only                    recover keys, skip the video conversion
    video.usm --aeskey HEX [--nonce HEX]
                                   newer AES-128-CTR files: decrypt with the
                                   16-byte key given (32 hex digits). The nonce
                                   is read from the file header unless given
                                   (16 hex digits). Combines with --key if the
                                   legacy cipher is on as well. Never cracked.

  Scope
    Cracking is VP9 only -- Sofdec2 also ships Sofdec.Prime, H.264 and AV1, and
    none of the evidence used here exists in those. They still decrypt and remux
    normally once a key is known, since the cipher never looks at the payload.
    Alpha (@ALP) streams are ignored; audio (@SFA) is written out raw, not muxed.
    AES-encrypted files (their header carries a nonce) cannot be cracked: the
    key has to come from --aeskey or Key.json. They are left out of output/Key.json.

    It settles {ACCURACY} of clips. The rest are named in output/failed.json and
    nothing is written for them: a wrong key still decrypts, producing a video
    that plays but looks like noise, so a guess is worse than a gap.

  Alongside the exe
    USM/         input clips (created by you)
    Key.json     optional; keys listed here are used directly, the rest cracked.
                 Field names are found by shape, so game updates that rename them
                 are harmless. Legacy keys may be decimal or 0x hex; a 32-hex-digit
                 value is the AES key, used for files whose header has a nonce.
                 What we write back is always file/key pairs.
    ffmpeg.exe   optional; otherwise ffmpeg is taken from PATH
    output/      video files, Key.json (recovered keys), failed.json
"
    )
}

fn find_ffmpeg(dirs: &[PathBuf]) -> String {
    let name = if cfg!(windows) { "ffmpeg.exe" } else { "ffmpeg" };
    dirs.iter()
        .map(|d| d.join(name))
        .find(|p| p.is_file())
        .map_or("ffmpeg".into(), |p| p.to_string_lossy().into_owned())
}

/// `"name": value` pairs of one flat JSON object, values kept as written.
fn fields(obj: &str) -> Vec<(&str, &str)> {
    let mut out = Vec::new();
    let b = obj.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] != b'"' {
            i += 1;
            continue;
        }
        let Some(name_end) = obj[i + 1..].find('"').map(|p| i + 1 + p) else { break };
        let name = &obj[i + 1..name_end];
        let rest = obj[name_end + 1..].trim_start();
        if !rest.starts_with(':') {
            i = name_end + 1;
            continue;
        }
        let value = rest[1..].trim_start();
        let end = if value.starts_with('"') {
            value[1..].find('"').map_or(value.len(), |p| p + 2)
        } else {
            value.find([',', '\n', '}']).unwrap_or(value.len())
        };
        out.push((name, value[..end].trim().trim_matches('"')));
        i = obj.len() - value.len() + end;
    }
    out
}

/// What Key.json knows about one file: the legacy key (0 = none) and/or an AES key.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Known {
    legacy: u64,
    aes: Option<[u8; 16]>,
}

/// A legacy key: decimal, or `0x`-prefixed hex.
fn parse_u64(v: &str) -> Option<u64> {
    match v.strip_prefix("0x").or_else(|| v.strip_prefix("0X")) {
        Some(h) => u64::from_str_radix(h, 16).ok(),
        None => v.parse().ok(),
    }
}

/// Keys the game already knows, indexed by file name. Entries with neither a
/// non-zero legacy key nor an AES key count as unknown.
fn load_key_json(path: &Path) -> HashMap<String, Known> {
    std::fs::read_to_string(path).map(|t| parse_key_json(&t)).unwrap_or_default()
}

/// The game remangles its field names on every update, so nothing here depends on
/// them. Reading our own `{ "file", "key" }` output falls out of the same rules.
/// The AES key is the one value that is exactly 32 hex digits, so it needs no name.
fn parse_key_json(text: &str) -> HashMap<String, Known> {
    // Every flat object that mentions a .usm path.
    let mut entries = Vec::new();
    let mut at = 0;
    while let Some(hit) = text[at..].find(".usm") {
        let pos = at + hit;
        at = pos + 4;
        if let (Some(start), Some(stop)) = (text[..pos].rfind('{'), text[pos..].find('}')) {
            entries.push(&text[start..pos + stop]);
        }
    }

    // Name the two fields from an entry whose key is unmistakable. Taking the largest
    // integer of each entry on its own is not enough: an entry the game has no key
    // for holds a zero there, and would hand us its row number instead.
    let key_field = entries.iter().find_map(|entry| {
        let &(key_name, key) = &fields(entry)
            .into_iter()
            .filter_map(|(n, v)| parse_u64(v).map(|x| (n, x)))
            .max_by_key(|(_, n)| *n)?;
        (key >= 1 << 32).then_some(key_name)
    });

    let mut out = HashMap::new();
    for entry in &entries {
        let f = fields(entry);
        let Some(&(_, file)) = f.iter().find(|(_, v)| v.to_ascii_lowercase().ends_with(".usm"))
        else {
            continue;
        };
        let legacy = key_field
            .and_then(|k| f.iter().find(|(n, _)| *n == k))
            .and_then(|(_, v)| parse_u64(v))
            .unwrap_or(0);
        let aes = f.iter().find_map(|(_, v)| aes::parse_hex::<16>(v));
        if legacy != 0 || aes.is_some() {
            let name = file.rsplit(['/', '\\']).next().unwrap_or(file);
            out.insert(name.to_string(), Known { legacy, aes });
        }
    }
    out
}

/// Sofdec2 ships four video codecs. All decrypt identically -- the cipher never looks
/// at what the payload means -- but the evidence the crack scores is VP9's alone.
struct Codec {
    name: &'static str,
    format: &'static str,    // ffmpeg demuxer for the piped stream
    container: &'static str, // what it can be remuxed into
    crackable: bool,
}

impl Codec {
    /// The first video payload is plaintext for its first 0x40 bytes, so the codec
    /// is readable with no key at all.
    fn sniff(first: &[u8]) -> Codec {
        let vp9 = Codec { name: "VP9", format: "ivf", container: "mp4", crackable: true };
        if first.starts_with(b"DKIF") {
            return match first.get(8..12) {
                Some(b"VP90") => vp9,
                Some(b"AV01") => Codec { name: "AV1", crackable: false, ..vp9 },
                _ => Codec { name: "IVF", container: "mkv", crackable: false, ..vp9 },
            };
        }
        // Annex-B or MPEG: a NAL header has bit 7 clear and a non-zero type, while
        // an MPEG stream opens on a sequence (0xB3) or picture (0x00) start code.
        let lead = first
            .windows(3)
            .position(|w| w == [0, 0, 1])
            .and_then(|p| first.get(p + 3))
            .copied()
            .unwrap_or(0xB3);
        if lead & 0x80 == 0 && lead & 0x1F != 0 {
            Codec { name: "H.264", format: "h264", container: "mp4", crackable: false }
        } else {
            Codec { name: "Sofdec.Prime", format: "mpegvideo", container: "mkv", crackable: false }
        }
    }
}

/// A USM whose video is already plaintext would be destroyed by "decrypting" it.
fn looks_encrypted(pkts: &[&[u8]]) -> bool {
    let plain_ends = pkts.iter().filter(|p| p[p.len() - 1] == 0).count();
    plain_ends * 4 < pkts.len()
}

fn decrypt_stream(video: &[&[u8]], key: u64) -> Vec<Vec<u8>> {
    let vk = usm::video_key(&usm::key_table(key));
    video
        .par_iter()
        .map(|p| {
            let mut b = p.to_vec();
            if key != 0 {
                usm::decrypt_video(&mut b, &vk);
            }
            b
        })
        .collect()
}

/// Every frame must parse as VP9. A key that is one column off still "decrypts", but
/// it corrupts 1/32 of every frame, so across a clip it always trips something.
fn parses(video: &[&[u8]], key: u64) -> bool {
    let vk = usm::video_key(&usm::key_table(key));
    let decrypt = |buf: &mut Vec<u8>, p: &[u8]| {
        buf.clear();
        buf.extend_from_slice(p);
        if key != 0 {
            usm::decrypt_video(buf, &vk);
        }
    };
    let mut first = Vec::new();
    decrypt(&mut first, video[0]);
    let Some(width) = vp9::stream_width(&first) else {
        return false;
    };
    // One scratch buffer per worker rather than a fresh allocation per frame.
    !video[..video.len().min(128)]
        .par_iter()
        .map_init(Vec::new, |buf, p| {
            decrypt(buf, p);
            !vp9::frame_ok(buf, width)
        })
        .any(|bad| bad)
}

/// Pipe the decrypted stream through ffmpeg, which only has to remux it: the video
/// payloads already carry their container headers.
fn remux(ffmpeg: &str, codec: &Codec, video: &[Vec<u8>], out: &Path) -> Result<(), String> {
    let mut child = Command::new(ffmpeg)
        .args(["-v", "error", "-nostdin", "-f", codec.format, "-i", "pipe:0", "-c:v", "copy", "-y"])
        .arg(out)
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot run ffmpeg ({e})"))?;
    {
        let mut stdin = child.stdin.take().unwrap();
        for chunk in video {
            stdin.write_all(chunk).map_err(|e| format!("ffmpeg pipe: {e}"))?;
        }
    }
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    match out.status.success() && out.stderr.is_empty() {
        true => Ok(()),
        false => Err("ffmpeg failed".into()),
    }
}

fn json_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Our own shape, not the game's: its field names are remangled every update, and
/// its row numbers are content ids we have no business inventing.
fn write_key_json(out: &Path, keys: &[(String, u64)]) -> std::io::Result<()> {
    let body = keys
        .iter()
        .map(|(name, key)| format!("  {{ \"file\": \"{}\", \"key\": {key} }}", json_escape(name)))
        .collect::<Vec<_>>()
        .join(",
");
    std::fs::write(out, format!("[
{body}
]
"))
}

/// Clips whose key could not be settled. Candidates are deliberately not listed: when
/// the crack misses it misses by a mile, so a guess would only invite misplaced trust.
fn write_failed_json(out: &Path, failed: &[String]) -> std::io::Result<()> {
    let list = failed
        .iter()
        .map(|n| format!("    \"{}\"", json_escape(n)))
        .collect::<Vec<_>>()
        .join(",\n");
    std::fs::write(
        out,
        format!(
            "{{\n  \"note\": \"No key could be verified for these; nothing was written.\",\n  \
             \"failed\": [\n{list}\n  ]\n}}\n"
        ),
    )
}

/// The AES-128-CTR layer of newer files, from the command line or Key.json.
struct AesArgs {
    cipher: aes::Aes128,
    /// Overrides the nonce in the file header.
    nonce: Option<u64>,
}

/// Strip the AES layer off every video data chunk. Each chunk restarts the counter
/// from its own frame time, so they decrypt independently.
fn aes_decrypt_video(data: &[u8], a: &AesArgs, nonce: u64) -> Vec<Vec<u8>> {
    usm::chunks(data, b"@SFV", 0)
        .par_iter()
        .map(|&(time, p)| {
            let mut b = p.to_vec();
            aes::decrypt_payload(&a.cipher, &mut b, nonce, time, 0x00);
            b
        })
        .collect()
}

enum Outcome {
    /// Key settled; the video was written unless `--keys-only`. The tag says how it
    /// was settled, kept short so every display line is the same width. The flag says
    /// whether the key belongs in output/Key.json -- not for AES files, whose legacy
    /// key alone decrypts nothing.
    Done(u64, Kind, &'static str, bool),
    /// Nothing written -- a wrong key yields a video that plays but is unwatchable.
    Unsure,
}

fn process(
    path: &Path,
    out_dir: &Path,
    ffmpeg: &str,
    convert: bool,
    known: Option<Known>,
    forced: Option<u64>,
    aes: Option<&AesArgs>,
) -> Result<Outcome, String> {
    let data = std::fs::read(path).map_err(|e| e.to_string())?;
    if data.len() < 4 || &data[..4] != b"CRID" {
        return Err("not a USM file".into());
    }
    let stem = path.file_stem().unwrap_or_default().to_string_lossy().into_owned();
    let header_nonce = usm::video_nonce(&data);
    // Key.json: the legacy key is used wherever it applies. A file whose header has a
    // nonce is AES-encrypted, and there the legacy key decrypts nothing (it parses BAD
    // even layered under AES), so the listed AES key is used instead. The command line
    // overrides both.
    let json_aes = match known {
        Some(Known { aes: Some(k), .. })
            if header_nonce.is_some() && aes.is_none() && forced.is_none() =>
        {
            Some(AesArgs { cipher: aes::Aes128::new(&k), nonce: None })
        }
        _ => None,
    };
    let aes = aes.or(json_aes.as_ref());
    let known = known.map(|k| k.legacy).filter(|&k| k != 0);
    // With --aeskey the AES layer comes off first; everything after that -- the VP9
    // check, the legacy cipher, the remux -- runs on its output unchanged.
    let unwrapped = match aes {
        Some(a) => {
            let Some(nonce) = a.nonce.or(header_nonce) else {
                return Err("no nonce in the file header: pass --nonce".into());
            };
            Some(aes_decrypt_video(&data, a, nonce))
        }
        None if header_nonce.is_some() && forced.is_none() => {
            return Err("AES-128-CTR encrypted (header has a nonce): pass --aeskey".into());
        }
        None => None,
    };
    let video: Vec<&[u8]> = match &unwrapped {
        Some(v) => v.iter().map(Vec::as_slice).collect(),
        None => usm::stream(&data, b"@SFV"),
    };
    if video.is_empty() {
        return Err("no video stream".into());
    }
    let enc = crack::encrypted_packets(&video);
    let codec = Codec::sniff(video[0]);
    // Only VP9 can be checked, so only VP9 gets checked -- everything else is taken
    // on trust, which is all we can do without evidence of our own.
    let vouches = |k: u64| !codec.crackable || parses(&video, k);

    let (key, kind, tag) = if aes.is_some() {
        // Never cracked: the legacy key is whatever was given, usually none.
        let k = forced.unwrap_or(0);
        match codec.crackable {
            false => (k, Kind::Keyed, "AES"),
            true if vouches(k) => (k, Kind::Keyed, "AES, parses"),
            true => (k, Kind::Keyed, "AES, BAD"),
        }
    } else if let Some(k) = forced {
        // A key the user wants to try: decrypt with it and say whether it holds up.
        match codec.crackable {
            false => (k, Kind::Keyed, "given"),
            true if vouches(k) => (k, Kind::Keyed, "given, parses"),
            true => (k, Kind::Keyed, "given, BAD"),
        }
    } else if enc.is_empty() || !looks_encrypted(&enc) {
        (0, Kind::Keyed, "not encrypted")
    } else if let Some(k) = known.filter(|&k| vouches(k)) {
        (k, Kind::Keyed, "Key.json")
    } else if !codec.crackable {
        return Err(format!("{} needs a key: pass --key or list it in Key.json", codec.name));
    } else {
        let Some(c) = crack::crack(&enc, false) else {
            return Err("too few frames to crack".into());
        };
        // Cheap pass first; only clips it rejects pay for the deep search.
        if parses(&video, c.key) {
            (c.key, Kind::Cracked, "cracked")
        } else {
            let deep = crack::crack(&enc, true).unwrap();
            match std::iter::once(deep.key).chain(deep.candidates).find(|&k| parses(&video, k)) {
                Some(k) => (k, Kind::Cracked, "deep search"),
                None => return Ok(Outcome::Unsure),
            }
        }
    };

    if !convert {
        return Ok(Outcome::Done(key, kind, tag, aes.is_none()));
    }
    let decrypted = decrypt_stream(&video, key);
    let out = out_dir.join(format!("{stem}.{}", codec.container));
    remux(ffmpeg, &codec, &decrypted, &out)?;

    // Audio is decrypted but only dumped raw: ffmpeg cannot read HCA.
    let audio = usm::stream(&data, b"@SFA");
    if !audio.is_empty() {
        let ak = usm::audio_key(&usm::key_table(key));
        let mut buf = Vec::with_capacity(audio.iter().map(|p| p.len()).sum());
        for p in &audio {
            let start = buf.len();
            buf.extend_from_slice(p);
            if key != 0 {
                usm::decrypt_audio(&mut buf[start..], &ak);
            }
        }
        let ext = if buf.first().is_some_and(|b| b & 0x7F == 0x48) { "hca" } else { "adx" };
        std::fs::write(out_dir.join(format!("{stem}.{ext}")), &buf).map_err(|e| e.to_string())?;
    }
    Ok(Outcome::Done(key, kind, tag, aes.is_none()))
}

fn usm_files(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut v: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e.eq_ignore_ascii_case("usm")))
        .collect();
    v.sort_unstable();
    v
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (mut forced, mut convert) = (None, true);
    let (mut aes_key, mut nonce): (Option<[u8; 16]>, Option<u64>) = (None, None);
    let mut targets: Vec<PathBuf> = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--key" | "-k" => match it.next().and_then(|v| parse_u64(v)) {
                Some(k) => forced = Some(k),
                None => return eprintln!("--key needs a 64-bit number, decimal or 0x hex"),
            },
            "--aeskey" => match it.next().and_then(|v| aes::parse_hex::<16>(v)) {
                Some(k) => aes_key = Some(k),
                None => return eprintln!("--aeskey needs 16 bytes as 32 hex digits"),
            },
            "--nonce" => match it.next().and_then(|v| aes::parse_hex::<8>(v)) {
                Some(n) => nonce = Some(u64::from_be_bytes(n)),
                None => return eprintln!("--nonce needs 8 bytes as 16 hex digits"),
            },
            "--keys-only" => convert = false,
            "-h" | "--help" | "/?" => return println!("{}", usage()),
            _ => targets.push(PathBuf::from(a)),
        }
    }

    if nonce.is_some() && aes_key.is_none() {
        return eprintln!("--nonce only means something with --aeskey");
    }
    let aes = aes_key.map(|k| AesArgs { cipher: aes::Aes128::new(&k), nonce });

    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .unwrap_or_default();
    let cwd = std::env::current_dir().unwrap_or_default();
    let interactive = targets.is_empty();

    // Double-clicked: work on the USM folder next to the exe, or in the cwd.
    let base = if interactive {
        match [&exe_dir, &cwd].into_iter().find(|d| d.join("USM").is_dir()) {
            Some(d) => {
                targets = usm_files(&d.join("USM"));
                d.clone()
            }
            None => {
                println!("{}", usage());
                return pause();
            }
        }
    } else {
        cwd.clone()
    };
    if targets.is_empty() {
        println!("{}\nThe USM folder is empty.", usage());
        return pause();
    }

    let known = [base.join("Key.json"), exe_dir.join("Key.json")]
        .iter()
        .find(|p| p.is_file())
        .map(|p| load_key_json(p))
        .unwrap_or_default();

    let out_dir = base.join("output");
    if let Err(e) = std::fs::create_dir_all(&out_dir) {
        eprintln!("cannot create {}: {e}", out_dir.display());
        return pause();
    }
    let ffmpeg = find_ffmpeg(&[exe_dir.clone(), cwd.clone(), base.clone()]);
    let from_json = targets
        .iter()
        .filter(|p| {
            known.contains_key(&*p.file_name().unwrap_or_default().to_string_lossy())
        })
        .count();
    let mut ui = Ui::start(targets.len(), rayon::current_num_threads());
    if matches!(ui, Ui::Plain) {
        println!("{} file(s), {from_json} with a key in Key.json\n", targets.len());
    }
    let started = std::time::Instant::now();

    let results: Vec<(String, Result<Outcome, String>)> = targets
        .par_iter()
        .map(|p| {
            let name = p.file_name().unwrap_or_default().to_string_lossy().into_owned();
            let r = process(p, &out_dir, &ffmpeg, convert, known.get(&name).copied(), forced,
                            aes.as_ref());
            match &r {
                Ok(Outcome::Done(key, kind, tag, _)) => {
                    ui.line(*kind, &name, &format!("{key:>20}  {tag}"))
                }
                Ok(Outcome::Unsure) => ui.line(Kind::Unsure, &name, "no key verified"),
                Err(e) => ui.line(Kind::Fail, &name, e),
            }
            (name, r)
        })
        .collect();

    let mut keys: Vec<(String, u64)> = Vec::new();
    let mut failed: Vec<String> = Vec::new();
    let (mut errors, mut keyed) = (0, 0);
    for (name, r) in results {
        match r {
            Ok(Outcome::Done(k, _, _, record)) => {
                keyed += 1;
                if record {
                    keys.push((name, k));
                }
            }
            Ok(Outcome::Unsure) => failed.push(name),
            Err(_) => errors += 1,
        }
    }
    keys.sort_unstable();
    failed.sort_unstable();

    ui.finish();
    println!(
        "\n {} of {} clips keyed in {:.1}s  ->  {}",
        ui.colour(ui::OK, &keyed.to_string()),
        targets.len(),
        started.elapsed().as_secs_f32(),
        ui.colour(ui::SOFT, &out_dir.display().to_string())
    );
    if !keys.is_empty() {
        let p = out_dir.join("Key.json");
        match write_key_json(&p, &keys) {
            Ok(()) => println!(" keys -> {}", p.display()),
            Err(e) => eprintln!("cannot write {}: {e}", p.display()),
        }
    }
    if !failed.is_empty() {
        let p = out_dir.join("failed.json");
        match write_failed_json(&p, &failed) {
            Ok(()) => println!(
                " {} clip(s) could not be verified -> {}",
                ui.colour(ui::WARN, &failed.len().to_string()),
                p.display()
            ),
            Err(e) => eprintln!("cannot write {}: {e}", p.display()),
        }
    }
    if errors > 0 {
        println!(" {errors} file(s) failed, reasons listed above");
    }
    if interactive {
        pause();
    }
}

fn pause() {
    print!("\nPress Enter to exit...");
    let _ = std::io::stdout().flush();
    let _ = std::io::stdin().read_line(&mut String::new());
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Field names are mangled afresh with every game update, so nothing may depend
    /// on them: the path is the value ending in ".usm", the key is the big integer,
    /// the row number is the small one, whatever they happen to be called and in
    /// whatever order they appear.
    #[test]
    fn key_json_fields_are_found_by_shape() {
        let text = r#"{
          "XYZPDQABCDE": [
            { "ZZQWERTYUIO": "Gacha/Gacha_Ben.usm", "AAKKLLMMNNB": 789894796995985676,
              "QQWWEERRTTY": 1, "NNBBVVCCXXZ": false },
            { "QQWWEERRTTY": 2, "AAKKLLMMNNB": 0,
              "ZZQWERTYUIO": "Activity/GachaPopup/Zero_Key.usm" },
            { "AAKKLLMMNNB": 12745300857753401115, "ZZQWERTYUIO": "Gacha\Windows_Sep.usm",
              "QQWWEERRTTY": 3 }
          ]
        }"#;
        let keys = parse_key_json(text);
        let legacy = |n: &str| keys.get(n).map(|k| k.legacy);
        assert_eq!(legacy("Gacha_Ben.usm"), Some(789894796995985676));
        assert_eq!(legacy("Windows_Sep.usm"), Some(12745300857753401115));
        assert_eq!(keys.get("Zero_Key.usm"), None, "key 0 means the game does not know it");
        assert_eq!(keys.len(), 2);
    }

    /// Newer tables write the legacy key as 0x hex and carry an AES key next to it.
    #[test]
    fn hex_legacy_and_aes_keys() {
        let text = r#"[
          { "QQ": "A/Hex.usm", "RR": 2, "SS": "0x4cd1f86a603fe1d6", "TT": "" },
          { "QQ": "A/Aes.usm", "RR": 3, "SS": "0x0000000000000000",
            "TT": "4c93e8fe1fbb5bddf42a8265d1698269" },
          { "QQ": "A/Both.usm", "RR": 4, "SS": "0xfe0b6ec2d68608b3",
            "TT": "b461b107ee19c699b806a499a73c69bf" },
          { "QQ": "A/None.usm", "RR": 5, "SS": "0x0000000000000000", "TT": "" }
        ]"#;
        let keys = parse_key_json(text);
        assert_eq!(keys["Hex.usm"], Known { legacy: 0x4cd1f86a603fe1d6, aes: None });
        assert_eq!(keys["Aes.usm"].legacy, 0);
        assert_eq!(keys["Aes.usm"].aes, aes::parse_hex("4c93e8fe1fbb5bddf42a8265d1698269"));
        assert_eq!(keys["Both.usm"].legacy, 0xfe0b6ec2d68608b3);
        assert!(keys["Both.usm"].aes.is_some());
        assert!(!keys.contains_key("None.usm"));
    }

    /// What we write must be readable by what we read -- the shape rules cover our
    /// own file/key pairs without knowing anything about them.
    #[test]
    fn our_own_output_reads_back() {
        let dir = std::env::temp_dir().join("crikey-roundtrip");
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("Key.json");
        let written = vec![("A.usm".to_string(), 5535478552780071382u64)];
        write_key_json(&p, &written).unwrap();
        assert_eq!(parse_key_json(&std::fs::read_to_string(&p).unwrap()).get("A.usm"),
                   Some(&Known { legacy: 5535478552780071382, aes: None }));
    }

    /// The game's Key.json, if present, must parse to the values it lists.
    #[test]
    fn current_key_json_still_parses() {
        let Ok(text) = std::fs::read_to_string("Key.json") else { return };
        let keys = parse_key_json(&text);
        assert_eq!(keys["TutorialBattleVideo05.usm"].legacy, 0x4cd1f86a603fe1d6);
        assert!(keys["Gacha_Evelyn.usm"].aes.is_some());
        assert!(keys.len() > 2000, "only {} keys read", keys.len());
    }
}
