//! Bounded replay window for `GET /jobs/{id}/log`: reads at most
//! `max_bytes` of the log per request, never the whole file.

use std::io::{Read, Seek, SeekFrom};

pub(super) const REPLAY_MAX_BYTES: usize = 8 << 20;
const FIRST_CHUNK: usize = 64 << 10;

#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Replay {
    /// Tail mode only: bytes before the first replayed line.
    pub skipped_bytes: u64,
    /// `(start offset, text without the trailing newline)`.
    pub lines: Vec<(u64, String)>,
    /// Where a live tail picks up: just past the last complete line
    /// emitted, or the start of an unemitted trailing partial line.
    pub resume: u64,
}

pub(super) fn replay<R: Read + Seek>(
    r: &mut R,
    len: u64,
    after: Option<u64>,
    limit: usize,
    include_partial: bool,
    max_bytes: usize,
) -> std::io::Result<Replay> {
    match after {
        None => tail(r, len, limit, include_partial, max_bytes),
        Some(a) => forward(r, len, a, limit, include_partial, max_bytes),
    }
}

fn text(seg: &[u8]) -> String {
    String::from_utf8_lossy(seg.strip_suffix(b"\n").unwrap_or(seg)).into_owned()
}

fn read_at<R: Read + Seek>(r: &mut R, pos: u64, n: usize) -> std::io::Result<Vec<u8>> {
    let mut chunk = vec![0u8; n];
    r.seek(SeekFrom::Start(pos))?;
    r.read_exact(&mut chunk)?;
    Ok(chunk)
}

/// Whole lines of the window `buf` starting at file offset `pos`: a
/// leading fragment (start unknown when `pos > 0`) is dropped, and a
/// trailing partial line is kept only when `include_partial`.
fn tail_lines(buf: &[u8], pos: u64, include_partial: bool) -> Vec<(u64, &[u8])> {
    let mut out = Vec::new();
    let mut off = pos;
    for (i, seg) in buf.split_inclusive(|&b| b == b'\n').enumerate() {
        let start = off;
        off += seg.len() as u64;
        if i == 0 && pos > 0 {
            continue;
        }
        if !seg.ends_with(b"\n") && !include_partial {
            continue;
        }
        out.push((start, seg));
    }
    out
}

fn tail<R: Read + Seek>(
    r: &mut R,
    len: u64,
    limit: usize,
    include_partial: bool,
    max_bytes: usize,
) -> std::io::Result<Replay> {
    let mut pos = len;
    let mut buf: Vec<u8> = Vec::new();
    // Steps double from FIRST_CHUNK, so the cap or the file start is
    // reached well within usize::BITS rounds.
    for _ in 0..usize::BITS {
        if tail_lines(&buf, pos, include_partial).len() >= limit {
            break;
        }
        let step = (buf.len().max(FIRST_CHUNK).min(max_bytes - buf.len()) as u64).min(pos);
        if step == 0 {
            break;
        }
        pos -= step;
        let mut chunk = read_at(r, pos, step as usize)?;
        chunk.extend_from_slice(&buf);
        buf = chunk;
    }
    let lines = tail_lines(&buf, pos, include_partial);
    if pos > 0 && !buf[..buf.len().saturating_sub(1)].contains(&b'\n') {
        // The last line is longer than the window: emit the window as
        // one piece so the tail is not blank and live resumes past it.
        return Ok(Replay {
            skipped_bytes: pos,
            lines: vec![(pos, text(&buf))],
            resume: len,
        });
    }
    let keep = &lines[lines.len().saturating_sub(limit)..];
    let resume = if include_partial || buf.ends_with(b"\n") {
        len
    } else {
        // pos > 0 with no newline returned above, so None means pos == 0.
        buf.iter().rposition(|&b| b == b'\n').map_or(0, |i| pos + i as u64 + 1)
    };
    Ok(Replay {
        skipped_bytes: keep.first().map_or(resume, |(o, _)| *o),
        lines: keep.iter().map(|(o, s)| (*o, text(s))).collect(),
        resume,
    })
}

/// At most `max_bytes` of the log from `start`, stopping early once
/// more than `limit` lines are in hand; `true` when it reached EOF.
fn window<R: Read + Seek>(
    r: &mut R,
    len: u64,
    start: u64,
    limit: usize,
    max_bytes: usize,
) -> std::io::Result<(Vec<u8>, bool)> {
    let mut buf: Vec<u8> = Vec::new();
    let mut newlines = 0usize;
    let avail = len.saturating_sub(start);
    let want = avail.min(max_bytes as u64) as usize;
    while newlines <= limit {
        let step = buf.len().max(FIRST_CHUNK).min(want - buf.len());
        let chunk = read_at(r, start + buf.len() as u64, step)?;
        if chunk.is_empty() {
            break;
        }
        newlines += chunk.iter().filter(|&&b| b == b'\n').count();
        buf.extend_from_slice(&chunk);
    }
    let at_eof = buf.len() as u64 == avail;
    Ok((buf, at_eof))
}

/// A line longer than `max_bytes` is cut into `max_bytes` pieces, each
/// its own line at its own offset, the same cut the live tail makes.
fn forward<R: Read + Seek>(
    r: &mut R,
    len: u64,
    after: u64,
    limit: usize,
    include_partial: bool,
    max_bytes: usize,
) -> std::io::Result<Replay> {
    let mut out = Replay { resume: after, ..Replay::default() };
    let (buf, at_eof) = window(r, len, after, limit, max_bytes)?;
    let mut segs = buf.split_inclusive(|&b| b == b'\n');
    let Some(first) = segs.next() else {
        return Ok(out);
    };
    if !first.ends_with(b"\n") && first.len() < max_bytes {
        return Ok(out);
    }
    out.resume += first.len() as u64;
    push_lines(&mut out, segs, limit, include_partial && at_eof, max_bytes);
    if out.lines.is_empty() && !at_eof {
        // The window ended inside the next line; read one more from its
        // start so a client paging by event id always moves forward.
        let (buf, at_eof) = window(r, len, out.resume, limit, max_bytes)?;
        let segs = buf.split_inclusive(|&b| b == b'\n');
        push_lines(&mut out, segs, limit, include_partial && at_eof, max_bytes);
    }
    Ok(out)
}

fn push_lines<'a>(
    out: &mut Replay,
    segs: impl Iterator<Item = &'a [u8]>,
    limit: usize,
    partial: bool,
    max_bytes: usize,
) {
    for seg in segs {
        if out.lines.len() >= limit {
            break;
        }
        if seg.ends_with(b"\n") || seg.len() >= max_bytes {
            out.lines.push((out.resume, text(seg)));
            out.resume += seg.len() as u64;
        } else if partial {
            out.lines.push((out.resume, text(seg)));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    struct Counting<R> {
        inner: R,
        read: usize,
    }

    impl<R: Read> Read for Counting<R> {
        fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
            let n = self.inner.read(b)?;
            self.read += n;
            Ok(n)
        }
    }

    impl<R: Seek> Seek for Counting<R> {
        fn seek(&mut self, p: SeekFrom) -> std::io::Result<u64> {
            self.inner.seek(p)
        }
    }

    fn run(body: &[u8], after: Option<u64>, limit: usize, partial: bool, max: usize) -> (Replay, usize) {
        let mut c = Counting { inner: Cursor::new(body.to_vec()), read: 0 };
        let r = replay(&mut c, body.len() as u64, after, limit, partial, max).unwrap();
        (r, c.read)
    }

    fn numbered(n: usize) -> Vec<u8> {
        (0..n).flat_map(|i| format!("line {i:06}\n").into_bytes()).collect()
    }

    fn texts(r: &Replay) -> Vec<&str> {
        r.lines.iter().map(|(_, t)| t.as_str()).collect()
    }

    #[test]
    fn tail_reads_only_a_window_of_a_big_log() {
        let body = numbered(200_000);
        let (r, read) = run(&body, None, 3, true, REPLAY_MAX_BYTES);
        assert_eq!(texts(&r), ["line 199997", "line 199998", "line 199999"]);
        assert_eq!(r.skipped_bytes, 199_997 * 12);
        assert_eq!(r.resume, body.len() as u64);
        assert!(read <= FIRST_CHUNK, "read {read} bytes");
    }

    #[test]
    fn tail_byte_cap_bounds_a_large_limit() {
        let body = numbered(200_000);
        let (r, read) = run(&body, None, 100_000, true, 4096);
        assert!(read <= 4096, "read {read}");
        assert_eq!(r.lines.len(), 4096 / 12);
        assert_eq!(r.lines.last().unwrap().1, "line 199999");
        assert_eq!(r.skipped_bytes, r.lines[0].0);
        assert_eq!(r.lines[0].0 % 12, 0);
    }

    #[test]
    fn tail_small_file_has_no_skip() {
        let (r, _) = run(b"a\nb\n", None, 10, true, REPLAY_MAX_BYTES);
        assert_eq!(r.lines, [(0, "a".into()), (2, "b".into())]);
        assert_eq!(r.skipped_bytes, 0);
    }

    #[test]
    fn tail_live_holds_back_a_trailing_partial_line() {
        let (r, _) = run(b"done\npart", None, 10, false, REPLAY_MAX_BYTES);
        assert_eq!(texts(&r), ["done"]);
        assert_eq!(r.resume, 5);
        let (r, _) = run(b"part", None, 10, false, REPLAY_MAX_BYTES);
        assert!(r.lines.is_empty());
        assert_eq!(r.resume, 0);
        let (r, _) = run(b"done\npart", None, 10, true, REPLAY_MAX_BYTES);
        assert_eq!(texts(&r), ["done", "part"]);
        assert_eq!(r.resume, 9);
    }

    fn thousand_byte_lines(n: usize) -> Vec<u8> {
        (0..n).flat_map(|i| format!("{i:0999}\n").into_bytes()).collect()
    }

    #[test]
    fn tail_stops_reading_once_the_limit_is_met_exactly() {
        let body = thousand_byte_lines(200);
        let (r, read) = run(&body, None, 65, true, REPLAY_MAX_BYTES);
        assert_eq!(r.lines.len(), 65);
        assert_eq!(r.skipped_bytes, 135_000);
        assert_eq!(read, FIRST_CHUNK);
    }

    #[test]
    fn a_second_chunk_never_reads_past_the_byte_cap() {
        let body = numbered(200_000);
        let max = FIRST_CHUNK + FIRST_CHUNK / 2;
        let (r, read) = run(&body, None, 100_000, true, max);
        assert_eq!(read, max);
        assert_eq!(r.lines.last().unwrap().1, "line 199999");
        let (r, read) = run(&body, Some(0), 100_000, true, max);
        assert_eq!(read, max);
        assert_eq!(r.lines[0], (12, "line 000001".into()));
        assert_eq!(r.resume, (max / 12 * 12) as u64);
    }

    #[test]
    fn forward_reads_a_log_bigger_than_one_chunk_to_its_end() {
        let body = numbered(10_000);
        let (r, read) = run(&body, Some(12), 100_000, false, REPLAY_MAX_BYTES);
        assert_eq!(read, body.len() - 12);
        assert_eq!(r.lines.len(), 9_998);
        assert_eq!(r.lines[0], (24, "line 000002".into()));
        assert_eq!(r.lines.last().unwrap().1, "line 009999");
        assert_eq!(r.resume, body.len() as u64);
    }

    #[test]
    fn forward_counts_newlines_to_decide_on_another_chunk() {
        let body = numbered(10_000);
        let (r, _) = run(&body, Some(0), 6_000, false, REPLAY_MAX_BYTES);
        assert_eq!(r.lines.len(), 6_000);
        assert_eq!(r.lines.last().unwrap().1, "line 006000");
    }

    #[test]
    fn tail_of_an_empty_log_is_empty() {
        let (r, read) = run(b"", None, 10, true, REPLAY_MAX_BYTES);
        assert_eq!(r, Replay::default());
        assert_eq!(read, 0);
    }

    #[test]
    fn forward_skips_the_after_line_and_stops_at_limit() {
        let body = numbered(200_000);
        let (r, read) = run(&body, Some(12), 3, true, REPLAY_MAX_BYTES);
        assert_eq!(texts(&r), ["line 000002", "line 000003", "line 000004"]);
        assert_eq!(r.lines[0].0, 24);
        assert_eq!(r.resume, 60);
        assert!(read <= FIRST_CHUNK, "read {read}");
    }

    #[test]
    fn forward_mid_line_cursor_skips_to_the_next_line() {
        let (r, _) = run(b"alpha\nbeta\ngamma\n", Some(2), 10, true, REPLAY_MAX_BYTES);
        assert_eq!(r.lines, [(6, "beta".into()), (11, "gamma".into())]);
        assert_eq!(r.resume, 17);
    }

    #[test]
    fn forward_byte_cap_resumes_at_the_cut_line() {
        let body = numbered(1000);
        let (r, read) = run(&body, Some(0), 1000, false, 100);
        assert!(read <= 100);
        assert_eq!(r.lines.len(), 7);
        assert_eq!(r.resume, 96);
    }

    #[test]
    fn forward_partial_line_only_at_eof_and_only_when_asked() {
        let body = b"a\nb\npart";
        let (r, _) = run(body, Some(0), 10, true, REPLAY_MAX_BYTES);
        assert_eq!(texts(&r), ["b", "part"]);
        let (r, _) = run(body, Some(0), 10, false, REPLAY_MAX_BYTES);
        assert_eq!(texts(&r), ["b"]);
        assert_eq!(r.resume, 4);
    }

    #[test]
    fn forward_cursor_on_an_unfinished_line_resumes_there() {
        let (r, _) = run(b"a\npart", Some(2), 10, false, REPLAY_MAX_BYTES);
        assert!(r.lines.is_empty());
        assert_eq!(r.resume, 2);
        let (r, read) = run(b"a\n", Some(9), 10, false, REPLAY_MAX_BYTES);
        assert_eq!((r.lines.len(), r.resume, read), (0, 9, 0));
    }

    fn long_line_log() -> Vec<u8> {
        let mut body = b"start\n".to_vec();
        body.extend(std::iter::repeat_n(b'x', 250));
        body.extend_from_slice(b"\nafter\n");
        body
    }

    #[test]
    fn forward_walks_past_a_line_longer_than_the_window() {
        let body = long_line_log();
        let (r, _) = run(&body, Some(0), 10, false, 100);
        assert_eq!(r.lines[0], (6, "x".repeat(100)));
        let mut cursor = 0;
        let mut seen = Vec::new();
        for _ in 0..10 {
            let (r, _) = run(&body, Some(cursor), 1, false, 100);
            let Some((o, t)) = r.lines.into_iter().next() else { break };
            assert!(o > cursor, "cursor {cursor} did not advance");
            cursor = o;
            seen.push(t);
        }
        assert_eq!(seen.last().map(String::as_str), Some("after"));
        assert_eq!(seen.concat(), format!("{}after", "x".repeat(250)));
        for inside in [6, 50, 106, 200] {
            let (r, _) = run(&body, Some(inside), 10, false, 100);
            assert!(r.lines.first().is_some_and(|(o, _)| *o > inside), "stuck at {inside}");
        }
        let (r, _) = run(&body, Some(body.len() as u64), 10, true, 100);
        assert!(r.lines.is_empty());
    }

    #[test]
    fn forward_reread_holds_back_a_partial_unless_asked() {
        let mut body = b"aaaaaaaaaa\n".to_vec();
        body.extend(std::iter::repeat_n(b'b', 79));
        body.extend_from_slice(b"\ncc");
        let (r, _) = run(&body, Some(0), 10, false, 90);
        assert_eq!(r.lines, [(11, "b".repeat(79))]);
        assert_eq!(r.resume, 91);
        let (r, _) = run(&body, Some(0), 10, true, 90);
        assert_eq!(texts(&r), ["b".repeat(79), "cc".into()]);
    }

    #[test]
    fn tail_of_a_log_ending_in_an_over_cap_line_is_one_piece() {
        let mut body = b"start\n".to_vec();
        body.extend(std::iter::repeat_n(b'x', 250));
        for (partial, end) in [(true, &b"\n"[..]), (false, &b""[..]), (true, &b""[..])] {
            let mut b = body.clone();
            b.extend_from_slice(end);
            let (r, read) = run(&b, None, 10, partial, 100);
            assert!(read <= 100);
            assert_eq!(r.lines.len(), 1);
            assert_eq!(r.lines[0].0, b.len() as u64 - 100);
            assert!(r.lines[0].1.bytes().all(|c| c == b'x'));
            assert_eq!(r.resume, b.len() as u64);
        }
    }

    #[test]
    fn tail_live_keeps_a_short_trailing_partial_after_a_full_window() {
        let mut body = b"aaaa\n".to_vec();
        body.extend(std::iter::repeat_n(b'y', 95));
        let mut b = b"zz".to_vec();
        b.extend(body);
        let (r, _) = run(&b, None, 10, false, 100);
        assert!(r.lines.is_empty());
        assert_eq!(r.resume, 7);
    }
}
