use std::fmt;

use ych_platform::joblog::{self, ReadPage, ViewRegions};
use ych_text::redact::{
    Cut, JsonScanState, MaskSpan, PARTIAL_PLACEHOLDER, Policy, Redactor, merge_mask_spans, region as region_ctx,
};

use super::store::JobStore;

impl JobStore {
    /// Mask the head and optional tail regions of one response, resolving
    /// all colliding placeholder ids in a single batch (spec §14.3).
    pub(super) fn redact_regions(
        &self,
        scope: &str,
        regions: ViewRegions,
        policy: Policy,
    ) -> (MaskedRegion, Option<MaskedRegion>, joblog::Stats) {
        let stats = regions.stats;
        let redactor = self.redactor();
        let tail_present = regions.tail.is_some();
        let mut prepared = Vec::with_capacity(1 + usize::from(tail_present));
        prepared.push(prepare_region(&redactor, policy, regions.head));
        if let Some(tail) = regions.tail {
            prepared.push(prepare_region(&redactor, policy, tail));
        }
        let mut rendered = render_prepared(&redactor, scope, prepared).into_iter();
        let head = rendered.next().unwrap_or_else(|| MaskedRegion::empty(1, None));
        let tail = if tail_present {
            Some(rendered.next().unwrap_or_else(|| MaskedRegion::empty(head.first_line, None)))
        } else {
            None
        };
        (head, tail, stats)
    }

    /// Redact one job.output page with the prefix/suffix context from the
    /// same snapshot (spec §13.1–§13.2). If no consistent context exists the
    /// caller returns nothing (spec §13.2 Consistency).
    pub(super) fn redact_page(
        &self,
        scope: &str,
        page: &ReadPage,
        context: joblog::MaskContext,
        policy: Policy,
    ) -> String {
        if page.bytes.is_empty() {
            return String::new();
        }
        let redactor = self.redactor();
        let len = page.bytes.len();
        let prepared = prepare_window(
            &redactor,
            policy,
            0,
            page.cursor,
            &context.prefix,
            context.prefix_cut,
            page.bytes.clone(),
            vec![len],
            vec![joblog::STDOUT],
            &context.suffix,
            context.suffix_cut,
            context.ends_at_gap,
            context.json,
        );
        render_prepared(&redactor, scope, vec![prepared])
            .into_iter()
            .next()
            .map(|region| region.data)
            .unwrap_or_default()
    }
}

pub(super) struct MaskedRegion {
    pub(super) first_line: u64,
    /// Last line of the region when its masking context is unavailable and
    /// its output is blanked (spec §13.2 Consistency); omitted ranges must
    /// still cover these lines.
    pub(super) blanked: Option<u64>,
    /// Redacted text. `pieces` index into this string's bytes.
    pub(super) data: String,
    pub(super) pieces: Vec<Piece>,
}

impl fmt::Debug for MaskedRegion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never print data: it may still contain untrusted remote text.
        f.debug_struct("MaskedRegion")
            .field("first_line", &self.first_line)
            .field("blanked", &self.blanked)
            .field("data_bytes", &self.data.len())
            .field("pieces", &self.pieces.len())
            .finish()
    }
}

impl MaskedRegion {
    pub(super) fn empty(first_line: u64, blanked: Option<u64>) -> Self {
        Self { first_line, blanked, data: String::new(), pieces: Vec::new() }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Piece {
    pub(super) stream: u8,
    pub(super) start: usize,
    pub(super) end: usize,
}

fn push_piece(pieces: &mut Vec<Piece>, stream: u8, start: usize, end: usize) {
    if start >= end {
        return;
    }
    if let Some(last) = pieces.last_mut()
        && last.stream == stream
        && last.end == start
    {
        last.end = end;
        return;
    }
    pieces.push(Piece { stream, start, end });
}

/// One region read prepared for masking: P‖R‖F bytes, their mask spans and
/// the retained part of R. IDs are resolved in one batch for a whole response
/// before rendering (spec §14.3).
pub(super) struct PreparedRegion {
    first_line: u64,
    blanked: Option<u64>,
    window: Option<WindowData>,
}

impl PreparedRegion {
    fn empty(first_line: u64, blanked: Option<u64>) -> Self {
        Self { first_line, blanked, window: None }
    }
}

struct WindowData {
    /// Masked text P‖R‖F.
    bytes: Vec<u8>,
    /// Offset of R in `bytes`.
    r_offset: usize,
    r_len: usize,
    /// Retained range of R after rule 2 and the gap-end rule.
    keep_from: usize,
    keep_to: usize,
    /// Mask spans in `bytes` offsets, sorted and non-overlapping.
    spans: Vec<MaskSpan>,
    /// Cumulative chunk end offsets inside R and their stream tags.
    r_bounds: Vec<usize>,
    r_streams: Vec<u8>,
}

fn prepare_region(redactor: &Redactor, policy: Policy, region: joblog::LogRegion) -> PreparedRegion {
    let first_line = region.first_line;
    if region.chunks.is_empty() {
        return PreparedRegion::empty(first_line, None);
    }
    let Some(context) = region.context else {
        // Report the whole blanked region as unavailable output (spec §13.2 Consistency).
        let byte_len: usize = region.chunks.iter().map(|c| c.bytes.len()).sum();
        let newlines = region.chunks.iter().flat_map(|c| c.bytes.iter()).filter(|&&b| b == b'\n').count() as u64;
        let ends_newline = region.chunks.iter().rev().find_map(|c| c.bytes.last()).is_some_and(|&b| b == b'\n');
        let lines = if byte_len == 0 { 0 } else { newlines + u64::from(!ends_newline) };
        let last_line = first_line.saturating_add(lines.saturating_sub(1));
        return PreparedRegion::empty(first_line, Some(last_line));
    };
    let start = region.start;
    let total_len: usize = region.chunks.iter().map(|c| c.bytes.len()).sum();
    let mut r_bytes = Vec::with_capacity(total_len);
    let mut r_bounds: Vec<usize> = Vec::with_capacity(region.chunks.len());
    let mut r_streams: Vec<u8> = Vec::with_capacity(region.chunks.len());
    for chunk in region.chunks {
        r_bytes.extend_from_slice(&chunk.bytes);
        r_bounds.push(r_bytes.len());
        r_streams.push(chunk.stream);
    }
    prepare_window(
        redactor,
        policy,
        first_line,
        start,
        &context.prefix,
        context.prefix_cut,
        r_bytes,
        r_bounds,
        r_streams,
        &context.suffix,
        context.suffix_cut,
        context.ends_at_gap,
        context.json,
    )
}

/// Prepare one read R with preceding context P and following context F
/// (spec §13.2 region starts, region ends, cut edges). Masking always sees the
/// full P‖R‖F window; rule 2 and the gap-end rule only select which output
/// bytes of R are retained.
#[allow(clippy::too_many_arguments)]
pub(super) fn prepare_window(
    redactor: &Redactor,
    policy: Policy,
    mut first_line: u64,
    start: u64,
    prefix: &[u8],
    prefix_cut: bool,
    r_bytes: Vec<u8>,
    r_bounds: Vec<usize>,
    r_streams: Vec<u8>,
    suffix: &[u8],
    suffix_cut: bool,
    ends_at_gap: bool,
    json: Option<JsonScanState>,
) -> PreparedRegion {
    let r_len = r_bytes.len();
    if r_len == 0 {
        return PreparedRegion::empty(first_line, None);
    }
    // Rule 2: a cut prefix without a newline means R starts inside a line
    // that began before available context; omit R's output through its first
    // line break while masking it as part of R.
    let mut keep_from = 0usize;
    if policy == Policy::Full && start > 0 && prefix_cut && !prefix.contains(&b'\n') {
        match r_bytes.iter().position(|&b| b == b'\n') {
            Some(nl) => {
                keep_from = nl + 1;
                first_line = first_line.saturating_add(1);
            }
            None => keep_from = r_len,
        }
    }
    // Region ends at the pinned head's rotation gap: omit the last partial line.
    let keep_to = if ends_at_gap {
        match r_bytes.iter().rposition(|&b| b == b'\n') {
            Some(nl) => nl + 1,
            None => 0,
        }
    } else {
        r_len
    };
    if keep_from >= keep_to {
        return PreparedRegion::empty(first_line, None);
    }
    let r_offset = prefix.len();
    let mut bytes = Vec::with_capacity(prefix.len() + r_len + suffix.len());
    bytes.extend_from_slice(prefix);
    bytes.extend_from_slice(&r_bytes);
    bytes.extend_from_slice(suffix);
    let cut = Cut { start: prefix_cut, end: suffix_cut || ends_at_gap };
    let mut spans = redactor.mask_spans_from(&bytes, policy, cut, json.as_ref().unwrap_or(&JsonScanState::new()));
    if policy == Policy::Full && start > 0 && region_ctx::inside_key_block(prefix, prefix_cut, &r_bytes) {
        // Rule 4: inside a private key block, mask from the start of R through
        // the next END line (or all of R if no END line is in R yet).
        let mask_end = match find_pem_end_in_read(prefix, &r_bytes) {
            Some(end) => next_line_end(&r_bytes, end),
            None => r_len,
        };
        if mask_end > 0 {
            spans.push(MaskSpan { start: r_offset, end: r_offset + mask_end, partial: true });
            merge_mask_spans(&mut spans);
        }
    }
    PreparedRegion {
        first_line,
        blanked: None,
        window: Some(WindowData { bytes, r_offset, r_len, keep_from, keep_to, spans, r_bounds, r_streams }),
    }
}

fn next_line_end(r: &[u8], from: usize) -> usize {
    let from = from.min(r.len());
    match r[from..].iter().position(|&b| b == b'\n') {
        Some(rel) => from + rel + 1,
        None => r.len(),
    }
}

fn span_intersects_r(window: &WindowData, span: &MaskSpan) -> bool {
    let r_end = window.r_offset + window.r_len;
    span.start < r_end && span.end > window.r_offset
}

/// Resolve every whole value intersecting any region's R in one redactor call,
/// then render all regions with those IDs (spec §14.3 one call per response).
pub(super) fn render_prepared(redactor: &Redactor, scope: &str, prepared: Vec<PreparedRegion>) -> Vec<MaskedRegion> {
    let mut values: Vec<&[u8]> = Vec::new();
    for region in &prepared {
        let Some(window) = &region.window else { continue };
        for span in &window.spans {
            if !span.partial && span_intersects_r(window, span) {
                values.push(&window.bytes[span.start..span.end]);
            }
        }
    }
    let ids = redactor.resolve_ids(scope, &values);
    drop(values);
    let mut next_id = 0usize;
    prepared
        .into_iter()
        .map(|region| match region.window {
            None => MaskedRegion {
                first_line: region.first_line,
                blanked: region.blanked,
                data: String::new(),
                pieces: Vec::new(),
            },
            Some(window) => render_window(region.first_line, window, &ids, &mut next_id),
        })
        .collect()
}

#[derive(Clone)]
struct OutputEvent {
    start: usize,
    end: usize,
    replacement: String,
    mask: bool,
}

/// Find a valid UTF-8 character that crosses `boundary` in `bytes` and return
/// its raw byte range (spec §13.2 Split characters).
fn split_char_at_boundary(bytes: &[u8], boundary: usize) -> Option<(usize, usize)> {
    if boundary == 0 || boundary >= bytes.len() {
        return None;
    }
    let lo = boundary.saturating_sub(3);
    for start in (lo..boundary).rev() {
        let len = match bytes[start] {
            0xC2..=0xDF => 2,
            0xE0..=0xEF => 3,
            0xF0..=0xF4 => 4,
            _ => continue,
        };
        let end = start + len;
        if end > boundary
            && end <= bytes.len()
            && std::str::from_utf8(&bytes[start..end]).is_ok_and(|text| text.chars().count() == 1)
        {
            return Some((start, end));
        }
    }
    None
}

fn raw_stream_at(offset: usize, r_bounds: &[usize], r_streams: &[u8]) -> u8 {
    let idx = r_bounds.partition_point(|&end| end <= offset);
    r_streams.get(idx).copied().unwrap_or(joblog::STDOUT)
}

#[allow(clippy::too_many_arguments)]
fn emit_plain(
    raw_out: &mut Vec<u8>,
    raw_pieces: &mut Vec<Piece>,
    r_bytes: &[u8],
    r_bounds: &[usize],
    r_streams: &[u8],
    mut pos: usize,
    end: usize,
) {
    while pos < end {
        let idx = r_bounds.partition_point(|&bound| bound <= pos);
        let stream = r_streams.get(idx).copied().unwrap_or(joblog::STDOUT);
        let next = r_bounds.get(idx).copied().unwrap_or(end).min(end);
        let stop = if next > pos { next } else { end };
        let base = raw_out.len();
        raw_out.extend_from_slice(&r_bytes[pos..stop]);
        push_piece(raw_pieces, stream, base, raw_out.len());
        pos = stop;
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_replacement(
    raw_out: &mut Vec<u8>,
    raw_pieces: &mut Vec<Piece>,
    r_bytes: &[u8],
    r_bounds: &[usize],
    r_streams: &[u8],
    start: usize,
    end: usize,
    replacement: &str,
    keep_line_breaks: bool,
) {
    let stream = raw_stream_at(start, r_bounds, r_streams);
    let base = raw_out.len();
    raw_out.extend_from_slice(replacement.as_bytes());
    if keep_line_breaks {
        let newlines = r_bytes[start..end].iter().filter(|&&b| b == b'\n').count();
        raw_out.extend(std::iter::repeat_n(b'\n', newlines));
    }
    push_piece(raw_pieces, stream, base, raw_out.len());
}

fn render_window(first_line: u64, window: WindowData, ids: &[String], next_id: &mut usize) -> MaskedRegion {
    let WindowData { bytes, r_offset, r_len, keep_from, keep_to, spans, r_bounds, r_streams } = window;
    let r_end = r_offset + r_len;
    let r_bytes = &bytes[r_offset..r_end];

    let mut masks: Vec<OutputEvent> = Vec::new();
    for span in &spans {
        let intersects_r = span.start < r_end && span.end > r_offset;
        if !intersects_r {
            continue;
        }
        let replacement = if span.partial {
            PARTIAL_PLACEHOLDER.to_owned()
        } else {
            let id = &ids[*next_id];
            *next_id += 1;
            format!("[REDACTED:{id}]")
        };
        let start = span.start.max(r_offset) - r_offset;
        let end = span.end.min(r_end) - r_offset;
        if start < end {
            masks.push(OutputEvent { start, end, replacement, mask: true });
        }
    }
    masks.sort_unstable_by_key(|event| event.start);

    // A UTF-8 character split by R's start or end is emitted as one U+FFFD at
    // that edge (spec §13.2 Split characters).
    let mut edge_ranges: Vec<(usize, usize)> = Vec::new();
    if let Some((_, char_end)) = split_char_at_boundary(&bytes, r_offset) {
        let end = char_end.min(r_end).saturating_sub(r_offset);
        if end > 0 {
            edge_ranges.push((0, end));
        }
    }
    if let Some((char_start, _)) = split_char_at_boundary(&bytes, r_end) {
        let start = char_start.max(r_offset).saturating_sub(r_offset);
        if start < r_len {
            edge_ranges.push((start, r_len));
        }
    }
    edge_ranges.sort_unstable();
    edge_ranges.dedup();

    let mut events = masks.clone();
    for &(edge_start, edge_end) in &edge_ranges {
        // Masks take precedence; only bytes outside every mask get U+FFFD.
        let mut cur = edge_start;
        for mask in &masks {
            if mask.end <= cur {
                continue;
            }
            if mask.start >= edge_end {
                break;
            }
            if mask.start > cur {
                let stop = mask.start.min(edge_end);
                if cur < stop {
                    events.push(OutputEvent { start: cur, end: stop, replacement: "\u{FFFD}".to_owned(), mask: false });
                }
            }
            cur = cur.max(mask.end);
            if cur >= edge_end {
                break;
            }
        }
        if cur < edge_end {
            events.push(OutputEvent { start: cur, end: edge_end, replacement: "\u{FFFD}".to_owned(), mask: false });
        }
    }
    events.sort_unstable_by_key(|event| event.start);

    let mut raw_out: Vec<u8> = Vec::with_capacity(keep_to - keep_from);
    let mut raw_pieces: Vec<Piece> = Vec::new();
    let mut cursor = keep_from;
    for event in &events {
        let start = event.start.max(keep_from).max(cursor);
        let end = event.end.min(keep_to);
        if start >= end {
            continue;
        }
        if start > cursor {
            emit_plain(&mut raw_out, &mut raw_pieces, r_bytes, &r_bounds, &r_streams, cursor, start);
        }
        emit_replacement(
            &mut raw_out,
            &mut raw_pieces,
            r_bytes,
            &r_bounds,
            &r_streams,
            start,
            end,
            &event.replacement,
            event.mask,
        );
        cursor = end;
    }
    if cursor < keep_to {
        emit_plain(&mut raw_out, &mut raw_pieces, r_bytes, &r_bounds, &r_streams, cursor, keep_to);
    }

    let (data, pieces) = finalize_masked_output(raw_out, raw_pieces);
    MaskedRegion { first_line, blanked: None, data, pieces }
}

/// Lossily decode the retained raw output as one text and map piece byte
/// offsets to the decoded string's offsets.
fn finalize_masked_output(raw_out: Vec<u8>, raw_pieces: Vec<Piece>) -> (String, Vec<Piece>) {
    match String::from_utf8(raw_out) {
        Ok(data) => (data, raw_pieces),
        Err(err) => {
            let raw = err.into_bytes();
            let mut bounds: Vec<usize> = Vec::with_capacity(raw_pieces.len() * 2 + 2);
            bounds.push(0);
            bounds.push(raw.len());
            for piece in &raw_pieces {
                bounds.push(piece.start);
                bounds.push(piece.end);
            }
            bounds.sort_unstable();
            bounds.dedup();
            let (data, mapped) = lossy_with_boundaries(&raw, &bounds);
            let map = |offset: usize| -> usize {
                let idx = bounds.binary_search(&offset).unwrap_or(0);
                mapped.get(idx).copied().unwrap_or(data.len())
            };
            let pieces = raw_pieces
                .into_iter()
                .filter_map(|piece| {
                    let start = map(piece.start);
                    let end = map(piece.end);
                    (start < end).then_some(Piece { stream: piece.stream, start, end })
                })
                .collect();
            (data, pieces)
        }
    }
}

/// Lossy UTF-8 decode recording the output offset for each requested sorted
/// input boundary (used to keep chunk stream tags without a per-byte map).
fn lossy_with_boundaries(bytes: &[u8], bounds: &[usize]) -> (String, Vec<usize>) {
    let mut out = String::with_capacity(bytes.len());
    let mut result = vec![0usize; bounds.len()];
    let mut bi = 0usize;
    let mut i = 0usize;
    let fill_exact = |i: usize, out_len: usize, bi: &mut usize, result: &mut [usize]| {
        while *bi < bounds.len() && bounds[*bi] <= i {
            result[*bi] = out_len;
            *bi += 1;
        }
    };
    while i < bytes.len() {
        fill_exact(i, out.len(), &mut bi, &mut result);
        match std::str::from_utf8(&bytes[i..]) {
            Ok(rest) => {
                let base = out.len();
                let end = bytes.len();
                while bi < bounds.len() && bounds[bi] <= end {
                    let b = bounds[bi];
                    result[bi] = base + b.saturating_sub(i).min(rest.len());
                    bi += 1;
                }
                out.push_str(rest);
                i = end;
            }
            Err(e) => {
                let valid = e.valid_up_to();
                if valid > 0 {
                    let prefix = std::str::from_utf8(&bytes[i..i + valid]).expect("valid UTF-8 prefix");
                    let base = out.len();
                    let end = i + valid;
                    while bi < bounds.len() && bounds[bi] <= end {
                        let b = bounds[bi];
                        result[bi] = base + (b - i).min(valid);
                        bi += 1;
                    }
                    out.push_str(prefix);
                    i = end;
                }
                if i >= bytes.len() {
                    break;
                }
                let err_len = e.error_len().unwrap_or(bytes.len() - i).max(1).min(bytes.len() - i);
                let replacement_start = out.len();
                out.push('\u{FFFD}');
                let end = i + err_len;
                while bi < bounds.len() && bounds[bi] <= end {
                    let b = bounds[bi];
                    result[bi] = if b >= end { out.len() } else { replacement_start };
                    bi += 1;
                }
                i = end;
            }
        }
    }
    fill_exact(bytes.len(), out.len(), &mut bi, &mut result);
    while bi < result.len() {
        result[bi] = out.len();
        bi += 1;
    }
    (out, result)
}

/// Find the byte offset in `r` immediately after the first PEM private-key END
/// marker (`-----END [A-Z0-9 ]*PRIVATE KEY[A-Z0-9 ]*-----`) that ends inside `r`
/// (including one that started on the final partial line of `p`).
fn find_pem_end_in_read(p: &[u8], r: &[u8]) -> Option<usize> {
    let p_tail = match p.iter().rposition(|&b| b == b'\n') {
        Some(nl) => &p[nl + 1..],
        None => p,
    };
    let mut owned = Vec::new();
    let buf: &[u8] = if p_tail.is_empty() {
        r
    } else {
        owned.reserve(p_tail.len() + r.len());
        owned.extend_from_slice(p_tail);
        owned.extend_from_slice(r);
        &owned
    };
    let prefix = b"-----END ";
    let suffix = b"-----";
    let mut pos = 0;
    while pos + prefix.len() <= buf.len() {
        let Some(rel) = buf[pos..].windows(prefix.len()).position(|w| w == prefix) else {
            break;
        };
        let start = pos + rel;
        let label_start = start + prefix.len();
        let mut cur = label_start;
        while cur < buf.len() && (buf[cur].is_ascii_uppercase() || buf[cur].is_ascii_digit() || buf[cur] == b' ') {
            cur += 1;
        }
        if buf[cur..].starts_with(suffix) {
            let label = &buf[label_start..cur];
            if label.windows(b"PRIVATE KEY".len()).any(|w| w == b"PRIVATE KEY") {
                let end = cur + suffix.len();
                if end > p_tail.len() {
                    return Some(end - p_tail.len());
                }
            }
        }
        pos = start + 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::super::test_util::{mask, output_page, test_store};
    use super::*;

    /// Spec §13.2 rule 2: mask the full P‖R‖A, then omit R's output through
    /// its first line break. The omitted bytes still provide masking context.
    #[test]
    fn rule2_masks_before_omitting_long_line_prefix() {
        let redactor = Redactor::new(&[], b"host-key");
        let p = vec![b'a'; joblog::MASK_CONTEXT_BYTES as usize];

        // JSON field whose key is on the omitted first line of R.
        let r = b"{\"token\":\n\"DEMO_SECRET\"}\n";
        let json = mask(&redactor, Policy::Full, 1, p.len() as u64, &p, true, r, b"", false);
        assert_eq!(json.first_line, 2);
        assert!(!json.data.contains("DEMO_SECRET"), "JSON repro leaked: {:?}", json.data);
        assert!(json.data.contains("[REDACTED:"), "JSON value must be masked: {:?}", json.data);

        // Complete PEM block whose BEGIN marker is on the omitted first line.
        const BEGIN: &str = concat!("-----BEGIN ", "RSA PRIVATE KEY-----", "\n");
        const END: &str = concat!("-----END ", "RSA PRIVATE KEY-----", "\n");
        let pem = format!("{BEGIN}not-key SECRETBODY\n{END}after\n");
        let pem_out = mask(&redactor, Policy::Full, 1, p.len() as u64, &p, true, pem.as_bytes(), b"", false);
        assert!(!pem_out.data.contains("SECRETBODY"), "PEM repro leaked: {:?}", pem_out.data);
        assert!(!pem_out.data.contains("not-key"), "PEM body leaked: {:?}", pem_out.data);
        assert!(pem_out.data.contains("[REDACTED:"), "PEM block must be masked: {:?}", pem_out.data);

        // Reverse false mask: password= ends the omitted global prefix line;
        // the next line is ordinary text and must stay unchanged.
        let mut pass_p = vec![b'a'; joblog::MASK_CONTEXT_BYTES as usize - "password=".len()];
        pass_p.extend_from_slice(b"password=");
        let pass_out = mask(
            &redactor,
            Policy::Full,
            1,
            pass_p.len() as u64,
            &pass_p,
            true,
            b"DEMO_SECRET\nnormal_line\n",
            b"",
            false,
        );
        assert_eq!(pass_out.data, "normal_line\n", "next line was falsely masked");
    }

    /// Spec §13.2 Split characters: UTF-8 characters cut by R's start or end
    /// become one U+FFFD at that edge and never blank the region.
    #[test]
    fn split_utf8_characters_at_region_edges_emit_replacement() {
        let redactor = Redactor::new(&[], b"host-key");
        let ch = "中".as_bytes();
        assert_eq!(ch.len(), 3);

        let p = [b'a', ch[0]];
        let r = [ch[1], ch[2], b'b', b'\n'];
        let out = mask(&redactor, Policy::Full, 1, p.len() as u64, &p, false, &r, b"", false);
        assert_eq!(out.data, "\u{FFFD}b\n", "split at R start");

        let r = [b'a', ch[0], ch[1]];
        let a = [ch[2], b'z', b'\n'];
        let out = mask(&redactor, Policy::Full, 1, 0, b"", false, &r, &a, false);
        assert_eq!(out.data, "a\u{FFFD}", "split at R end");
    }

    /// Spec §13.2 Line breaks + JSON field state: a sensitive JSON value
    /// whose field name lies before P emits one partial placeholder plus the
    /// same number of line breaks and leaves the text after it.
    #[test]
    fn forced_json_span_preserves_line_breaks_and_following_text() -> std::io::Result<()> {
        let (store, dir) = test_store("forced-json-span", &[])?;
        let mut log = b"{\"token\":[\n".to_vec();
        log.extend_from_slice(&b"0,\n".repeat(22_000));
        let r_start = log.len() as u64;
        let r = b"\"DEMO\"\n  \n]}\nend\n";
        log.extend_from_slice(r);
        let mut w = joblog::Writer::create(&dir)?;
        w.append(joblog::STDOUT, &log)?;
        drop(w);
        let out = output_page(&store, r_start, r.len() as u64)?.data;
        assert!(!out.contains("DEMO"), "forced JSON span leaked: {out:?}");
        assert!(out.starts_with(PARTIAL_PLACEHOLDER), "forced JSON span not masked as partial: {out:?}");
        assert_eq!(
            out.matches('\n').count(),
            r.iter().filter(|&&b| b == b'\n').count(),
            "line breaks must be preserved: {out:?}"
        );
        assert!(out.ends_with("}\nend\n"), "text after closure must remain: {out:?}");
        let _ = std::fs::remove_dir_all(&store.state_dir);
        Ok(())
    }

    /// Spec §14.3 "Never log the mapping": Debug output of masking structures
    /// prints counts only and never exposes raw secret values or data.
    #[test]
    fn placeholder_debug_output_never_contains_secret_values() {
        let secret = "ULTRA_SECRET_VALUE_0123456789";
        let region = MaskedRegion { first_line: 1, blanked: None, data: "[REDACTED:abcd]".into(), pieces: Vec::new() };
        let dbg = format!("{region:?}");
        assert!(!dbg.contains(secret), "MaskedRegion Debug leaked value: {dbg}");
        assert!(!dbg.contains("[REDACTED:abcd]"), "MaskedRegion Debug printed data: {dbg}");
        assert!(dbg.contains("data_bytes: 15"), "MaskedRegion Debug counts missing: {dbg}");
    }

    /// Spec §13.2 rule 4 / Line breaks / Partial values: a read starting inside
    /// a private key block masks through the END line as partial and keeps the
    /// original line break count.
    #[test]
    fn rule4_block_start_emits_partial_placeholder_with_newlines() {
        let redactor = Redactor::new(&[], b"host-key");
        let p = b"-----BEGIN RSA PRIVATE KEY-----\n";
        let r = b"QUJD\nREVG\n-----END RSA PRIVATE KEY-----\nafter\n";
        let out = mask(&redactor, Policy::Full, 1, p.len() as u64, p, false, r, b"", false);
        assert!(out.data.starts_with(PARTIAL_PLACEHOLDER), "rule 4 must be partial: {:?}", out.data);
        assert!(!out.data.contains("QUJD") && !out.data.contains("REVG"), "key body leaked: {:?}", out.data);
        assert!(!out.data.contains("PRIVATE KEY"), "END marker leaked: {:?}", out.data);
        assert!(out.data.ends_with("after\n"), "text after END line must survive: {:?}", out.data);
        assert_eq!(
            out.data.matches('\n').count(),
            r.iter().filter(|&&b| b == b'\n').count(),
            "line breaks must be preserved: {:?}",
            out.data
        );
    }
}
