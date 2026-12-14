use std::{
    fs,
    io::{BufRead, Read},
    path::Path,
};

use crate::{
    BatchFileItem, BatchFileRequest, BatchReadResult, Error, FileSlice, PackMode, Result,
    git::{RepoSource, resolve_source},
    security::{
        SecretScanner, ensure_within_root, ensure_within_root_canonical, is_sensitive_path,
        is_template_file,
    },
};

use super::{metadata_from_resolved, relativize_to_root};

pub fn read_filtered_file(
    root: &Path,
    requested: &Path,
    max_bytes: u64,
    redact: bool,
) -> Result<String> {
    const MAX_READ_BYTES: u64 = 10 * 1024 * 1024;
    if max_bytes == 0 || max_bytes > MAX_READ_BYTES {
        return Err(Error::LimitExceeded(
            "max_bytes para lectura individual debe estar entre 1 byte y 10 MiB".into(),
        ));
    }
    let canonical = ensure_within_root(root, requested)?;
    if is_sensitive_path(&canonical) {
        return Err(Error::Processing(
            "lectura bloqueada: archivo sensible".into(),
        ));
    }
    let metadata = fs::metadata(&canonical).map_err(|e| crate::error::io_error(&canonical, e))?;
    if !metadata.is_file() {
        return Err(Error::InvalidPath(canonical));
    }
    if metadata.len() > max_bytes {
        return Err(Error::LimitExceeded(format!(
            "archivo supera el límite de {max_bytes} bytes"
        )));
    }
    let file = fs::File::open(&canonical).map_err(|e| crate::error::io_error(&canonical, e))?;
    let mut bytes = Vec::with_capacity(metadata.len().min(max_bytes) as usize);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| crate::error::io_error(&canonical, e))?;
    if bytes.len() as u64 > max_bytes {
        return Err(Error::LimitExceeded(format!(
            "archivo supera el límite de {max_bytes} bytes"
        )));
    }
    if is_binary(&bytes) {
        return Err(Error::Processing(
            "archivo binario; no se devuelve contenido".into(),
        ));
    }
    let text = String::from_utf8(bytes)
        .map_err(|_| Error::Processing("el archivo no contiene UTF-8 válido".into()))?;
    if redact && !is_template_file(&canonical) {
        let custom_patterns = crate::load_project_config(root)?
            .map(|config| config.secrets.custom_patterns)
            .unwrap_or_default();
        Ok(SecretScanner::new(&custom_patterns)?
            .redact(&text)
            .0
            .into_owned())
    } else {
        Ok(text)
    }
}

pub fn read_file_range(
    root: &Path,
    requested: &Path,
    start_line: usize,
    end_line: usize,
    max_bytes: u64,
) -> Result<FileSlice> {
    const MAX_LINE_SPAN: usize = 5_000;
    if start_line == 0 {
        return Err(Error::Processing(
            "start_line debe ser mayor o igual a 1".into(),
        ));
    }
    let span = end_line
        .checked_sub(start_line)
        .ok_or_else(|| Error::Processing("end_line debe ser mayor o igual a start_line".into()))?;
    if span >= MAX_LINE_SPAN {
        return Err(Error::LimitExceeded(format!(
            "el rango solicitado supera {MAX_LINE_SPAN} líneas"
        )));
    }

    let canonical = ensure_within_root(root, requested)?;
    let metadata = fs::metadata(&canonical).map_err(|e| crate::error::io_error(&canonical, e))?;
    if !metadata.is_file() {
        return Err(Error::InvalidPath(canonical));
    }
    if metadata.len() > max_bytes {
        return Err(Error::LimitExceeded(format!(
            "archivo supera el límite de {max_bytes} bytes"
        )));
    }

    // First, count total lines efficiently by reading the file once
    let total_lines = count_lines_fast(&canonical, max_bytes)?;

    let file = fs::File::open(&canonical).map_err(|e| crate::error::io_error(&canonical, e))?;
    let mut reader = std::io::BufReader::new(file.take(max_bytes.saturating_add(1)));
    let mut lines = Vec::new();
    let mut bytes_read = 0_usize;
    let mut line_buffer = String::new();

    // Stream lines up to end_line
    for line_num in 1..=end_line {
        line_buffer.clear();
        let bytes_this_line = reader
            .read_line(&mut line_buffer)
            .map_err(|e| crate::error::io_error(&canonical, e))?;
        if bytes_this_line == 0 {
            // EOF reached
            break;
        }
        bytes_read += bytes_this_line;

        if bytes_read as u64 > max_bytes {
            return Err(Error::LimitExceeded(format!(
                "rango solicitado supera el límite de {max_bytes} bytes"
            )));
        }

        if line_num >= start_line {
            lines.push(line_buffer.trim_end_matches(['\n', '\r']).to_owned());
        }
    }

    // If we haven't reached end_line, the file is shorter
    let actual_end = total_lines.min(end_line);
    let truncated = actual_end > 0 && actual_end < total_lines;
    let next_start_line = truncated.then_some(actual_end + 1);

    let content = lines.join("\n");

    // Redact secrets from the extracted content
    let custom_patterns = crate::load_project_config(root)?
        .map(|config| config.secrets.custom_patterns)
        .unwrap_or_default();
    let redacted = SecretScanner::new(&custom_patterns)?
        .redact(&content)
        .0
        .into_owned();

    Ok(FileSlice {
        path: relativize_to_root(root, &canonical),
        start_line,
        end_line: actual_end,
        total_lines,
        content: redacted,
        truncated,
        next_start_line,
    })
}

/// Efficiently counts lines in a file up to max_bytes.
fn count_lines_fast(path: &Path, max_bytes: u64) -> Result<usize> {
    let metadata = fs::metadata(path).map_err(|e| crate::error::io_error(path, e))?;
    if metadata.len() > max_bytes {
        return Err(Error::LimitExceeded(format!(
            "archivo supera el límite de {max_bytes} bytes"
        )));
    }
    let file = fs::File::open(path).map_err(|e| crate::error::io_error(path, e))?;
    let mut reader = std::io::BufReader::new(file.take(max_bytes.saturating_add(1)));
    let mut count = 0_usize;
    let mut buf = vec![0u8; 8192];
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| crate::error::io_error(path, e))?;
        if n == 0 {
            break;
        }
        count += buf[..n].iter().filter(|&&b| b == b'\n').count();
    }
    Ok(count)
}

/// Reads one file from a local directory or remote Git repository safely.
pub fn read_repo_file(
    source: &str,
    revision: Option<String>,
    path: &str,
    max_bytes: u64,
    redact: bool,
) -> Result<String> {
    let resolved = resolve_source(RepoSource::parse(source, revision)?)?;
    read_filtered_file(&resolved.path, Path::new(path), max_bytes, redact)
}

/// Reads a bounded line range from a file inside a local or remote Git repository.
pub fn read_repo_file_range(
    source: &str,
    revision: Option<String>,
    path: &str,
    start_line: usize,
    end_line: usize,
    max_bytes: u64,
) -> Result<FileSlice> {
    let resolved = resolve_source(RepoSource::parse(source, revision)?)?;
    read_file_range(
        &resolved.path,
        Path::new(path),
        start_line,
        end_line,
        max_bytes,
    )
}

/// Reads multiple files or line ranges in a single repository resolution, keeping total
/// returned bytes bounded and isolating per-file errors cleanly.
pub fn read_repo_files_batch(
    source: &str,
    revision: Option<String>,
    requests: &[BatchFileRequest],
    max_total_bytes: u64,
) -> Result<BatchReadResult> {
    const MAX_BATCH_FILES: usize = 50;
    const MAX_PER_FILE_BYTES: u64 = 1_048_576;
    if requests.is_empty() {
        return Err(Error::Processing(
            "la lista de archivos a leer no puede estar vacía".into(),
        ));
    }
    if requests.len() > MAX_BATCH_FILES {
        return Err(Error::LimitExceeded(format!(
            "el lote supera el máximo de {MAX_BATCH_FILES} archivos por llamada"
        )));
    }
    let max_total_bytes = max_total_bytes.clamp(1, 10 * 1024 * 1024);
    let resolved = resolve_source(RepoSource::parse(source, revision)?)?;
    // Canonicalize the root once to avoid repeated canonicalization.
    let canonical_root = resolved
        .path
        .canonicalize()
        .map_err(|e| crate::error::io_error(&resolved.path, e))?;
    let repository = metadata_from_resolved(&resolved, PackMode::Full, false);

    let mut files = Vec::with_capacity(requests.len());
    let mut total_bytes = 0_u64;
    let mut warnings = Vec::new();

    for req in requests {
        let remaining = max_total_bytes.saturating_sub(total_bytes);
        if remaining == 0 {
            warnings.push(format!(
                "límite agregado de {max_total_bytes} bytes alcanzado; se omitieron lecturas restantes"
            ));
            files.push(BatchFileItem {
                path: req.path.clone(),
                start_line: req.start_line.unwrap_or(1),
                end_line: 0,
                total_lines: 0,
                truncated: false,
                next_start_line: None,
                content: None,
                error: Some("límite agregado de bytes excedido".into()),
            });
            continue;
        }
        let per_file_cap = MAX_PER_FILE_BYTES.min(remaining);
        let req_path = Path::new(&req.path);
        let outcome = match (req.start_line, req.end_line) {
            (Some(s), Some(e)) => read_file_range(&resolved.path, req_path, s, e, per_file_cap),
            (None, Some(e)) => read_file_range(&resolved.path, req_path, 1, e, per_file_cap),
            (Some(s), None) => {
                let end = s.saturating_add(4_999);
                read_file_range(&resolved.path, req_path, s, end, per_file_cap)
            }
            (None, None) => read_filtered_file(&resolved.path, req_path, per_file_cap, true)
                .and_then(|content| {
                    let total_lines = content.lines().count();
                    let canonical = ensure_within_root_canonical(&canonical_root, req_path)?;
                    Ok(FileSlice {
                        path: relativize_to_root(&resolved.path, &canonical),
                        start_line: 1,
                        end_line: total_lines,
                        total_lines,
                        content,
                        truncated: false,
                        next_start_line: None,
                    })
                }),
        };

        match outcome {
            Ok(slice) => {
                total_bytes = total_bytes.saturating_add(slice.content.len() as u64);
                files.push(BatchFileItem {
                    path: slice.path,
                    start_line: slice.start_line,
                    end_line: slice.end_line,
                    total_lines: slice.total_lines,
                    truncated: slice.truncated,
                    next_start_line: slice.next_start_line,
                    content: Some(slice.content),
                    error: None,
                });
            }
            Err(err) => {
                files.push(BatchFileItem {
                    path: req.path.clone(),
                    start_line: req.start_line.unwrap_or(1),
                    end_line: 0,
                    total_lines: 0,
                    truncated: false,
                    next_start_line: None,
                    content: None,
                    error: Some(err.to_string()),
                });
            }
        }
    }

    Ok(BatchReadResult {
        repository,
        files,
        total_bytes,
        warnings,
    })
}

pub(super) fn read_utf8_bounded(path: &Path, max_bytes: u64) -> Option<String> {
    let metadata = fs::metadata(path).ok()?;
    if !metadata.is_file() || metadata.len() > max_bytes {
        return None;
    }
    let file = fs::File::open(path).ok()?;
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > max_bytes || is_binary(&bytes) {
        return None;
    }
    String::from_utf8(bytes).ok()
}

pub(super) fn is_binary(bytes: &[u8]) -> bool {
    // A prefix can end halfway through a multi-byte UTF-8 character. Check NULs here;
    // the complete byte vector is validated with String::from_utf8 immediately after.
    bytes.contains(&0)
}
