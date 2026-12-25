use crate::backend::ClientBackend;
use anyhow::{bail, Context, Result};
use std::collections::HashSet;
use std::fs;
use std::io::{self, BufRead, BufReader};
use std::path::{Path, PathBuf};

const MAX_SCAN_FILE_BYTES: u64 = 5 * 1024 * 1024;

pub fn read_paths_from_file(path: &Path, null_delimited: bool) -> Result<Vec<PathBuf>> {
    if path == Path::new("-") {
        let stdin = io::stdin();
        let reader = stdin.lock();
        read_paths_from_reader(reader, null_delimited)
    } else {
        let file = fs::File::open(path)
            .with_context(|| format!("Failed to open path list file {:?}", path))?;
        read_paths_from_reader(BufReader::new(file), null_delimited)
    }
}

pub fn read_paths_from_reader<R: BufRead>(
    mut reader: R,
    null_delimited: bool,
) -> Result<Vec<PathBuf>> {
    let mut paths = Vec::new();
    if null_delimited {
        let mut buf = Vec::new();
        loop {
            buf.clear();
            let read = reader
                .read_until(b'\0', &mut buf)
                .context("Failed to read NUL-delimited path list")?;
            if read == 0 {
                break;
            }
            if buf.ends_with(b"\0") {
                buf.pop();
            }
            if buf.is_empty() {
                continue;
            }
            #[cfg(unix)]
            {
                use std::ffi::OsString;
                use std::os::unix::ffi::OsStringExt;
                paths.push(PathBuf::from(OsString::from_vec(std::mem::take(&mut buf))));
            }
            #[cfg(not(unix))]
            {
                let text = String::from_utf8(std::mem::take(&mut buf))
                    .context("Path list contains invalid UTF-8")?;
                paths.push(PathBuf::from(text));
            }
        }
    } else {
        let mut line = String::new();
        loop {
            line.clear();
            let read = reader
                .read_line(&mut line)
                .context("Failed to read newline-delimited path list")?;
            if read == 0 {
                break;
            }
            while line.ends_with('\n') || line.ends_with('\r') {
                line.pop();
            }
            if !line.is_empty() {
                paths.push(PathBuf::from(std::mem::take(&mut line)));
            }
        }
    }
    Ok(paths)
}

pub async fn scan_workspace(
    client: &(impl Into<ClientBackend> + Clone),
    namespace: &str,
    target_dir: Option<PathBuf>,
) -> Result<usize> {
    let dir = target_dir.unwrap_or_else(|| PathBuf::from("."));
    scan_paths(client, namespace, vec![dir]).await
}

pub async fn scan_paths(
    client: &(impl Into<ClientBackend> + Clone),
    namespace: &str,
    targets: Vec<PathBuf>,
) -> Result<usize> {
    if targets.is_empty() {
        println!("ℹ️ No target files or directories specified to scan.");
        return Ok(0);
    }

    // Validate all explicit targets before short-circuiting on empty secrets.
    let validated_targets = tokio::task::spawn_blocking(move || {
        let mut validated = Vec::with_capacity(targets.len());
        for target in targets {
            let meta = fs::metadata(&target)
                .with_context(|| format!("Cannot access scan target {:?}", target))?;
            if !meta.is_file() && !meta.is_dir() {
                bail!(
                    "Scan target {:?} is neither a regular file nor a directory",
                    target
                );
            }
            validated.push((target, meta.is_file()));
        }
        anyhow::Ok(validated)
    })
    .await
    .context("Scan target validation worker failed")??;

    if validated_targets.len() == 1 {
        let (path, is_file) = &validated_targets[0];
        if *is_file {
            println!(
                "🔍 Scanning file {:?} for potential leaks of secrets from namespace '{}'...",
                path, namespace
            );
        } else {
            println!(
                "🔍 Scanning directory {:?} for potential leaks of secrets from namespace '{}'...",
                path, namespace
            );
        }
    } else {
        println!(
            "🔍 Scanning {} path(s) for potential leaks of secrets from namespace '{}'...",
            validated_targets.len(),
            namespace
        );
    }

    let backend: ClientBackend = client.clone().into();
    let secrets = backend
        .export_namespace(namespace)
        .await
        .with_context(|| format!("Failed to retrieve secrets for namespace '{}'", namespace))?;

    if secrets.is_empty() {
        println!(
            "ℹ️ No secrets found in namespace '{}' to scan for.",
            namespace
        );
        return Ok(0);
    }

    let leak_count = tokio::task::spawn_blocking(move || {
        // Filesystem traversal is independent of the async request executor.
        let check_secrets: Vec<(&String, &String)> = secrets
            .iter()
            .filter(|(_, value)| value.trim().len() >= 6)
            .collect();
        let mut seen = HashSet::new();
        let mut count = 0;
        for (path, is_file) in validated_targets {
            if is_file {
                scan_file(&path, &check_secrets, &mut seen, &mut count, true)?;
            } else {
                scan_dir_recursive(&path, &check_secrets, &mut seen, &mut count)?;
            }
        }
        anyhow::Ok(count)
    })
    .await
    .context("Workspace scan worker failed")??;

    if leak_count == 0 {
        println!("✅ Clean! No stored secrets detected in scanned files.");
    } else {
        eprintln!(
            "\n🚨 CRITICAL: Found {} potential secret leak(s) in scanned files!\n\
            Immediate action required: Remove raw credentials from files and use 'agentsec run' instead.",
            leak_count
        );
    }

    Ok(leak_count)
}

fn scan_dir_recursive(
    dir: &Path,
    secrets: &[(&String, &String)],
    seen: &mut HashSet<PathBuf>,
    leak_count: &mut usize,
) -> Result<()> {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return Ok(()),
    };

    for entry in entries.flatten() {
        let path = entry.path();
        let file_name = match path.file_name().and_then(|n| n.to_str()) {
            Some(n) => n,
            None => continue,
        };

        // Skip ignored directories and files
        if file_name == ".git"
            || file_name == "node_modules"
            || file_name == "target"
            || file_name == ".cargo"
            || file_name == "dist"
            || file_name == "build"
            || file_name == ".vault"
            || file_name.ends_with(".enc")
        {
            continue;
        }

        if path.is_dir() {
            scan_dir_recursive(&path, secrets, seen, leak_count)?;
        } else if path.is_file() {
            scan_file(&path, secrets, seen, leak_count, false)?;
        }
    }

    Ok(())
}

fn scan_file(
    path: &Path,
    secrets: &[(&String, &String)],
    seen: &mut HashSet<PathBuf>,
    leak_count: &mut usize,
    explicit: bool,
) -> Result<()> {
    let dedupe_key = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if !seen.insert(dedupe_key) {
        return Ok(());
    }

    let meta = if explicit {
        Some(
            fs::metadata(path)
                .with_context(|| format!("Failed to read metadata for file {:?}", path))?,
        )
    } else {
        fs::metadata(path).ok()
    };

    if let Some(meta) = meta {
        if meta.len() > MAX_SCAN_FILE_BYTES {
            if explicit {
                eprintln!(
                    "ℹ️ Skipping file {:?} ({} bytes exceeds {} byte scan limit)",
                    path,
                    meta.len(),
                    MAX_SCAN_FILE_BYTES
                );
            }
            return Ok(());
        }
    }

    let bytes = if explicit {
        fs::read(path).with_context(|| format!("Failed to read file {:?}", path))?
    } else {
        match fs::read(path) {
            Ok(bytes) => bytes,
            Err(_) => return Ok(()),
        }
    };

    // Skip non-UTF-8 binary files gracefully.
    let content = match String::from_utf8(bytes) {
        Ok(content) => content,
        Err(_) => return Ok(()),
    };

    for (line_idx, line) in content.lines().enumerate() {
        for (key, secret_val) in secrets {
            if line.contains(secret_val.as_str()) {
                *leak_count += 1;
                eprintln!(
                    "🚨 LEAK FOUND: {:?}:{}: matches secret key '{}'",
                    path,
                    line_idx + 1,
                    key
                );
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn read_paths_newline_preserves_spaces_and_hashes_and_skips_empty() {
        let input = "src/main.rs\r\n\npath with spaces/file.txt\r\n#not-a-comment.env\n\r\n";
        let paths = read_paths_from_reader(Cursor::new(input.as_bytes()), false).unwrap();
        assert_eq!(
            paths,
            vec![
                PathBuf::from("src/main.rs"),
                PathBuf::from("path with spaces/file.txt"),
                PathBuf::from("#not-a-comment.env"),
            ]
        );
    }

    #[test]
    fn read_paths_null_delimited_handles_spaces_newlines_and_empty_segments() {
        let input = b"a.rs\0\0dir with spaces/file\nname.txt\0";
        let paths = read_paths_from_reader(Cursor::new(&input[..]), true).unwrap();
        assert_eq!(
            paths,
            vec![
                PathBuf::from("a.rs"),
                PathBuf::from("dir with spaces/file\nname.txt"),
            ]
        );
    }
}
