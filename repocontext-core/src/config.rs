use std::{
    fs::{self, OpenOptions},
    io::{Read, Write},
    path::Path,
};

use regex::Regex;
use serde::{Deserialize, Serialize};

const MAX_PROJECT_CONFIG_BYTES: u64 = 64 * 1024;

use crate::{Error, PackConfig, Result};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ProjectConfig {
    pub pack: PackConfig,
    pub secrets: SecretConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct SecretConfig {
    pub custom_patterns: Vec<String>,
}

pub fn load_project_config(root: &Path) -> Result<Option<ProjectConfig>> {
    let path = root.join("repocontext.toml");
    let metadata = match fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(crate::error::io_error(&path, error)),
    };
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(Error::Config(
            "repocontext.toml debe ser un archivo regular y no un symlink".into(),
        ));
    }
    if metadata.len() > MAX_PROJECT_CONFIG_BYTES {
        return Err(Error::Config(
            "repocontext.toml supera el límite de 64 KiB".into(),
        ));
    }
    let file = fs::File::open(&path).map_err(|e| crate::error::io_error(&path, e))?;
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(MAX_PROJECT_CONFIG_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| crate::error::io_error(&path, e))?;
    if bytes.len() as u64 > MAX_PROJECT_CONFIG_BYTES {
        return Err(Error::Config(
            "repocontext.toml supera el límite de 64 KiB".into(),
        ));
    }
    let content = String::from_utf8(bytes)
        .map_err(|_| Error::Config("repocontext.toml debe contener UTF-8 válido".into()))?;
    let config: ProjectConfig =
        toml::from_str(&content).map_err(|e| Error::Config(format!("{}: {e}", path.display())))?;
    if config.secrets.custom_patterns.len() > 64 {
        return Err(Error::Config(
            "secrets.custom_patterns admite como máximo 64 expresiones".into(),
        ));
    }
    for pattern in &config.secrets.custom_patterns {
        if pattern.len() > 1024 {
            return Err(Error::Config(
                "cada expresión custom de secretos está limitada a 1024 bytes".into(),
            ));
        }
        let regex = Regex::new(pattern)
            .map_err(|e| Error::Config(format!("expresión de secreto inválida: {e}")))?;
        if regex
            .find("")
            .is_some_and(|matched| matched.start() == matched.end())
        {
            return Err(Error::Config(
                "las expresiones personalizadas de secretos no pueden coincidir con texto vacío"
                    .into(),
            ));
        }
    }
    Ok(Some(config))
}

pub fn write_default_config(root: &Path) -> Result<()> {
    let path = root.join("repocontext.toml");
    let example = r#"# repocontext configuration
[pack]
mode = "full"
format = "xml"
max_file_bytes = 1048576
max_total_bytes = 134217728
max_files = 20000
include_tree = true
model = "cl100k_base"

include_patterns = []
exclude_patterns = ["**/*.min.js", "**/*.map", "**/vendor/**"]

[secrets]
custom_patterns = []
"#;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .map_err(|error| {
            if error.kind() == std::io::ErrorKind::AlreadyExists {
                Error::Config(format!("{} ya existe; no se sobrescribió", path.display()))
            } else {
                crate::error::io_error(&path, error)
            }
        })?;
    file.write_all(example.as_bytes())
        .map_err(|e| crate::error::io_error(&path, e))?;
    file.sync_all()
        .map_err(|e| crate::error::io_error(&path, e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_oversized_project_configuration() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("repocontext.toml"), " ".repeat(70 * 1024)).unwrap();
        assert!(load_project_config(root.path()).is_err());
    }

    #[test]
    fn rejects_empty_match_secret_patterns() {
        let root = tempfile::tempdir().unwrap();
        fs::write(
            root.path().join("repocontext.toml"),
            "[secrets]\ncustom_patterns = [\".*\"]\n",
        )
        .unwrap();
        assert!(load_project_config(root.path()).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinked_project_configuration() {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::NamedTempFile::new().unwrap();
        symlink(outside.path(), root.path().join("repocontext.toml")).unwrap();
        assert!(load_project_config(root.path()).is_err());
    }
}
