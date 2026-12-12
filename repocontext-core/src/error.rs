use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("ruta no válida: {0}")]
    InvalidPath(PathBuf),
    #[error("la ruta está fuera de las raíces permitidas: {0}")]
    PathOutsideRoot(PathBuf),
    #[error("no se permite seguir enlaces simbólicos: {0}")]
    SymlinkNotAllowed(PathBuf),
    #[error("argumento no válido: {0}")]
    InvalidArgument(String),
    #[error("origen remoto no permitido: {0}")]
    InvalidRemote(String),
    #[error("falló Git: {0}")]
    Git(String),
    #[error("no se pudo leer {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("configuración inválida: {0}")]
    Config(String),
    #[error("límite de recursos excedido: {0}")]
    LimitExceeded(String),
    #[error("no se pudo procesar el contenido: {0}")]
    Processing(String),
}

pub type Result<T> = std::result::Result<T, Error>;

pub(crate) fn io_error(path: impl Into<PathBuf>, source: std::io::Error) -> Error {
    Error::Io {
        path: path.into(),
        source,
    }
}
