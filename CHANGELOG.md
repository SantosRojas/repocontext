# Changelog

Todos los cambios relevantes de `repocontext` se documentan en este archivo.

El formato se basa en [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/) y el versionado sigue [Semantic Versioning](https://semver.org/lang/es/).

## [Unreleased]

### Added
- **Re-ranking semántico opcional (`--semantic` / `semantic`)**: `pack`, `audit`, `tree` y `search` pueden reordenar archivos por similitud coseno usando `all-MiniLM-L6-v2` con ONNX Runtime (`ort`) y `tokenizers`; las herramientas MCP `pack_repository`, `audit_context_tokens`, `get_project_tree` y `search_repository` aceptan `semantic: true`. La caché de embeddings por repositorio se guarda en `dirs::cache_dir()/repocontext/embeddings` (override `REPOCONTEXT_EMBEDDINGS_DIR`).
- **Índice de búsqueda invertido persistente**: `search_repository` y la CLI `search` aceptan `--use-index` (raíz local `.repocontext.search-index`) y `--use-cross-session-index` (caché de usuario `search-index.json`); MCP expone `use_index`/`use_cross_session_index` y el resultado reporta `index_prefiltered`. Se construye sobre contenido ya redactado y solo persiste trigramas hash y metadatos de archivo, nunca contenido ni secretos. Prefiltra consultas literales ASCII de al menos 3 caracteres y mantiene el escaneo exacto para regex, consultas cortas o no ASCII; los candidatos se releen, redactan y evalúan exactamente, conservando presupuestos, timeouts y redacción. Se invalida por conjunto exacto de archivos, tamaños, mtimes, `max_file_bytes`, patrones personalizados de redacción y versión, y caduca a los 7 días. `.repocontext.index` y `.repocontext.search-index` quedan excluidos del walker, y la validación del índice de metadatos compara también el conjunto exacto de archivos descubiertos.
- **Gestión de la caché de embeddings**: `repocontext cache info|gc|clean` informa y gestiona también cachés de embeddings y assets del modelo. Cuota LRU predeterminada de 256 MiB para vectores (`REPOCONTEXT_EMBEDDINGS_MAX_BYTES`, `0` desactiva), marca `.used`, poda de entradas obsoletas/inválidas antes de guardar, eliminación de directorios huérfanos, preservación de la caché del repositorio activo y contabilidad separada de los assets del modelo.

### Changed
- **Embeddings en lotes y chunks de archivo**: la inferencia ejecuta lotes ONNX rellenados de hasta 16 textos preservando el orden; cada archivo se divide en ventanas UTF-8-safe de hasta 1024 bytes respetando límites de línea y se promedian hasta 3 ventanas equiespaciadas (incluida la primera y la última) tras normalizarlas. Se deduplican lecturas de caché antes de batchear y la versión de esquema `2` invalida entradas antiguas basadas en la muestra de 8 KiB.

### Fixed
- **`tree --semantic` aplicado de verdad**: el árbol ahora reordena sus archivos con `--focus` (o `"important code"`) y, si el modelo o la inferencia fallan, conserva el orden heurístico y agrega `reranking semántico falló: …` en `warnings`; se añadió una prueba CLI que fuerza el fallo de carga del modelo.
- **Integridad de los assets del modelo**: las URLs de Hugging Face quedan fijadas a una revisión concreta; se verifica SHA-256 y tamaño exacto tanto para archivos en caché como descargados, se eliminan entradas corruptas y se reintentan fallos transitorios hasta 3 veces (HTTP 4xx, checksum o tamaño incorrectos son fatales). Las descargas se transmiten por streaming a un archivo temporal con buffer acotado mientras se calcula el hash, y las pruebas unitarias usan un servidor HTTP local para streaming, reintentos, limpieza por checksum y verificación de caché existente.
- **Modo semántico seguro y determinista**: `--semantic` es un flag booleano sin valor; el modelo ONNX Runtime se enlaza estáticamente (sin `load-dynamic` incompatible con DLLs del sistema) y `tokenizers` ya no arrastra características innecesarias; la inferencia envía `token_type_ids`, usa longitud dinámica y mean pooling ponderado por `attention_mask`; las muestras y truncados son UTF-8-safe; el orden es determinista con desempate por índice original, conserva todos los archivos y solo embebe hasta 100; la caché usa mtime en nanosegundos, escritura atómica y pruebas aisladas; los fallos de `pack` se reportan en `report.warnings` con fallback al orden heurístico; `semantic` en `repocontext.toml` se ignora (solo operador) y `PackConfig.include_lfs` recupera su tipo booleano y precedencia correcta.

## [0.2.0] - 2026-12-14

### Added
- **CI pipeline**: GitHub Actions workflow with `fmt`, `clippy -D warnings`, `test` on Linux, Windows and macOS, `cargo deny`, `cargo audit`, an MSRV 1.90 job, and an MCP stdout purity check that fails if the server writes anything to `stdout`.
- **Dependency security baseline**: `cargo deny check` and `cargo audit` pass with no advisories. `serde`/`serde_core`/`serde_derive` upgraded to 1.0.230 and `serde_json` to 1.0.157 (RUSTSEC-2026-0649/0650/0659); `chrono` (RUSTSEC-2026-0543, unmaintained) replaced by `jiff` for `analyzed_at`.
- **Test debt closed**: `git init` fixtures for `changed_since`/diff/renames/`.git/config`, an MCP stdio end-to-end handshake with `assert_cmd`, `proptest` properties for `strip_root_prefix`/`ensure_within_root`, and a `criterion` benchmark base (`pack_repository/200_files`).
- **Git cache quota and LRU eviction**: `REPOCONTEXT_GIT_CACHE_MAX_BYTES` (2 GiB by default, `0` disables), `.used` stamps, `repocontext cache gc`, quota shown by `cache info`, and a one-pass counted deletion for `cache clean`.
- **Rendered budget, renames, and split metric**: `max_rendered_tokens` with optional `fail_over_budget` (`--max-rendered-tokens`, `--fail-over-budget`), opt-in `--find-renames` for `--changed-since`, and `--split-by content|rendered` with per-chunk `rendered_tokens`.
- **Bounded search**: `max_scanned_bytes`/`timeout_ms` (`--max-scanned-bytes`, `--timeout-ms`) stop scans between file batches and report `scan_limited`/`bytes_scanned` separately from `truncated`.
- **Render incremental y presupuesto de memoria**: XML/Markdown/texto se escriben a un `io::Write` con reserva estimada (máximo 128 MiB) y liberan cada cuerpo tras serializarlo; JSON usa `to_writer_pretty` sin una segunda serialización. La salida sigue siendo byte a byte idéntica. El `pack` del MCP acepta `max_total_bytes` y usa 8 MiB por defecto (máximo 32 MiB).
- **`forbid(unsafe_code)`** in all crates (`repocontext-core`, `repocontext-mcp`, `repocontext-cli`).
- **Opaque root identifiers** in MCP: `list_roots` and resource `repocontext://roots` now return `root_id` (opaque) instead of absolute paths; error messages sanitized to not leak absolute paths.
- **`omitted_truncated` flag** in `PackReport`: set to `true` when omitted list hits 512-entry cap with a warning.
- **`--ref` actionable error** for local repositories: suggests `--changed-since` instead of confusing "remote not allowed".
- **Module split**: `inspect.rs` → `prepare/read/render/search/audit.rs`, `git.rs` → `cache/diff/remote.rs`, `mcp/lib.rs` → `tools/resources/prompts/paths.rs` — no public API changes.
- **Metadata ranking (`--focus`)**: CLI `--focus` and MCP `focus` boost file relevance by path keywords (crate/module names, path segments) in `pack`, `audit`, `tree`.
- **Optional on-disk file index**: `.repocontext.index` caches file metadata with 7-day TTL, per-file mtime/size invalidation; `SearchOptions.use_index` enables, `SearchResult.index_used` reports usage.
- **MCP workspace-tree cache**: 60s TTL in-memory cache for `repocontext://workspace-tree` and `repocontext://workspace-summary` resources.
- **Index vs walk benchmark**: `benches/index_search.rs` compares search performance with/without file index.
- **LFS opt-in download**: `--include-lfs` / `include_lfs` detects Git LFS pointers and downloads content via `git lfs checkout`/`pull`; falls back to pointer text on failure.
- **Tokenizer profiles for Gemini/Llama/Qwen**: heuristic tokenization for `gemini-*`, `llama-*`, `qwen-*` model names.
- **Stable error codes**: `ErrorCode` (E001–E010) with `Display` for programmatic handling across CLI and MCP; `Error::code()` method.
- **cargo-deny bans configuration**: transitive duplicate allowances for `foldhash`, `hashbrown`, `syn`, `windows-link`, `windows-sys`.

### Fixed
- **Git version check at startup**: `resolve_source` valida `git --version` >= 2.30.0 con mensaje accionable si Git no está instalado o es muy viejo.
- **Plantillas `.env` sin redacción**: `.env.example`, `.env.sample`, `.env.template`, `.env.dist` se leen sin redacción de placeholders; `.env` real sigue bloqueado.
- **Configuración unificada**: `build_effective_config` centraliza la precedencia (operador > proyecto > defaults) con límites siempre capeados; `include_ignored` y `redact_secrets` nunca delegados al proyecto.
- **`read_file_range` por streaming**: `BufReader` + `take()` lee solo hasta `end_line` con tope de bytes; cuenta líneas totales con pase rápido separado; evita cargar archivos enteros para rangos pequeños.
- **Canonicalización de raíz única**: `ensure_within_root_canonical` evita `canonicalize()` repetido en búsquedas, outlines y lecturas batch; usado en `search_repository`, `outline_repository`, `read_repo_files_batch`.
- **Metadatos escapados en Markdown/texto**: campos `name`, `source`, `commit`, `analyzed_at` se escapan en `render_markdown` (backticks → fullwidth, newlines → espacio) y `render_text` (newlines → espacio) para evitar salida rota.
- **`git diff` acotado en memoria**: la salida se lee por streaming con tope `max_bytes + 64 KiB`; al superarse se termina Git y el parche se marca como truncado, descartando la última línea o ruta incompleta antes de redactar.
- **`include_patterns` del proyecto no reactivan `target/` ni `node_modules/`**: los patrones de `repocontext.toml` que podrían incluir directorios excluidos por defecto se descartan; un `--include` explícito del operador mantiene el bypass.
- **`stderr` de Git drenado hasta EOF**: los comandos con salida extensa ya no pueden bloquearse ni fallar por `EPIPE`; solo se retienen los primeros 64 KiB para el mensaje de error.
- **Redacción de secretos con puntuación de código**: valores como `hunter2(super)api`, `abc<def>ghij`, `a::bcdefghij` o `ab(cd)efghij` ya no se omiten por contener `()`, `<>` o `::`; solo se conservan placeholders (`${...}`, `{{...}}`, `<UPPER>`, `$VAR`), tipos (`Option<String>`, `String`) y lecturas de runtime (`env::var`, `os.getenv`, `get_password()`).
- **Cabeceras `Authorization` y estado Git**: se redactan `Basic`, `Token` y `NTLM` además de `Bearer`; `.git/**` queda bloqueado en lectura individual y por lotes.
- **Rutas Windows case-insensitive**: `read`, `outline` y MCP `read_filtered_file` aceptan rutas absolutas dentro de la raíz permitida independientemente de mayúsculas/minúsculas (tanto en forma `C:\...` como `\\?\C:\...`).
- **Inferencia de raíz en `outline`**: resuelve la raíz desde el directorio de trabajo o el ancestro más cercano con `repocontext.toml`/`.git`, aplicando los patrones personalizados de secretos sin exigir `--root`.
- **Etiqueta de tokenizer en CLI**: el resumen (`exactos` vs `estimados`) usa el modelo efectivo (`report.model`) resuelto tras aplicar `repocontext.toml`.
- **`read_file_range` en archivos vacíos**: devuelve `end_line: 0` cuando `total_lines == 0` y expone `next_start_line` cuando el rango queda truncado.
- **`--ref` en repositorios locales**: error claro (`--ref solo se admite para repositorios remotos; para un checkout local use --changed-since <ref>`) en lugar de "origen remoto no permitido".
- **`omitted_truncated` en el reporte**: cuando la lista de archivos omitidos supera 512 entradas se marca la bandera y se emite un warning, en lugar de truncar silenciosamente.
- **`git diff` acotado en memoria**: la salida se lee por streaming con tope `max_bytes + 64 KiB`; al superarse se termina Git y el parche se marca como truncado, descartando la última línea o ruta incompleta antes de redactar.
- **`include_patterns` del proyecto no reactivan `target/` ni `node_modules/`**: los patrones de `repocontext.toml` que podrían incluir directorios excluidos por defecto se descartan; un `--include` explícito del operador mantiene el bypass.
- **`stderr` de Git drenado hasta EOF**: los comandos con salida extensa ya no pueden bloquearse ni fallar por `EPIPE`; solo se retienen los primeros 64 KiB para el mensaje de error.
- **Redacción de secretos con puntuación de código**: valores como `hunter2(super)api`, `abc<def>ghij`, `a::bcdefghij` o `ab(cd)efghij` ya no se omiten por contener `()`, `<>` o `::`; solo se conservan placeholders (`${...}`, `{{...}}`, `<UPPER>`, `$VAR`), tipos (`Option<String>`, `String`) y lecturas de runtime (`env::var`, `os.getenv`, `get_password()`).
- **Cabeceras `Authorization` y estado Git**: se redactan `Basic`, `Token` y `NTLM` además de `Bearer`; `.git/**` queda bloqueado en lectura individual y por lotes.
- **Rutas Windows case-insensitive**: `read`, `outline` y MCP `read_filtered_file` aceptan rutas absolutas dentro de la raíz permitida independientemente de mayúsculas/minúsculas (tanto en forma `C:\...` como `\\?\C:\...`).
- **Inferencia de raíz en `outline`**: resuelve la raíz desde el directorio de trabajo o el ancestro más cercano con `repocontext.toml`/`.git`, aplicando los patrones personalizados de secretos sin exigir `--root`.
- **Etiqueta de tokenizer en CLI**: el resumen (`exactos` vs `estimados`) usa el modelo efectivo (`report.model`) resuelto tras aplicar `repocontext.toml`.
- **`read_file_range` en archivos vacíos**: devuelve `end_line: 0` cuando `total_lines == 0` y expone `next_start_line` cuando el rango queda truncado.

### Changed
- **Selección por relevancia antes de leer**: `pack` ordena los candidatos por ruta y lenguaje antes de reservar `max_total_bytes`, y limita la lectura a `2× max_tokens` estimados cuando hay presupuesto de tokens. La salida sigue ordenada por ruta.
- **Búsqueda, listado y lectura por rangos** (`search_repository`, `list_repository_files`, `read_file_range` en `repocontext-core`; comandos CLI `search`, `list`, `read-range`; tools MCP `search_repository`, `list_files`, `read_file_range`):
  - Búsqueda literal o regex con límites de consulta, memoria de regex, resultados y `max_total_bytes`, siempre con redacción de secretos.
  - Lectura por rangos acotada a 5 000 líneas por llamada con reporte de truncado para paginación.
- **Formato JSON estructurado** (`OutputFormat::Json`, `--format json` en CLI y `format="json"` en MCP).
- **Salida dividida por tokens** (`pack_repository_split_with_overrides` y CLI `pack --split-output <TOKENS>` / `--split-tokens <TOKENS>`): genera partes autocontenidas (`*.part01.*`, `*.part02.*`, ...) respetando fronteras de archivo.
- **Modo diff** (`changed_since` en `PackConfig`/`PackOverrides`, CLI `pack --changed-since <REF>` y parámetro MCP `changed_since`): empaqueta archivos modificados, añadidos y no rastreados con validación anti-inyección de opciones Git.
- **Presupuesto por relevancia**: al recortar por `--max-tokens`, prioriza manifiestos/README raíz, entrypoints y código fuente sobre tests, vendor, lockfiles y archivos minificados, manteniendo el render en orden de ruta.
- **`structuredContent` en MCP**: las 7 tools estructuradas (`pack_repository`, `get_project_tree`, `audit_context_tokens`, `extract_symbols_outline`, `search_repository`, `list_files`, `read_file_range`) devuelven tanto `content` legible como `structuredContent` tipado.
- **Salida determinista** (`--deterministic` en `pack`, `tree` y `audit`; `deterministic` en MCP y `PackConfig`) omitiendo `analyzed_at`.
- **Reporte detallado de archivos omitidos** (`report.omitted` con `path` y `reason`, incluyendo archivos sensibles descartados durante el recorrido).
- **5 nuevas gramáticas Tree-sitter** para compresión AST y `outline`: **Go, Java, C#, C y C++** (10 lenguajes con AST real en total).
- **Gramática Tree-sitter para PHP** en compresión AST y `outline`: `namespace`, `use`, interfaces, traits, enums con casos, constantes, propiedades, constructores con promoción y métodos (11 lenguajes con AST real en total).
- **5 nuevas gramáticas Tree-sitter** para compresión AST y `outline`: **Ruby, Bash, Kotlin, Swift y Scala** (16 lenguajes con AST real en total). Kotlin y Swift unifican varias construcciones en `class_declaration`, así que el `kind` se deriva de la palabra clave (`class`, `interface`, `enum`, `struct`, `extension`, `object`) y las expresiones `= expr` no dejan el marcador `=` en la firma.
- **Detección de submódulos y LFS**: `.gitmodules` y los punteros Git LFS (`version .../spec/v1` + `oid sha256:`) se detectan durante `pack`/`audit` y se advierten en `report.warnings`; el contenido real no se descarga.
- **Mejoras orientadas a agentes de IA (Antigravity, OpenCode, Claude Code)**:
  - **Coordenadas de línea y miembros en `outline`/`compressed`**: cada símbolo incluye rango `[Linicio-Lfin]` y `items` estructurados (`start_line`, `end_line`, `kind`, `depth`), conserva campos de structs/interfaces y variantes de enums, y corrige funciones flecha multilínea en JS/TS y `type_spec` en Go.
  - **Nuevas tools MCP y CLI**: `list_roots`, `read_files` (lectura por lotes hasta 50 items) y `git_diff` / `repocontext diff` (parches unificados redactados), además de soporte `source` + `revision` remoto en `read_filtered_file`, `read_file_range` y `extract_symbols_outline`.
  - **Anotaciones MCP y eficiencia de respuesta**: todas las tools declaran `readOnlyHint`/`idempotentHint`; `pack_repository` evita duplicar `content` en `structuredContent` y reporta `rendered_tokens`; `tool_structured` usa JSON compacto; el tope MCP por defecto pasa a `20 000` tokens y `list_files` a `500`.
  - **`search_repository` mejorado**: escaneo paralelo con `rayon`, modos `content` (con `context_lines` y `offset`), `files_with_matches` y `count`, además de `--changed-since` en `tree`, `list`, `search` y `audit`.
  - **Caché remota con TTL** (`REPOCONTEXT_REMOTE_CACHE_TTL_SECS`, 60 s por defecto) y exclusión de lockfiles por defecto (`include_lockfiles = false`, opt-in con `--include-lockfiles`).
- **Configuración `deny.toml`** para auditoría de licencias/advisories con `cargo-deny`.
- **Seguridad en `search_repository` y `SecretScanner`**: `search_repository` redacta cada archivo *antes* de evaluar la búsqueda para evitar sondeo de secretos; `SecretScanner` soporta comillas escapadas (`\"`) y evita falsos positivos sobre anotaciones de tipos y llamadas de código (`Option<String>`, `env::var(...)`).
- **Multi-raíz MCP y rutas en `outline`**: `--allow-root` conserva el orden indicado por el operador, rechaza rutas relativas ambiguas entre raíces, expone `repocontext://roots` y relativiza rutas en `extract_symbols_outline`.
- **Rutas Git y walker**: `changed_files_since` usa `-c core.quotepath=false -z`, los patrones terminados en `/` o nombres de carpeta existentes se expanden a `dir/**`, y `build`/`dist` ya no se omiten dentro de subdirectorios cuando no están ignorados ni en la raíz.
- **`.repocontextignore`** ahora usa el motor `ignore::gitignore::GitignoreBuilder`, soportando sintaxis gitignore completa (negaciones `!`, patrones en subdirectorios, anclado `/ruta` y reglas de directorio) con límites de seguridad de 64 KiB y 512 reglas.
- **Compresión heurística honesta**: para lenguajes sin gramática Tree-sitter, el encabezado declara explícitamente que los cuerpos no se garantizan omitidos y excluye llamadas calificadas (p. ej. `System.out.println(...)`).
- **Privacidad del campo `source`**: los repositorios locales se reportan como ruta relativa al directorio de trabajo o `./<nombre>`, sin exponer rutas absolutas ni nombres de usuario.
- **Plantillas `.env`**: `.env.example`, `.env.sample`, `.env.template` y `.env.dist` se incluyen por defecto; `.env` reales y variantes de entorno continúan bloqueados.

## [0.1.0] - 2026-12-06

### Added
- Motor `repocontext-core` con empaquetado XML/Markdown/Text, compresión AST (Rust, Python, JS, TS, TSX), redacción de secretos, auditoría de tokens (tiktoken BPE + estimación), soporte Git remoto HTTPS/SSH con caché de mirrors y servidor MCP `stdio`.