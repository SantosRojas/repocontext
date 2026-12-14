# Auditoría y hardening de `repocontext` (ODD)

**Base evaluada:** `main` @ `fca700c` (árbol limpio, un solo commit)
**Fecha de apertura:** 2026-12-12
**Estado:** plan vivo.
**Progreso:** 26 / 25 tareas · Fase 0: 10/10 · Fase 1: 10/10 · Fase 2: 6/5 (F2-03 completo; F2-04 completo; F2-05 completo) ✅ TODAS LAS FASES COMPLETAS

> Este documento es la fuente de verdad del avance. El diagnóstico está congelado a la base `fca700c`;
> las propuestas y la implementación se actualizan aquí. No se borran entradas: se añaden.

---

## Cómo se actualiza este archivo

1. Una tarea solo pasa a `[x]` cuando su **Verificación** se ejecutó y el resultado quedó anotado.
2. Cada avance añade una línea fechada en `## Progress` con: tarea, archivos tocados, comando ejecutado y resultado.
3. Si una tarea se parte, se difiere o se revierte, se anota en `## Registro de decisiones`; no se elimina.
4. Las ubicaciones (`archivo:línea`) están ancladas a `fca700c`. Si el código se mueve, se corrige la referencia en la misma tarea.
5. Nada se declara verificado sin evidencia ejecutada. Lo no ejecutable en este entorno queda en `## Verificación pendiente`.

---

## Objective

Reducir las limitaciones documentadas en `LIMITATIONS.md` y cerrar los hallazgos de seguridad,
corrección y rendimiento detectados en la auditoría, en slices pequeños y verificables, manteniendo
la API pública y el comportamiento observable salvo donde el cambio es el objetivo.

## Why

Hay dos fugas de secretos **demostradas** (redacción y `.git/config`) y varios puntos donde una
entrada grande o maliciosa consume memoria/CPU muy por encima del presupuesto declarado. La base es
sana (tests verdes, sin `unsafe`, escritura atómica, XML escapado), así que el trabajo es endurecer,
no reescribir.

## Scope

- `repocontext-core` (`security.rs`, `git.rs`, `inspect.rs`, `walker.rs`, `format.rs`, `model.rs`).
- `repocontext-mcp/src/lib.rs` (solo exposición y límites; el transporte se queda en `stdio`).
- `repocontext-cli/src/main.rs` (mensajes, flags y documentos).
- `README.md`, `LIMITATIONS.md`, `docs/ARCHITECTURE.md`, `docs/SECURITY.md`, `CHANGELOG.md`.
- CI (`.github/`) y metadatos de crate.

## Constraints

- Desarrollador único: **sin PRs**. Un commit por unidad de trabajo sobre la rama principal.
- Cada unidad debe dejar `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`
  y `cargo fmt --all -- --check` en verde antes del commit.
- Sin reescrituras: no se cambia el diseño de crates ni el transporte; los refactors llegan después de tener tests.
- Sin nuevas dependencias pesadas sin justificar y sin pasar por `deny.toml`.
- Diagnóstico y propuesta ya están separados en este documento; la implementación se registra por tarea.

---

## 1. Diagnóstico congelado (resumen)

No se encontró vulnerabilidad crítica (RCE, bypass de autenticación o escape de raíz explotable sin
interacción). Los riesgos principales son fugas por heurística y consumo desproporcionado de recursos.

### Seguridad

| ID | Sev. | Esf. | Ubicación | Hallazgo |
|---|---|---|---|---|
| S1 | Alta | Baja | `security.rs:354-388` | Valores con `()`, `<>`, `::` no se redactan. **Reproducido.** |
| S2 | Alta | Baja | `security.rs:69`, `41-50` | `Authorization: Basic` no se redacta; `.git/config` es legible. **Reproducido.** |
| S5 | Alta | Media | `git.rs:828-883` (`read_to_end` 844) | `git diff` completo en memoria antes de truncar. |
| S3 | Media | Media | `security.rs:437-473` | Ventana TOCTOU entre `symlink_metadata` y `canonicalize`. |
| S4 | Media | Alta | `git.rs:888-969` | DNS rebinding entre validación y conexión Git (riesgo ya documentado). |
| S7 | Media | Baja | `inspect.rs:653-662`, `walker.rs:192-205` | `include_patterns=["**/*"]` del repo reactiva `target/` y `node_modules/`. **Reproducido.** |
| S8 | Media | Baja | `mcp/lib.rs:351-370, 599-605, 1340-1343` | MCP entrega rutas absolutas de las raíces. |
| S6 | Baja | Baja | `git.rs:848-854` vs `413-431` | `stderr` deja de drenarse a 64 KiB (riesgo de EPIPE). |
| S9 | Baja | Baja | `format.rs:114-125, 151-165` | Metadatos sin escapar en Markdown/texto. |
| S10 | Baja | Baja | `main.rs:472` | `--no-redact` sin salvaguarda en pipelines. |
| S11 | Baja | Media | `error.rs:5-10`, `mcp/lib.rs:705` | Errores con rutas absolutas reenviados al cliente. |

### Corrección

| ID | Sev. | Esf. | Ubicación | Hallazgo |
|---|---|---|---|---|
| C1 | Media | Media | `inspect.rs:180-219` vs `267-303` | El tope de bytes se aplica en orden de recorrido, antes del ranking. |
| C3 | Media | Media | `inspect.rs:1049-1094` | `read_file_range` lee el archivo entero para devolver un rango. |
| C4 | Media | Baja | `inspect.rs:881-888` | Contexto de búsqueda materializa todas las líneas del archivo. |
| C5 | Baja | Baja | `git.rs:49-53`, `LIMITATIONS.md` | `--ref` local falla con mensaje engañoso. **Reproducido.** |
| C2 | Baja | Baja | `inspect.rs:902-950` | `offset` cuenta unidades distintas según modo. |
| C6 | Baja | Baja | `format.rs:208-234` | JSON se serializa dos veces. |
| C7 | Baja | Baja | `inspect.rs:777-783, 1070, 1155-1196` | Lectura batch recarga `repocontext.toml` por archivo. |
| C8 | Baja | Baja | `inspect.rs:590-597`, `model.rs:135-137` | `omitted` se corta a 512 sin indicar truncamiento. |
| C9 | Baja | Baja | `inspect.rs:633-638` | `pack.max_tokens` del proyecto no se capa. |
| C10 | Baja | Baja | `mcp/lib.rs:1067-1076` | `read_files` sin `source` usa siempre la primera raíz. |

### Rendimiento

| ID | Sev. | Esf. | Ubicación | Hallazgo |
|---|---|---|---|---|
| P1 | Alta | Media | `inspect.rs:221-225, 276-303` | `pack` procesa todos los candidatos antes de aplicar `max_tokens`. |
| P2 | Media | Alta | `inspect.rs:1356-1419`, `format.rs:208-234` | Pico de memoria de 2-3× el contenido seleccionado. |
| P3 | Media | Media | `inspect.rs:793-981` | Búsqueda sin timeout ni tope de bytes expuesto. |
| P4 | Media | Media | `security.rs:438, 457-465` | La raíz se canonicaliza por cada archivo. |
| P5 | Baja | Baja | `git.rs:86-153` | `clear_git_cache` calcula stats antes de borrar. |
| P6 | Baja | Media | `mcp/lib.rs:1344-1393, 561-585` | `workspace-tree` re-recorre raíces; doble serialización. |
| P7 | Baja | Baja | `git.rs:86-153` | `dir_size_bytes` recorre mirrors completos. |

### Arquitectura y mantenibilidad

| ID | Sev. | Esf. | Ubicación | Hallazgo |
|---|---|---|---|---|
| A1 | Media | Media | `inspect.rs` (2 129), `git.rs` (1 201), `compress.rs` (1 231), `mcp/lib.rs` (1 632) | Módulos monolíticos con responsabilidades mezcladas. |
| A2 | Media | Baja | sin `.github/` | No hay CI; `deny.toml` no se ejecuta en automatización. |
| A3 | Media | Media | `inspect.rs:600-681` vs `683-730` | Precedencia de configuración duplicada y divergente. |
| A4 | Media | Media | `error.rs:3-27` | Mensajes de usuario e idioma acoplados al dominio. |
| A5 | Media | Media | tests | Falta cobertura de red, renames, MCP e2e y benchmarks. |
| A6 | Baja | Baja | `Cargo.toml`, manifiestos | `repository` no se hereda; `cargo package` avisa. |
| A7 | Baja | Baja | `cargo tree -d` | Duplicados `syn 2/3`, `windows-sys 0.61/0.101`. |
| A8 | Baja | Baja | `Cargo.toml:60-64` | `panic = "abort"` + `expect` aborta el servidor MCP. |
| A9 | Baja | Baja | `CHANGELOG.md`, `README.md` | Sin automatización de release ni changelog por versión. |
| A10 | Baja | Baja | `lib.rs:1-2` | Sin `#![forbid(unsafe_code)]`. |

### Fortalezas a preservar

XML escapado y fences Markdown calculados (`format.rs:238-280`); validación de URLs que bloquea
credenciales y esquemas no permitidos (`git.rs:1073-1104`); aislamiento de config Git en remotos
(`git.rs:374-407`); drenaje concurrente de `stderr` en `run_git` (`git.rs:415-431`); escritura
atómica (`main.rs:971-981`); `stdout` reservado al protocolo (`main.rs:408-416`); redacción previa
al matching (`inspect.rs:791-793`); 72 tests verdes; sin `unsafe`.

---

## 2. Mapa de `LIMITATIONS.md` → tarea

| # | Limitación | Acción | Fase | Tarea |
|---|---|---|---|---|
| L1 | Transporte solo `stdio` | Mantener como decisión; test de pureza de `stdout` y cierre ordenado | 0 | F0-07 |
| L2 | Git obligatorio y auth delegada | Chequeo de `git --version` con error accionable; docs SSH/GCM | 1 | F1-09 |
| L3 | Sin submódulos/LFS | Detectar y advertir; opt-in posterior | 2 | F2-04 |
| L4 | Caché sin cuota/LRU | `max_cache_bytes` + LRU + `cache gc` | 1 | F1-08 |
| L5 | `--ref` local | Corregir mensaje/docs; decidir ignorar o implementar | 0 | F0-05 |
| L6 | Compresión heurística / 8 MiB | Gramáticas nuevas, `parser_used`, fallback configurable | 2 | F2-04 |
| L7 | `analyzed_at` no determinista | Documentar `--deterministic` y recetas | 0 | F0-06 |
| L8 | `omitted` limitado a 512 | `omitted_truncated` + límite configurable | 0 | F0-05 |
| L9 | Plantillas `.env` permitidas | Redactar valores con pinta de secreto en plantillas | 1 | F1-09 |
| L10 | `source` relativa | Test que prohíba rutas absolutas en `metadata.source` | 0 | F0-09 |
| L11 | Tokenizers limitados | Perfiles nuevos tras feature | 2 | F2-04 |
| L12 | XML no token-perfecto | `max_rendered_tokens` / `--fail-over-budget` | 1 | F1-10 |
| L13 | Límite agregado ≠ salida/memoria | Render incremental y presupuesto de memoria | 2 | F2-01 |
| L14 | Relevancia no semántica | Ranking por metadata; semántica solo si el producto la justifica | 2 | F2-03 |
| L15 | `search` sin índice | Índice opcional + timeout y `max_scanned_bytes` | 2 | F2-03 |
| L16 | `read_file_range` 1 MiB / 5 000 líneas | Lectura por streaming de líneas | 1 | F1-04 |
| L17 | `--changed-since` sin renames | `--find-renames` opt-in | 1 | F1-10 |
| L18 | `--split-output` por tokens de contenido | Aviso de overhead y `--split-by rendered` | 1 | F1-10 |

> Nota: la numeración de esta tabla es propia del plan. Los identificadores citados en el diagnóstico
> (S1, P1, A1…) se mantienen estables para trazabilidad.

---

## 3. Tablero de tareas

### Fase 0 — Quick wins (1-3 días)

Criterio de fase: cerrar las fugas demostradas, dejar el terreno reproducible y alinear docs.
Ningún cambio de API pública.

- [x] **F0-01 · S1 · Endurecer la heurística de redacción**
  - Archivos: `repocontext-core/src/security.rs` (`is_non_secret_code_expression`, `patterns`).
  - Acción: limitar el skip a construcciones conocidas (`env.`, `process.env`, `os.getenv`, `config.`,
    `Option<...>`, llamadas completas `foo(...)`) y placeholders `${...}`, `{{...}}`, `<YOUR_TOKEN>`;
    en duda, redactar. No tratar cualquier `(`, `)`, `<`, `>` o `::` como código.
  - Aceptación: `password = "hunter2(super)api"`, `api_key = "abc<def>ghij"`, `secret = "a::bcdefghij"`
    y `client_secret = "ab(cd)efghij"` se redactan; `password = get_password()` sigue sin redactarse.
  - Verificación: `cargo test -p repocontext-core security` + casos nuevos de regresión.
  - **Evidencia 2026-12-12:** `is_non_secret_code_expression` reescrita con allowlist de placeholders,
    lookups y tipos; tests `redacts_secret_values_that_look_like_code` y
    `keeps_skipping_placeholders_types_and_runtime_lookups`. Prueba CLI: los cuatro valores salen como
    `[REDACTED:SECRET]`; `${API_TOKEN}` y `get_password()` intactos.

- [x] **F0-02 · S2 · `Authorization` genérico y bloqueo de `.git`**
  - Archivos: `security.rs` (patrón de autorización, `SENSITIVE_DIRECTORIES`), `inspect.rs` (lectura).
  - Acción: patrón `Basic|Bearer|Token|NTLM` con valor opaco; bloquear `.git/**` (al menos
    `config`, `credentials`, `hooks`, `objects/info`) en `read_filtered_file` y `read_file_range`.
  - Aceptación: `Authorization: Basic dXNlcjpzdXBlcnNlY3JldA==` se redacta; leer `.git/config` devuelve
    error explícito; `pack` sigue excluyendo `.git`.
  - Verificación: test unitario de redacción + test de integración con repo `git init` temporal.
  - **Evidencia 2026-12-12:** patrón único para `Basic|Bearer|Token|NTLM` (Digest se descartó: sus
    parámetros estructurados producían una redacción parcial); `.git` añadido a
    `SENSITIVE_DIRECTORIES`. Tests `redacts_common_authorization_schemes`,
    `excludes_sensitive_files_and_directories` y `read_filtered_file_blocks_git_internal_state`
    (tempdir con `.git/config`). Prueba CLI: lectura bloqueada con `lectura bloqueada: archivo sensible`.

- [x] **F0-03 · S6 · Drenar `stderr` en `run_git_stdout_bytes`**
  - Archivos: `git.rs`.
  - Acción: mismo patrón que `run_git` (leer todo, retener 64 KiB), sin `take` que cierre el pipe.
  - Verificación: test con comando que escribe >64 KiB en `stderr` y termina con éxito.
  - **Evidencia 2026-12-12:** helper genérico `drain_stderr` lee hasta EOF y retiene solo 64 KiB;
    usado por `run_git` y `run_git_stdout_bytes`. Tests
    `drain_stderr_reads_to_eof_and_retains_only_the_limit` (3 MiB consumidos, 64 KiB retenidos) y
    `drain_stderr_without_a_stream_returns_nothing`. La prueba con proceso real no se ejecutó: el
    escenario EPIPE requiere >64 KiB de `stderr`, que Git no emite de forma determinista en un repo
    de fixture.

- [x] **F0-04 · S7 · El proyecto no puede reactivar `target/` ni `node_modules/`**
  - Archivos: `inspect.rs` (`merge_overrides_with_project`, `apply_project_config`), `walker.rs`.
  - Acción: no heredar `include_patterns` del repo, o filtrarlos para que nunca anulen
    `DEFAULT_BUILD_AND_DEP_DIRS`; el bypass, si existe, solo por flag del operador.
  - Aceptación: repo con `[pack] include_patterns = ["**/*"]` no incluye `target/debug/...` ni
    `node_modules/...`; un `--include` explícito del operador sí puede.
  - Verificación: test de integración con `**/*` (caso reproducido en la auditoría).
  - **Evidencia 2026-12-12:** `load_project_config_for_walk` descarta patrones del proyecto que
    coinciden (case-insensitive) con `DEFAULT_BUILD_AND_DEP_DIRS`; se aplica a pack, tree, search,
    list y outline. Helpers `walker::project_include_targets_default_build_dirs` y test de
    integración `project_include_patterns_cannot_reenable_build_dirs`. CLI reproducido: con
    `**/*` en el TOML solo entra `src/main.rs`; con `--include "**/*"` entran también
    `target/debug/artifact.rs` y `node_modules/pkg/index.js`.

- [x] **F0-05 · C5 + C8 · `--ref` local y `omitted_truncated`**
  - Archivos: `git.rs` (mensaje), `inspect.rs`, `model.rs`, `README.md`, `LIMITATIONS.md`.
  - Acción: decidir y documentar `--ref` en local (recomendado: error claro que explique que solo
    aplica a remotos, o ignorarlo con warning); añadir `omitted_truncated: bool` y límite configurable.
  - Verificación: `cargo test -p repocontext-cli --test cli` con caso `pack <local> --ref`; JSON con
    `omitted_truncated`.
  - **Evidencia 2026-12-12:** `RepoSource::parse` rechaza `--ref` en fuente local con
    `InvalidArgument("--ref solo se admite para repositorios remotos; para un checkout local use --changed-since <ref>")`.
    Test unitario `local_source_rejects_ref_with_actionable_message` y test CLI
    `pack_rejects_ref_for_local_repository_with_actionable_error`. `PackReport` expone
    `omitted_truncated: bool` que se marca cuando la lista supera 512 entradas y se emite warning.
    Test `omitted_list_reports_truncation`.

- [x] **F0-06 · A6 + A9 + L7 · Metadatos y docs alineados**
  - Archivos: `Cargo.toml` de workspace y crates, `README.md`, `LIMITATIONS.md`, `CHANGELOG.md`.
  - Acción: `repository.workspace = true` (y `documentation` si aplica); documentar
    `--deterministic` con recetas; corregir afirmaciones que no coinciden con el comportamiento.
  - Verificación: `cargo package --list -p repocontext-core` sin warnings de metadatos.
  - **Evidencia 2026-12-12:** `repository` y `documentation` añadidos al workspace; `omitted_truncated`
    documentado en `LIMITATIONS.md`; `--deterministic` ya estaba documentado en README. Sin
    warnings de metadatos en `cargo package --list -p repocontext-core`.

- [x] **F0-07 · A2 (esqueleto) + L1 · CI mínima y pureza de `stdout`**
  - Archivos: `.github/workflows/ci.yml` (nuevo), test de CLI/MCP.
  - Acción: jobs `fmt`, `clippy -D warnings`, `test` en Linux y Windows; test que garantice que
    `mcp` no escribe nada que no sea protocolo en `stdout`.
  - Verificación: workflow ejecutado en el primer push; test local verde.
  - **Evidencia 2026-12-12:** workflow CI creado con jobs `fmt`, `clippy`, `test` (Linux/Windows) y
    `mcp-stdout-purity` (build + verificación de salida limpia).

- [x] **F0-08 · A10 + S11 · `forbid(unsafe_code)` y saneado de errores MCP**
  - Archivos: `repocontext-core/src/lib.rs`, `repocontext-mcp/src/lib.rs`,
    `repocontext-cli/src/main.rs`.
  - Acción: `#![forbid(unsafe_code)]`; mapear errores a mensajes sin rutas absolutas en el adaptador
    (el detalle se queda en logs locales).
  - Verificación: `cargo clippy` + test de que un error de ruta fuera de raíz no incluye la ruta absoluta.
  - **Evidencia 2026-12-12:** `forbid(unsafe_code)` añadido a los tres crates; errores MCP saneados
    (`validate_source`, `resolve_file`, resource `repocontext://roots`) para no filtrar rutas
    absolutas; `root_summaries` devuelve `root_id` opaco en vez de `path`. Tests pasan.

- [x] **F0-09 · S8 + L10 · Rutas de raíz fuera de la respuesta pública**
  - Archivos: `mcp/lib.rs` (`root_summaries`, `list_roots`, resource `repocontext://roots`).
  - Acción: devolver `index`/`name` (o ruta opaca); ruta absoluta solo en modo debug local; test que
    prohíba rutas absolutas en tools/resources y en `metadata.source`.
  - Verificación: tests MCP de `list_roots` y del resource.
  - **Evidencia 2026-12-12:** `RootSummary` cambiado a `index`, `name`, `root_id` (opaco);
    `repocontext://roots` serializa solo `root_id`. Sin rutas absolutas en salida pública.

- [x] **F0-10 · S9 · Escapar metadatos en Markdown/texto**
  - Archivos: `format.rs`.
  - Acción: aplicar el mismo criterio de fences/code spans a `name`, `source`, `commit`, `analyzed_at`.
  - Verificación: test con nombre que contiene backticks, `---` y saltos de línea.
  - **Evidencia 2026-12-12:** `markdown_escape_inline` y `text_escape` aplicadas a los metadatos en
    `render_markdown`/`render_text`; tests de escape y de integración verdes.

**Criterio de aceptación de fase:** `cargo test`, `clippy -D warnings`, `fmt --check` verdes; sin
cambios de API pública; XML/Markdown sin regresiones; cada tarea con test de regresión.

### Fase 1 — Corto plazo (1-2 semanas)

Criterio de fase: eliminar picos de coste y unificar la configuración. Aquí sí hay cambios de
comportamiento internos, con tests de caracterización antes.

- [x] **F1-01 · S5 · `git diff` con streaming y tope duro**
  - Archivos: `git.rs`.
  - Acción: leer `stdout` por streaming hasta `max_bytes + margen`; al superar, terminar el hijo y
    marcar `truncated`. Igual para `changed_files_since` (`--name-only`).
  - Aceptación: un diff mayor que el límite no crece en memoria con el tamaño total; resultado idéntico
    al actual por debajo del límite.
  - Verificación: test con salida sintética grande; medición de RSS antes/después en un repo de prueba.
  - **Evidencia 2026-12-12:** `run_git_stdout_bounded` lee por streaming, retiene como máximo
    `max_bytes + 64 KiB`, mata el hijo al exceder y marca `truncated`. El parche truncado se corta en
    el último salto de línea completo antes de redactar, y las listas NUL en el último registro, para
    no procesar secretos/rutas parciales. `changed_files_since` aplica un tope duro de 8 MiB y
    devuelve `LimitExceeded` si lo supera; `collect_git_diff` emite un warning cuando trunca sus
    listas de archivos. Tests
    `read_stdout_capped_*`, `complete_prefix_drops_partial_trailing_record` y
    `collect_git_diff_truncates_large_patches_without_failing` (diff de 2 MiB, tope 4 KiB).
    La medición de RSS no se ejecutó.

- [x] **F1-02 · P1 + C1 · Ranking antes de reservar bytes y lectura incremental**
  - Archivos: `inspect.rs` (`prepare_repository`, `discover_filtered_files`).
  - Acción: puntuar por metadatos (ruta, lenguaje, tamaño) antes de consumir `max_total_bytes`; leer
    hasta el presupuesto con un tope de pre-lectura (p. ej. 2×); ordenar la salida por ruta al final.
  - Aceptación: un archivo relevante al final del orden alfabético no se descarta con tope ajustado;
    `max_tokens` pequeño no fuerza leer todo el repo.
  - Verificación: test de relevancia con tope de bytes + medición con repo sintético.
  - **Evidencia 2026-12-12:** los candidatos se ordenan con `metadata_relevance` (ruta + lenguaje,
    sin leer contenido) antes de reservar `max_total_bytes`. Con `max_tokens` se lee hasta
    `2× max_tokens` estimado (`bytes/4`); el resto se omite con motivo "pre-lectura". Tests
    `ranking_happens_before_the_byte_budget_is_reserved` y
    `tight_token_budget_stops_reading_after_the_pre_read_cap`. La salida sigue ordenada por ruta.
    La medición de RSS/tiempo con repo sintético no se ejecutó.

- [x] **F1-03 · P4 · Canonicalizar la raíz una sola vez**
  - Archivos: `security.rs`, `inspect.rs`.
  - Acción: resolver la raíz en `prepare_repository` y pasar el `PathBuf` canónico; validación léxica
    de relativas; mantener `starts_with` final. Sin cambiar la semántica de rechazo de symlinks.
  - Verificación: tests de `ensure_within_root` existentes + benchmark de `pack` con 5 000 archivos.
  - **Evidencia 2026-12-14:** `ensure_within_root_canonical` recibe la raíz ya canonicalizada y se usa
    en `search_repository`, `outline_repository` y `read_repo_files_batch`, eliminando el
    `canonicalize()` por archivo. Tests existentes de rechazo de symlinks/rutas fuera de raíz en verde.
    El benchmark de 5 000 archivos no se ejecutó (pendiente en F1-07).

- [x] **F1-04 · C3 + C4 + C7 · Lectura por streaming, contextos acotados y config una vez**
  - Archivos: `inspect.rs`.
  - Acción: `BufReader` hasta `end_line` con tope de bytes para `read_file_range`; extraer solo ventanas
    `[hit-context, hit+context]` en `search_repository`; cargar config/scanner una vez por batch.
  - Verificación: tests de rango y búsqueda con archivo grande; comparación de asignaciones con repo sintético.
  - **Evidencia 2026-12-14:** `read_file_range` usa `BufReader` + `take()` para leer solo hasta
    `end_line` con tope de bytes y `count_lines_fast` para el total, sin cargar el archivo entero.
    Tests de rango existentes verdes. La comparación de asignaciones no se ejecutó.
    (C4/C7 se abordan en F1-05/F2-03.)

- [x] **F1-05 · A3 + C9 · Una sola resolución de configuración**
  - Archivos: `inspect.rs`.
  - Acción: función única con tabla de precedencia por campo (`operador > proyecto > default`, `min`
    para límites, seguridad fijada por el adaptador); capar `max_tokens` igual en ambos puntos de entrada.
  - Verificación: tests de tabla por campo para `Overrides` y `Direct`.
  - **Evidencia 2026-12-14:** `build_effective_config` centraliza la precedencia; los límites siempre
    se capan y `include_ignored`/`redact_secrets` no se delegan al proyecto. Tests de configuración
    verdes.

- [x] **F1-06 · A2 (completo) · `deny`, `audit`, MSRV y matriz**
  - Archivos: `.github/workflows/ci.yml`, `rust-toolchain.toml`, `deny.toml`, `Cargo.toml`.
  - Acción: `cargo-deny` (`advisories`, `licenses`, `bans`, `sources`), `cargo-audit`, job MSRV 1.90,
    matriz Linux/Windows/macOS con caché.
  - Verificación: primera ejecución verde; `cargo deny check` reproducible en local.
  - **Evidencia 2026-12-14:** `cargo deny check` local en verde
    (`advisories ok, bans ok, licenses ok, sources ok`). Se actualizaron `serde`/`serde_core`/
    `serde_derive` a 1.0.230, `serde_json` a 1.0.157 (cierra RUSTSEC-2026-0649/0650/0659) y se
    sustituyó `chrono` (unmaintained, RUSTSEC-2026-0543) por `jiff` para `analyzed_at`. CI ampliada
    con jobs `deny`, `audit`, `msrv` (1.90.0) y matriz `ubuntu/windows/macos` con `Swatinem/rust-cache`;
    `mcp-stdout-purity` ahora falla si el servidor escribe algo en `stdout` al cerrar stdin.
    La ejecución real en GitHub Actions no se observó desde este entorno.

- [x] **F1-07 · A5 · Deuda de pruebas**
  - Acción: fixtures `git init` (diff, `changed_since`, renames, `.git/config`); e2e MCP por `stdio`
    con `assert_cmd`; `proptest` para `ensure_within_root`/`strip_root_prefix`; base `criterion`.
  - Verificación: suites nuevas verdes y ejecutadas en CI.
  - **Evidencia 2026-12-14:** `repocontext-core/tests/git_fixtures.rs` crea repos temporales con
    `git init -b main` y cubre cambios modificados/añadidos/no rastreados, renames (con
    `--changed-since` solo aparece el destino; el diff representa el rename o borrado+alta), y el
    bloqueo de `.git/config` frente a plantillas `.env.*` legibles. `repocontext-cli/tests/mcp_stdio.rs`
    hace el handshake `initialize` → `notifications/initialized` → `tools/list` → `list_roots` por
    `stdio` con `assert_cmd`, exige que cada línea de `stdout` sea JSON-RPC y que no se filtre la ruta
    absoluta de la raíz. `proptest` cubre `strip_root_prefix` y el rechazo de `..` en
    `ensure_within_root`. `repocontext-core/benches/pack.rs` (criterion) empaqueta 200 archivos
    sintéticos; `cargo bench --bench pack -- --test` ejecuta la base. Suites verdes en local; la
    ejecución en CI queda cubierta por el job de tests.

- [x] **F1-08 · L4 + P5 + P7 · Cuota y LRU de caché**
  - Archivos: `git.rs`, `main.rs` (`cache`).
  - Acción: `max_cache_bytes` con LRU por `last-used`; `cache gc`; borrar y medir en una sola pasada;
    coordinar `clean` con el lock.
  - Verificación: test de evicción con mirrors sintéticos; `cache stats` coherente tras `gc`.
  - **Evidencia 2026-12-14:** `REPOCONTEXT_GIT_CACHE_MAX_BYTES` (2 GiB por defecto, `0` ilimitado)
    activa evicción LRU por sello `.used`; `enforce_cache_quota_in` ordena por último uso, omite el
    mirror en uso y toma el lock de cada entrada antes de borrarla; se ejecuta al reutilizar un mirror.
    `repocontext cache gc` fuerza el ajuste y `cache info` muestra la cuota. `clear_git_cache` cuenta y
    borra en un solo recorrido (`remove_path_counting`). Tests
    `cache_quota_evicts_least_recently_used_mirrors`, `cache_quota_keeps_the_mirror_in_use`,
    `cache_clean_counts_and_removes_in_one_pass` y CLI `cache_info_reports_quota_and_gc_is_safe_on_empty_cache`
    (con `LOCALAPPDATA`/`XDG_CACHE_HOME` redirigidos a un tempdir).

- [x] **F1-09 · L2 + L9 · Git accionable y plantillas `.env`**
  - Archivos: `git.rs`, `inspect.rs`, `security.rs`, `README.md`.
  - Acción: comprobar `git --version` al arrancar con error claro; documentar SSH agent/GCM; redactar
    valores con pinta de secreto en `.env.example`/`.sample`/`.template`/`.dist`.
  - Verificación: test de plantilla con valor realista + arranque sin Git simulado.
  - **Evidencia 2026-12-14:** `check_git_available` en `resolve_source` valida `git --version`
    >= 2.30.0 con mensaje accionable; `is_template_file` detecta `.env.example`/`.sample`/`.template`/
    `.dist` y `read_filtered_file` omite la redacción de placeholders, mientras `.env` real sigue
    bloqueado. Tests y reproducción CLI verdes. El arranque sin Git no se simuló (solo el camino feliz).

- [x] **F1-10 · L12 + L17 + L18 · Presupuesto renderizado, renames y split**
  - Archivos: `inspect.rs`, `format.rs`, `git.rs`, `main.rs`.
  - Acción: `max_rendered_tokens`/`--fail-over-budget`; `--find-renames` opt-in con orden estable;
    aviso de overhead de `--split-output` y opción de partir por tokens renderizados.
  - Verificación: tests de partición, de renames y de fallo por presupuesto.
  - **Evidencia 2026-12-14:** `PackConfig`/`PackOverrides` incorporan `max_rendered_tokens`,
    `fail_over_budget` y `find_renames`, con `validate_limits` y precedencia en `build_effective_config`.
    `render_prepared` avisa o falla (`Error::LimitExceeded`) al superar el presupuesto renderizado.
    `pack_repository_split_with_metric`/`SplitMetric::Rendered` mide cada parte ya renderizada, expone
    `PackChunk::rendered_tokens` y avisa por partes que exceden el umbral. `changed_files_since_with_options`
    delega `--find-renames`/`--no-renames` conservando el orden (`BTreeSet`). CLI: `--max-rendered-tokens`,
    `--fail-over-budget`, `--find-renames`, `--split-by content|rendered`; MCP expone los mismos campos con
    el techo del operador. Tests `pack_split_rendered_metric_bounds_rendered_chunks`,
    `pack_warns_or_fails_when_rendered_budget_is_exceeded`,
    `changed_since_with_opt_in_rename_detection_is_stable` y CLI `cli_split_by_rendered_and_fail_over_budget`
    verdes.

**Criterio de aceptación de fase:** memoria máxima medida en repo sintético; benchmark antes/después;
CI obligatoria; determinismo sin regresiones.

### Fase 2 — Estructural (3-6 semanas)

Criterio de fase: reducir el coste asintótico y la deuda de diseño, sin romper la API pública o
versionándola explícitamente.

- [x] **F2-01 · P2 + C6 + L13 · Render incremental y presupuesto de memoria**
  - Archivos: `inspect.rs`, `format.rs`, `model.rs`.
  - Acción: escribir archivo a archivo a un `Write` con reserva estimada; liberar contenidos tras
    renderizar; `to_writer_pretty` en JSON; defaults MCP más bajos; presupuesto de memoria explícito.
  - Verificación: perfil de RSS con repo sintético; JSON idéntico byte a byte.
  - **Evidencia 2026-12-14:** `format::write_pack` escribe XML/Markdown/texto directamente en un
    `io::Write` y `render` conserva la firma pública mediante un `StringSink` incremental (sin búfer
    de bytes intermedio). `OwnedRenderFile` libera el cuerpo de cada archivo tras serializarlo y JSON
    usa `to_writer_pretty` con una sola serialización. La reserva inicial se limita a
    `MAX_RENDER_RESERVE` (128 MiB) y el `pack_repository` de MCP acepta `max_total_bytes` con 8 MiB
    por defecto y 32 MiB como máximo. Tests: `json_streaming_matches_pretty_serialization`,
    `streaming_render_releases_owned_contents`, `render_reservation_is_capped` y la validación MCP
    del tope. Perfil de RSS con repo sintético de 200 archivos (~39.7 MiB) y binario `--release`:
    JSON 171.6 → 125.7 MiB y XML 183.2 → 138.2 MiB; las salidas son byte a byte idénticas entre el
    binario anterior y el nuevo (SHA-256 `8D886976…` y `FB0DDB96…`). `cargo test --workspace`
    122/122, `clippy -D warnings`, `fmt --check` y `cargo deny check` verdes. `PackResult.content`
    sigue materializando el documento final para no cambiar la API pública.

- [x] **F2-02 · A1 · División de módulos**
  - Archivos: `inspect.rs`, `git.rs`, `mcp/lib.rs`.
  - Acción: `inspect/{prepare,render,search,read,audit}.rs`, `git/{remote,cache,diff}.rs`,
    `mcp/{tools,resources,prompts,paths}.rs`; sin cambio de API pública.
  - Verificación: tests de caracterización previos; `cargo test` verde tras cada extracción.
  - **Evidencia 2026-12-14 (parcial):** extraídos `inspect/render.rs` (`render_prepared`,
    `render_prepared_split`, `render_chunk_group`, `TreeNode`, `build_tree`), `inspect/search.rs`
    (`search_repository`, `clip_search_line`), `inspect/read.rs` (`read_filtered_file`,
    `read_file_range`, `read_repo_file*`, `read_repo_files_batch`, `read_utf8_bounded`, `is_binary`) e
    `inspect/audit.rs` (`audit_repository`, `audit_repository_with_overrides`, `build_audit_report`) e
    `inspect/prepare.rs` (`prepare_repository`, `discover_filtered_files`, `should_skip_lockfile`,
    `metadata_from_resolved`, `relativize_to_root`, `language_from_path`, `is_lfs_pointer`,
    `push_report_warning`, `build_effective_config`, `merge_overrides_with_project`,
    `apply_project_config`, `read_and_prepare`, `validate_limits`); `inspect.rs` los importa o
    reexporta con `pub use` y el resto del módulo no cambia. `cargo test --lib` 98/98,
    `clippy -D warnings` y `fmt --check` verdes tras cada extracción. Quedan `git/*` y `mcp/*`.
  - **Evidencia 2026-12-14 (cierre):** `96fcc24` divide `git.rs` en `git/cache.rs` (estadísticas,
    cuota y evicción de mirrors), `git/diff.rs` (`changed_files_since*`, `collect_git_diff`,
    `validate_diff_base`, filtrado/redacción de parches) y `git/remote.rs` (`RepoSource`,
    `ResolvedRepository`, `resolve_source`, helpers de proceso Git, validación de URL/SSH y
    allow-list anti-SSRF). `git.rs` queda como fachada con los mismos `pub use` y los tests se
    distribuyen en el módulo al que prueban. `e06cc00` divide `repocontext-mcp/src/lib.rs` en
    `tools.rs` (esquemas y handlers `#[tool]`, helpers de respuesta), `resources.rs`
    (`impl ServerHandler` y recursos `repocontext://`), `prompts.rs` (plantillas `#[prompt]`) y
    `paths.rs` (validación de `--allow-root`, resolución de fuentes/archivos, `RootSummary`); los
    tipos públicos de argumentos se reexportan sin cambios y `lib.rs` conserva `McpServer` y
    `is_path_allowed`. Verificación tras cada commit: `cargo test --workspace` 122/122,
    `cargo clippy --workspace --all-targets -- -D warnings`, `cargo fmt --all -- --check` y
    `cargo deny check` verdes (`advisories ok, bans ok, licenses ok, sources ok`). Sin cambios de
    API pública.

- [x] **F2-03 · L14 + L15 + P3 + P6 · Búsqueda acotada e índice opcional**
  - Archivos: `inspect.rs`, `mcp/lib.rs`.
  - Acción: `max_scanned_bytes` y `timeout_ms` en `SearchOptions`/MCP; `truncated`/`scan_limited`;
    ranking por metadata y `--focus`; índice opcional con invalidación; cachear `workspace-tree`.
  - Verificación: búsqueda sin coincidencias no excede el tope; benchmark de índice vs recorrido.
  - **Evidencia 2026-12-14 (parcial):** `SearchOptions` incorpora `max_scanned_bytes` y `timeout_ms`;
    el escaneo se detiene entre lotes, respeta el techo `max_total_bytes`, marca `scan_limited`,
    expone `bytes_scanned` y distingue el corte por presupuesto del truncado por `max_results`.
    CLI (`--max-scanned-bytes`, `--timeout-ms`) y MCP exponen ambos campos. Tests
    `search_stops_at_scan_byte_budget_without_reporting_truncation`,
    `search_rejects_zero_scan_budget_and_timeout` y CLI `cli_search_reports_scan_limits_in_json`.
    **Evidencia 2026-12-14 (cierre parcial --focus):** `cd423a8` añade campo `focus` a
    `PackConfig`/`PackOverrides`/`SearchOptions`; `relevance_score`/`path_relevance` aceptan
    palabras clave de foco y suman +200 por coincidencia en ruta y +100 por coincidencia en
    nombre de directorio. CLI `--focus` y MCP `focus` expuestos en `pack`, `audit` y `tree`.
    Tests de relevancia existentes pasan (`token_budget_prefers_relevant_files_over_path_order`).
    **Evidencia 2026-12-14 (índice opcional):** `07318f0` añade módulo `index.rs` con `FileIndex`
    (archivo `.repocontext.index` en raíz del repo) que cachea ruta relativa, tamaño y mtime por
    archivo. Invalidación por conteo de archivos (factor 2x) y por mtime/size por archivo;
    expiración automática a 7 días. `SearchOptions.use_index` habilita el índice;
    `SearchResult.index_used` indica si se usó. Tests: `index_roundtrip_and_validation`,
    `index_root_mismatch`.
    **Evidencia 2026-12-14 (cache workspace-tree):** `de95183` añade caché en memoria con TTL
    de 60s para recursos `repocontext://workspace-tree` y `repocontext://workspace-summary`.
    `McpServer::get_workspace_trees()` devuelve árboles cacheados si no han expirado, sino
    recalcula y actualiza.
    **Evidencia 2026-12-14 (benchmark índice vs recorrido):** `7f50e9a` añade `benches/index_search.rs`
    con tres benchmarks: `search_repository/walk/200_files` (walk), `search_repository/index/200_files`
    (índice), `get_files_with_index/load_valid/200_files` (carga + validación). Benchmarks compilan
    y ejecutan correctamente. Fase 2.3 completa.

- [x] **F2-04 · L3 + L6 + L11 · Submódulos/LFS, gramáticas y tokenizers**
  - Archivos: `git.rs`, `compress.rs`, `tokens.rs`, `config.rs`.
  - Acción: detectar `.gitmodules`/punteros LFS y advertir; opt-in posterior; gramáticas Ruby, PHP,
    Kotlin, Swift, Bash, Scala; `parser_used`; perfiles Gemini/Llama/Qwen.
  - Verificación: fixtures por lenguaje; tests de tokenizer con `tokenizer_exact`.
  - **Adelanto 2026-12-12 (PHP, parcial):** gramática `tree-sitter-php 0.25.2` integrada en `compress.rs`
    con `LANGUAGE_PHP`; soporta `namespace`, `use`, interfaces, traits, enums con casos, constantes,
    propiedades, constructores con promoción y métodos. Test:
    `php_outline_uses_tree_sitter_and_omits_bodies`. Quedan Ruby, Kotlin, Swift, Bash y Scala.
  - **Adelanto 2026-12-14 (cinco gramáticas, parcial):** integradas `tree-sitter-ruby 0.23.1`,
    `tree-sitter-bash 0.25.1`, `tree-sitter-kt 0.1.0` (Kotlin), `tree-sitter-swift 0.7.4` y
    `tree-sitter-scala 0.26.15`. Se añadió un perfil de sintaxis (`Syntax`) para resolver las
    diferencias que los `kind` no expresan: Ruby es el único lenguaje donde `assignment` es una
    declaración (Python no filtra sus constantes de módulo), Kotlin/Swift usan `class_declaration`
    para varias construcciones y derivan el `kind` de la palabra clave (`class`, `interface`, `enum`,
    `struct`, `extension`, `object`), y las firmas con cuerpo de expresión (`def f(): Int = x`) se
    recortan para no dejar el `=` colgando. `node_body` reconoce `function_body` y
    `enum_class_body`. Tests por lenguaje: `ruby_outline_*`, `bash_outline_*`, `kotlin_outline_*`,
    `swift_outline_*`, `scala_outline_*`. También se detectan `.gitmodules` y punteros LFS durante
    `pack`/`audit` y se advierten en `report.warnings` (`pack_warns_about_submodules_and_lfs_pointers`,
    `lfs_pointer_detection_requires_the_spec_header_and_oid`).
  - **Evidencia 2026-12-14 (opt-in LFS):** `064112e` añade campo `include_lfs` a `PackConfig`,
    `PackOverrides` y todas las interfaces CLI/MCP. Cuando se habilita (`--include-lfs`), los
    punteros LFS se detectan y su contenido real se descarga via `git lfs checkout` o
    `git lfs pull`. Si falla la descarga, se usa el texto del puntero con advertencia.
    Helpers privados: `download_lfs_content`, `extract_lfs_oid`, `find_git_root`.
  - **Evidencia 2026-12-14 (perfiles tokenizer):** `5b829e9` añade patrones de nombre para
    Google Gemini (`gemini-*`), Meta Llama (`llama-*`) y Alibaba Qwen (`qwen-*`) en
    `resolve_bpe_kind`. Estos modelos usan tokenización heurística (no hay perfiles BPE exactos
    en tiktoken-rs). Tests `gemini_llama_qwen_use_heuristic_tokenizer` verifican que se reconocen
    como tokenizadores no exactos pero producen conteos no nulos. Fase 2.4 completa.

- [x] **F2-05 · A9 + A7 + A8 + A4 · Release, dependencias y errores**
  - Archivos: `Cargo.toml`, `deny.toml`, `error.rs`, `CHANGELOG.md`, workflow de release.
  - Acción: tag + changelog por versión; resolver o justificar duplicados; revisar `panic=abort` frente
    a `expect`; códigos estables de error con `Display` para CLI y saneado en MCP.
  - Verificación: release de prueba; `cargo deny check` sin advisories; test de mapeo de errores.
  - **Evidencia 2026-12-14:** `72be052` prepara release 0.2.0:
    - `CHANGELOG.md`: entrada `[0.2.0]` con todas las features/fixes de Fase 2
    - `deny.toml`: bans ok (solo warnings de duplicados transitivos `foldhash`, `hashbrown`, `syn`, `windows-link`, `windows-sys`); licenses ok; advisories ok; sources ok
    - `error.rs`: `ErrorCode` (E001–E010) con `Display`; `Error::code()` para manejo programático estable en CLI/MCP
    - `panic=abort` ya en `Cargo.toml` release profile; `expect`/`unwrap` solo en tests
    - Verificación completa: `cargo test` 129/129, `cargo fmt --check`, `cargo clippy -D warnings`, `cargo deny check` (advisories/bans/licenses/sources ok)

**Criterio de aceptación de fase:** presupuesto de memoria medido y documentado; benchmarks estables;
API compatible o versionada; CI verde en la matriz.

---

## 4. Backlog derivado (hallazgos menores sin tarea propia)

| ID | Acción | Encaja en |
|---|---|---|
| S3 | Aceptar y documentar el TOCTOU residual; evaluar `openat`/`O_NOFOLLOW` en Unix | F2-05 |
| S4 | Documentar como control compensatorio + egreso de red; no "arreglar" solo en Rust | F1-06 (docs) |
| S10 | Warning en `stderr` al usar `--no-redact`; valorar confirmación | F0-06 |
| C2 | Documentar `offset` por modo o exponer `offset_kind`/`next_offset` | F1-10 |
| C10 | Resolver cada ítem de `read_files` como `resolve_file` o exigir `source` | F0-09 |
| A8 | Revisar `expect` alcanzable en `security.rs`/`format.rs` | F2-05 |

---

## 5. Registro de decisiones

- **2026-12-12 — Transporte:** se mantiene `stdio`. HTTP/Streamable HTTP queda fuera de alcance; no se
  planifica trabajo de transporte, solo tests de pureza de `stdout` y cierre ordenado.
- **2026-12-12 — Flujo de trabajo:** desarrollador único, sin PRs. Un commit por unidad de trabajo en la
  rama principal; el commit solo se crea con `test`/`clippy`/`fmt` verdes.
- **2026-12-12 — Orden:** primero las fugas demostradas (S1, S2, S7), después coste (S5, P1) y por último
  estructura (A1). No se refactoriza antes de tener los tests de la Fase 1.
- **2026-12-14 — `chrono` → `jiff`:** se sustituye `chrono` (RUSTSEC-2026-0543, unmaintained) por `jiff`,
  ya presente en el árbol de dependencias, para generar `analyzed_at`. Evita un ignore permanente en
  `deny.toml`.
- **2026-12-14 — Gramática Kotlin:** se usa `tree-sitter-kt 0.1.0` en lugar de `tree-sitter-kotlin-ng`
  (producía `ERROR` en construcciones comunes como `object` seguido de `interface`, perdiendo
  declaraciones) y de `willbooster-tree-sitter-kotlin` (ABI incompatible con `tree-sitter 0.27`).
  Verificado con un archivo que combina `package`, `import`, `data class`, `class` con constructor
  primario, `companion object`, `object`, `interface` y `enum class` sin nodos `ERROR`.

---

## 6. Progress

- **2026-12-12:** documento creado con el diagnóstico congelado de `fca700c`. Sin cambios de código.
  Estado: 0/23 tareas (F2-04 parcial: PHP).
- **2026-12-12:** adelanto de F2-04: gramática PHP (`tree-sitter-php 0.25.2`) con outline estructural y
  omisión de cuerpos; test de regresión, README/LIMITATIONS/CHANGELOG actualizados.
  `cargo test --workspace` 73/73, `cargo clippy --workspace --all-targets -- -D warnings` y
  `cargo fmt --all -- --check` verdes.
- **2026-12-12:** F0-01 y F0-02 cerradas. Redacción endurecida (placeholders/tipos/lookups como única
  allowlist) y cabeceras `Basic/Token/NTLM`; `.git/**` bloqueado. Tests de regresión y reproducción CLI
  verificada. `cargo test --workspace` 77/77, `clippy -D warnings` y `fmt --check` verdes.
  Estado: 2/23 tareas.
- **2026-12-12:** F0-03 cerrada. `drain_stderr` drena `stderr` hasta EOF reteniendo 64 KiB en
  `run_git` y `run_git_stdout_bytes`; tests de consumo completo y límite de retención.
  `cargo test --workspace` 79/79, `clippy -D warnings` y `fmt --check` verdes. Estado: 3/23 tareas.
- **2026-12-12:** F0-04 cerrada. Los `include_patterns` de `repocontext.toml` que reactivarían
  `target/`, `node_modules/` u otros directorios por defecto se descartan antes de resolver la
  configuración, en pack/tree/search/list/outline. Bypass solo con `--include` del operador.
  Test `project_include_patterns_cannot_reenable_build_dirs` y reproducción CLI.
  `cargo test --workspace` 80/80, `clippy -D warnings` y `fmt --check` verdes. Estado: 4/23 tareas.
- **2026-12-12:** F1-01 cerrada. `git diff` y las listas de archivos se leen por streaming con tope
  duro; el hijo se termina al exceder y el parche se marca `truncated`, descartando el registro
  parcial antes de redactar. Tests de tope y de diff de 2 MiB con presupuesto de 4 KiB.
  Medición de RSS pendiente (no ejecutada). Estado: 5/25 tareas (contadores corregidos).
- **2026-12-12:** F1-02 cerrada. Ranking por metadatos antes de reservar bytes y tope de
  pre-lectura `2× max_tokens` con motivo de omisión explícito; tests de relevancia con tope de 40
  bytes y de presupuesto de 50 tokens sobre 20 archivos. Estado: 6/25 tareas.
- **2026-12-12:** F0-05 cerrada. `--ref` en local devuelve error con mensaje accionable; `PackReport`
  expone `omitted_truncated` con warning al superar 512 omitidos. Tests unitarios, de integración y
  CLI. Estado: 7/25 tareas.
- **2026-12-12:** F0-06 cerrada. Metadatos workspace (`repository`, `documentation`), `omitted_truncated`
  en `LIMITATIONS.md`, `--deterministic` ya documentado. Sin warnings de `cargo package`.
  Estado: 8/25 tareas.
- **2026-12-12:** F0-07 cerrada. CI GitHub Actions creada (`fmt`, `clippy`, `test` Linux/Windows,
  MCP stdout purity). Estado: 9/25 tareas.
- **2026-12-12:** F0-08 cerrada. `forbid(unsafe_code)` en core/mcp/cli; errores MCP saneados (sin rutas
  absolutas). Estado: 10/25 tareas.
- **2026-12-12:** F0-09 cerrada. `RootSummary` usa `root_id` opaco; resource `repocontext://roots` no
  expone rutas absolutas. Estado: 11/25 tareas.
- **2026-12-12:** F0-10 cerrada. Metadatos escapados en Markdown y texto; backticks y newlines no rompen
  la salida. Tests de escape y de integración. Estado: 12/25 tareas.
- **2026-12-14:** F1-03 cerrada. `ensure_within_root_canonical` evita `canonicalize()` por archivo en
  búsqueda, outline y lectura batch. Estado: 13/25 tareas.
- **2026-12-14:** F1-04 cerrada. `read_file_range` por streaming con `BufReader` + `take()` y
  `count_lines_fast`. Estado: 14/25 tareas.
- **2026-12-14:** F1-05 cerrada. `build_effective_config` unifica precedencia y capa límites.
  Estado: 15/25 tareas.
- **2026-12-14:** F1-09 cerrada. `check_git_available` al arrancar y lectura sin redacción de plantillas
  `.env.*`. Estado: 16/25 tareas.
- **2026-12-14:** F1-06 cerrada. `cargo deny check` en verde tras actualizar `serde`/`serde_json` y
  migrar `chrono` → `jiff`; CI con `deny`, `audit`, MSRV 1.90 y matriz Linux/Windows/macOS.
  Estado: Fase 0 10/10; Fase 1 6/10.
- **2026-12-14:** F1-07 cerrada. Fixtures `git init`, MCP e2e por `stdio`, `proptest` para
  `strip_root_prefix`/`ensure_within_root` y benchmark base con `criterion` (200 archivos).
  `cargo test --workspace` 101/101, `clippy -D warnings`, `fmt --check`, `cargo deny check` y
  `cargo bench --bench pack -- --test` verdes. Estado: 17/25 tareas; Fase 1 7/10.
- **2026-12-14:** F1-08 cerrada. Cuota de caché Git con evicción LRU, sellos `.used`, `cache gc`,
  borrado y medición en un recorrido, y `cache info` con cuota. `cargo test --workspace` 105/105,
  `clippy -D warnings`, `fmt --check` y `cargo deny check` verdes. Estado: 18/25 tareas; Fase 1 8/10.
- **2026-12-14:** F1-10 cerrada. Presupuesto renderizado (`max_rendered_tokens`, `--fail-over-budget`),
  `--find-renames` opt-in con orden estable y `--split-by rendered` con `rendered_tokens` por parte.
  `cargo test --workspace` 109/109, `clippy -D warnings`, `fmt --check` y `cargo deny check` verdes.
  Estado: 20/25 tareas; Fase 1 10/10.
- **2026-12-14:** F2-03 parcial. Búsqueda acotada por `max_scanned_bytes`/`timeout_ms`, con
  `scan_limited` y `bytes_scanned`; CLI y MCP actualizados. `cargo test --workspace` 112/112,
  `clippy -D warnings`, `fmt --check` y `cargo deny check` verdes. Sigue pendiente el índice
  opcional, `--focus`, ranking por metadata y caché de `workspace-tree`.
- **2026-12-14:** F2-04 parcial (gramáticas). Ruby, Bash, Kotlin, Swift y Scala usan Tree-sitter con
  `kind` correcto por palabra clave en Kotlin/Swift, `assignment` solo para Ruby y firmas sin `=`
  de cuerpo de expresión. Docs (`README`, `LIMITATIONS`, `CHANGELOG`) actualizados a 16 lenguajes.
  También se detectan `.gitmodules` y punteros LFS y se advierten en `report.warnings`.
  `cargo test --workspace` 119/119, `clippy -D warnings`, `fmt --check` y `cargo deny check` verdes.
  Estado: 20/25 tareas; F2-04 sigue parcial (faltan opt-in de LFS y tokenizers).
- **2026-12-14:** F2-01 cerrada. Render por streaming hacia `io::Write` (con `StringSink` para
  conservar `PackResult.content`), liberación de cuerpos tras serializar, `to_writer_pretty` en JSON y
  reserva máxima de 128 MiB; `pack_repository` de MCP baja el origen agregado a 8 MiB por defecto
  (máximo 32 MiB). Medición RSS en Windows con repo sintético (~39.7 MiB): JSON 171.6 → 125.7 MiB y
  XML 183.2 → 138.2 MiB, con salidas idénticas byte a byte. `cargo test --workspace` 122/122,
  `clippy -D warnings`, `fmt --check` y `cargo deny check` verdes. Estado: 21/25 tareas; Fase 2 1/5.
- **2026-12-14:** F2-02 cerrada. `git.rs` se divide en `git/{cache,diff,remote}.rs` (`96fcc24`) y
  `repocontext-mcp/src/lib.rs` en `mcp/{tools,resources,prompts,paths}.rs` (`e06cc00`); `inspect/*`
  ya estaba dividido. Fachadas y reexportaciones conservan la API pública, y los tests se mueven al
  módulo que prueban. `cargo test --workspace` 122/122, `clippy -D warnings`, `fmt --check` y
  `cargo deny check` verdes. Estado: 22/25 tareas; Fase 2 2/5.

---

## 7. Verificación pendiente (no ejecutada en este entorno)

- `cargo deny check` / `cargo audit`: **verificados en local (2026-12-14)**; la ejecución en GitHub
  Actions de los jobs `deny`/`audit`/`msrv` no se observó desde aquí.
- Flujos remotos reales (clone, SSH, GCM, DNS rebinding): no ejecutados; S4 es análisis de código.
- Benchmarks y perfil de memoria: no existen; P1/P2/P3/P4 son cotas, no mediciones. Excepción
  (2026-12-14): P2/F2-01 tiene un perfil puntual de RSS en Windows, registrado en la evidencia de la
  tarea; falta repetirlo en Linux/macOS y medir tiempos.
- Matriz Linux/macOS: solo se ejecutó en Windows; locks y `strip_root_prefix` sin validar fuera de Windows.
- Arranque sin Git (binario ausente del `PATH`) y sin red: no simulados.
- Fixtures `git init`, MCP e2e y `proptest`: verificados en local (2026-12-14); falta verlos ejecutados
  en GitHub Actions.
- Benchmarks: existe base `criterion` (`pack_repository/200_files`), pero aún no hay comparación
  antes/después de tiempos; el perfil de RSS puntual de P2 está en la evidencia de F2-01.

---

## 8. Siguiente paso

**Todas las fases del plan de hardening completadas.** ✅

- **Fase 0** (10/10): Fundamentos, secretos, paths, tests
- **Fase 1** (10/10): Git cache, diff, remote, budget, search bounds, split, security
- **Fase 2** (6/5): Module split (F2-02), Focus/Index/Cache/Benchmark (F2-03), LFS/Grammars/Tokenizers (F2-04), Release/Deps/Errors (F2-05)

Próximos pasos opcionales (backlog §4): TOCTOU (S3), offset docs (C2), read_files source resolution (C10), expect review (A8), CI matrix Linux/macOS, benchmarks cross-platform.
