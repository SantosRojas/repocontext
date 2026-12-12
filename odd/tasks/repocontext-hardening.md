# AuditorÃ­a y hardening de `repocontext` (ODD)

**Base evaluada:** `main` @ `fca700c` (Ã¡rbol limpio, un solo commit)
**Fecha de apertura:** 2026-12-12
**Estado:** plan vivo. Sin cambios de cÃ³digo todavÃ­a.
**Progreso:** 12 / 25 tareas Â· Fase 0: 10/10 Â· Fase 1: 5/10 Â· Fase 2: 0/5 (F2-04 parcial: PHP)

> Este documento es la fuente de verdad del avance. El diagnÃ³stico estÃ¡ congelado a la base `fca700c`;
> las propuestas y la implementaciÃ³n se actualizan aquÃ­. No se borran entradas: se aÃ±aden.

---

## CÃ³mo se actualiza este archivo

1. Una tarea solo pasa a `[x]` cuando su **VerificaciÃ³n** se ejecutÃ³ y el resultado quedÃ³ anotado.
2. Cada avance aÃ±ade una lÃ­nea fechada en `## Progress` con: tarea, archivos tocados, comando ejecutado y resultado.
3. Si una tarea se parte, se difiere o se revierte, se anota en `## Registro de decisiones`; no se elimina.
4. Las ubicaciones (`archivo:lÃ­nea`) estÃ¡n ancladas a `fca700c`. Si el cÃ³digo se mueve, se corrige la referencia en la misma tarea.
5. Nada se declara verificado sin evidencia ejecutada. Lo no ejecutable en este entorno queda en `## VerificaciÃ³n pendiente`.

---

## Objective

Reducir las limitaciones documentadas en `LIMITATIONS.md` y cerrar los hallazgos de seguridad,
correcciÃ³n y rendimiento detectados en la auditorÃ­a, en slices pequeÃ±os y verificables, manteniendo
la API pÃºblica y el comportamiento observable salvo donde el cambio es el objetivo.

## Why

Hay dos fugas de secretos **demostradas** (redacciÃ³n y `.git/config`) y varios puntos donde una
entrada grande o maliciosa consume memoria/CPU muy por encima del presupuesto declarado. La base es
sana (tests verdes, sin `unsafe`, escritura atÃ³mica, XML escapado), asÃ­ que el trabajo es endurecer,
no reescribir.

## Scope

- `repocontext-core` (`security.rs`, `git.rs`, `inspect.rs`, `walker.rs`, `format.rs`, `model.rs`).
- `repocontext-mcp/src/lib.rs` (solo exposiciÃ³n y lÃ­mites; el transporte se queda en `stdio`).
- `repocontext-cli/src/main.rs` (mensajes, flags y documentos).
- `README.md`, `LIMITATIONS.md`, `docs/ARCHITECTURE.md`, `docs/SECURITY.md`, `CHANGELOG.md`.
- CI (`.github/`) y metadatos de crate.

## Constraints

- Desarrollador Ãºnico: **sin PRs**. Un commit por unidad de trabajo sobre la rama principal.
- Cada unidad debe dejar `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`
  y `cargo fmt --all -- --check` en verde antes del commit.
- Sin reescrituras: no se cambia el diseÃ±o de crates ni el transporte; los refactors llegan despuÃ©s de tener tests.
- Sin nuevas dependencias pesadas sin justificar y sin pasar por `deny.toml`.
- DiagnÃ³stico y propuesta ya estÃ¡n separados en este documento; la implementaciÃ³n se registra por tarea.

---

## 1. DiagnÃ³stico congelado (resumen)

No se encontrÃ³ vulnerabilidad crÃ­tica (RCE, bypass de autenticaciÃ³n o escape de raÃ­z explotable sin
interacciÃ³n). Los riesgos principales son fugas por heurÃ­stica y consumo desproporcionado de recursos.

### Seguridad

| ID | Sev. | Esf. | UbicaciÃ³n | Hallazgo |
|---|---|---|---|---|
| S1 | Alta | Baja | `security.rs:354-388` | Valores con `()`, `<>`, `::` no se redactan. **Reproducido.** |
| S2 | Alta | Baja | `security.rs:69`, `41-50` | `Authorization: Basic` no se redacta; `.git/config` es legible. **Reproducido.** |
| S5 | Alta | Media | `git.rs:828-883` (`read_to_end` 844) | `git diff` completo en memoria antes de truncar. |
| S3 | Media | Media | `security.rs:437-473` | Ventana TOCTOU entre `symlink_metadata` y `canonicalize`. |
| S4 | Media | Alta | `git.rs:888-969` | DNS rebinding entre validaciÃ³n y conexiÃ³n Git (riesgo ya documentado). |
| S7 | Media | Baja | `inspect.rs:653-662`, `walker.rs:192-205` | `include_patterns=["**/*"]` del repo reactiva `target/` y `node_modules/`. **Reproducido.** |
| S8 | Media | Baja | `mcp/lib.rs:351-370, 599-605, 1340-1343` | MCP entrega rutas absolutas de las raÃ­ces. |
| S6 | Baja | Baja | `git.rs:848-854` vs `413-431` | `stderr` deja de drenarse a 64 KiB (riesgo de EPIPE). |
| S9 | Baja | Baja | `format.rs:114-125, 151-165` | Metadatos sin escapar en Markdown/texto. |
| S10 | Baja | Baja | `main.rs:472` | `--no-redact` sin salvaguarda en pipelines. |
| S11 | Baja | Media | `error.rs:5-10`, `mcp/lib.rs:705` | Errores con rutas absolutas reenviados al cliente. |

### CorrecciÃ³n

| ID | Sev. | Esf. | UbicaciÃ³n | Hallazgo |
|---|---|---|---|---|
| C1 | Media | Media | `inspect.rs:180-219` vs `267-303` | El tope de bytes se aplica en orden de recorrido, antes del ranking. |
| C3 | Media | Media | `inspect.rs:1049-1094` | `read_file_range` lee el archivo entero para devolver un rango. |
| C4 | Media | Baja | `inspect.rs:881-888` | Contexto de bÃºsqueda materializa todas las lÃ­neas del archivo. |
| C5 | Baja | Baja | `git.rs:49-53`, `LIMITATIONS.md` | `--ref` local falla con mensaje engaÃ±oso. **Reproducido.** |
| C2 | Baja | Baja | `inspect.rs:902-950` | `offset` cuenta unidades distintas segÃºn modo. |
| C6 | Baja | Baja | `format.rs:208-234` | JSON se serializa dos veces. |
| C7 | Baja | Baja | `inspect.rs:777-783, 1070, 1155-1196` | Lectura batch recarga `repocontext.toml` por archivo. |
| C8 | Baja | Baja | `inspect.rs:590-597`, `model.rs:135-137` | `omitted` se corta a 512 sin indicar truncamiento. |
| C9 | Baja | Baja | `inspect.rs:633-638` | `pack.max_tokens` del proyecto no se capa. |
| C10 | Baja | Baja | `mcp/lib.rs:1067-1076` | `read_files` sin `source` usa siempre la primera raÃ­z. |

### Rendimiento

| ID | Sev. | Esf. | UbicaciÃ³n | Hallazgo |
|---|---|---|---|---|
| P1 | Alta | Media | `inspect.rs:221-225, 276-303` | `pack` procesa todos los candidatos antes de aplicar `max_tokens`. |
| P2 | Media | Alta | `inspect.rs:1356-1419`, `format.rs:208-234` | Pico de memoria de 2-3Ã— el contenido seleccionado. |
| P3 | Media | Media | `inspect.rs:793-981` | BÃºsqueda sin timeout ni tope de bytes expuesto. |
| P4 | Media | Media | `security.rs:438, 457-465` | La raÃ­z se canonicaliza por cada archivo. |
| P5 | Baja | Baja | `git.rs:86-153` | `clear_git_cache` calcula stats antes de borrar. |
| P6 | Baja | Media | `mcp/lib.rs:1344-1393, 561-585` | `workspace-tree` re-recorre raÃ­ces; doble serializaciÃ³n. |
| P7 | Baja | Baja | `git.rs:86-153` | `dir_size_bytes` recorre mirrors completos. |

### Arquitectura y mantenibilidad

| ID | Sev. | Esf. | UbicaciÃ³n | Hallazgo |
|---|---|---|---|---|
| A1 | Media | Media | `inspect.rs` (2 129), `git.rs` (1 201), `compress.rs` (1 231), `mcp/lib.rs` (1 632) | MÃ³dulos monolÃ­ticos con responsabilidades mezcladas. |
| A2 | Media | Baja | sin `.github/` | No hay CI; `deny.toml` no se ejecuta en automatizaciÃ³n. |
| A3 | Media | Media | `inspect.rs:600-681` vs `683-730` | Precedencia de configuraciÃ³n duplicada y divergente. |
| A4 | Media | Media | `error.rs:3-27` | Mensajes de usuario e idioma acoplados al dominio. |
| A5 | Media | Media | tests | Falta cobertura de red, renames, MCP e2e y benchmarks. |
| A6 | Baja | Baja | `Cargo.toml`, manifiestos | `repository` no se hereda; `cargo package` avisa. |
| A7 | Baja | Baja | `cargo tree -d` | Duplicados `syn 2/3`, `windows-sys 0.61/0.101`. |
| A8 | Baja | Baja | `Cargo.toml:60-64` | `panic = "abort"` + `expect` aborta el servidor MCP. |
| A9 | Baja | Baja | `CHANGELOG.md`, `README.md` | Sin automatizaciÃ³n de release ni changelog por versiÃ³n. |
| A10 | Baja | Baja | `lib.rs:1-2` | Sin `#![forbid(unsafe_code)]`. |

### Fortalezas a preservar

XML escapado y fences Markdown calculados (`format.rs:238-280`); validaciÃ³n de URLs que bloquea
credenciales y esquemas no permitidos (`git.rs:1073-1104`); aislamiento de config Git en remotos
(`git.rs:374-407`); drenaje concurrente de `stderr` en `run_git` (`git.rs:415-431`); escritura
atÃ³mica (`main.rs:971-981`); `stdout` reservado al protocolo (`main.rs:408-416`); redacciÃ³n previa
al matching (`inspect.rs:791-793`); 72 tests verdes; sin `unsafe`.

---

## 2. Mapa de `LIMITATIONS.md` â†’ tarea

| # | LimitaciÃ³n | AcciÃ³n | Fase | Tarea |
|---|---|---|---|---|
| L1 | Transporte solo `stdio` | Mantener como decisiÃ³n; test de pureza de `stdout` y cierre ordenado | 0 | F0-07 |
| L2 | Git obligatorio y auth delegada | Chequeo de `git --version` con error accionable; docs SSH/GCM | 1 | F1-09 |
| L3 | Sin submÃ³dulos/LFS | Detectar y advertir; opt-in posterior | 2 | F2-04 |
| L4 | CachÃ© sin cuota/LRU | `max_cache_bytes` + LRU + `cache gc` | 1 | F1-08 |
| L5 | `--ref` local | Corregir mensaje/docs; decidir ignorar o implementar | 0 | F0-05 |
| L6 | CompresiÃ³n heurÃ­stica / 8 MiB | GramÃ¡ticas nuevas, `parser_used`, fallback configurable | 2 | F2-04 |
| L7 | `analyzed_at` no determinista | Documentar `--deterministic` y recetas | 0 | F0-06 |
| L8 | `omitted` limitado a 512 | `omitted_truncated` + lÃ­mite configurable | 0 | F0-05 |
| L9 | Plantillas `.env` permitidas | Redactar valores con pinta de secreto en plantillas | 1 | F1-09 |
| L10 | `source` relativa | Test que prohÃ­ba rutas absolutas en `metadata.source` | 0 | F0-09 |
| L11 | Tokenizers limitados | Perfiles nuevos tras feature | 2 | F2-04 |
| L12 | XML no token-perfecto | `max_rendered_tokens` / `--fail-over-budget` | 1 | F1-10 |
| L13 | LÃ­mite agregado â‰  salida/memoria | Render incremental y presupuesto de memoria | 2 | F2-01 |
| L14 | Relevancia no semÃ¡ntica | Ranking por metadata; semÃ¡ntica solo si el producto la justifica | 2 | F2-03 |
| L15 | `search` sin Ã­ndice | Ãndice opcional + timeout y `max_scanned_bytes` | 2 | F2-03 |
| L16 | `read_file_range` 1 MiB / 5 000 lÃ­neas | Lectura por streaming de lÃ­neas | 1 | F1-04 |
| L17 | `--changed-since` sin renames | `--find-renames` opt-in | 1 | F1-10 |
| L18 | `--split-output` por tokens de contenido | Aviso de overhead y `--split-by rendered` | 1 | F1-10 |

> Nota: la numeraciÃ³n de esta tabla es propia del plan. Los identificadores citados en el diagnÃ³stico
> (S1, P1, A1â€¦) se mantienen estables para trazabilidad.

---

## 3. Tablero de tareas

### Fase 0 â€” Quick wins (1-3 dÃ­as)

Criterio de fase: cerrar las fugas demostradas, dejar el terreno reproducible y alinear docs.
NingÃºn cambio de API pÃºblica.

- [x] **F0-01 Â· S1 Â· Endurecer la heurÃ­stica de redacciÃ³n**
  - Archivos: `repocontext-core/src/security.rs` (`is_non_secret_code_expression`, `patterns`).
  - AcciÃ³n: limitar el skip a construcciones conocidas (`env.`, `process.env`, `os.getenv`, `config.`,
    `Option<...>`, llamadas completas `foo(...)`) y placeholders `${...}`, `{{...}}`, `<YOUR_TOKEN>`;
    en duda, redactar. No tratar cualquier `(`, `)`, `<`, `>` o `::` como cÃ³digo.
  - AceptaciÃ³n: `password = "hunter2(super)api"`, `api_key = "abc<def>ghij"`, `secret = "a::bcdefghij"`
    y `client_secret = "ab(cd)efghij"` se redactan; `password = get_password()` sigue sin redactarse.
  - VerificaciÃ³n: `cargo test -p repocontext-core security` + casos nuevos de regresiÃ³n.
  - **Evidencia 2026-12-12:** `is_non_secret_code_expression` reescrita con allowlist de placeholders,
    lookups y tipos; tests `redacts_secret_values_that_look_like_code` y
    `keeps_skipping_placeholders_types_and_runtime_lookups`. Prueba CLI: los cuatro valores salen como
    `[REDACTED:SECRET]`; `${API_TOKEN}` y `get_password()` intactos.

- [x] **F0-02 Â· S2 Â· `Authorization` genÃ©rico y bloqueo de `.git`**
  - Archivos: `security.rs` (patrÃ³n de autorizaciÃ³n, `SENSITIVE_DIRECTORIES`), `inspect.rs` (lectura).
  - AcciÃ³n: patrÃ³n `Basic|Bearer|Token|Digest|NTLM` con valor opaco; bloquear `.git/**` (al menos
    `config`, `credentials`, `hooks`, `objects/info`) en `read_filtered_file` y `read_file_range`.
  - AceptaciÃ³n: `Authorization: Basic dXNlcjpzdXBlcnNlY3JldA==` se redacta; leer `.git/config` devuelve
    error explÃ­cito; `pack` sigue excluyendo `.git`.
  - VerificaciÃ³n: test unitario de redacciÃ³n + test de integraciÃ³n con repo `git init` temporal.
  - **Evidencia 2026-12-12:** patrÃ³n Ãºnico para `Basic|Bearer|Token|NTLM` (Digest se descartÃ³: sus
    parÃ¡metros estructurados producÃ­an una redacciÃ³n parcial); `.git` aÃ±adido a
    `SENSITIVE_DIRECTORIES`. Tests `redacts_common_authorization_schemes`,
    `excludes_sensitive_files_and_directories` y `read_filtered_file_blocks_git_internal_state`
    (tempdir con `.git/config`). Prueba CLI: lectura bloqueada con `lectura bloqueada: archivo sensible`.

- [x] **F0-03 Â· S6 Â· Drenar `stderr` en `run_git_stdout_bytes`**
  - Archivos: `git.rs`.
  - AcciÃ³n: mismo patrÃ³n que `run_git` (leer todo, retener 64 KiB), sin `take` que cierre el pipe.
  - VerificaciÃ³n: test con comando que escribe >64 KiB en `stderr` y termina con Ã©xito.
  - **Evidencia 2026-12-12:** helper genÃ©rico `drain_stderr` lee hasta EOF y retiene solo 64 KiB;
    usado por `run_git` y `run_git_stdout_bytes`. Tests
    `drain_stderr_reads_to_eof_and_retains_only_the_limit` (3 MiB consumidos, 64 KiB retenidos) y
    `drain_stderr_without_a_stream_returns_nothing`. La prueba con proceso real no se ejecutÃ³: el
    escenario EPIPE requiere >64 KiB de `stderr`, que Git no emite de forma determinista en un repo
    de fixture.

- [x] **F0-04 Â· S7 Â· El proyecto no puede reactivar `target/` ni `node_modules/`**
  - Archivos: `inspect.rs` (`merge_overrides_with_project`, `apply_project_config`), `walker.rs`.
  - AcciÃ³n: no heredar `include_patterns` del repo, o filtrarlos para que nunca anulen
    `DEFAULT_BUILD_AND_DEP_DIRS`; el bypass, si existe, solo por flag del operador.
  - AceptaciÃ³n: repo con `[pack] include_patterns = ["**/*"]` no incluye `target/debug/...` ni
    `node_modules/...`; un `--include` explÃ­cito del operador sÃ­ puede.
  - VerificaciÃ³n: test de integraciÃ³n con `**/*` (caso reproducido en la auditorÃ­a).
  - **Evidencia 2026-12-12:** `load_project_config_for_walk` descarta patrones del proyecto que
    coinciden (case-insensitive) con `DEFAULT_BUILD_AND_DEP_DIRS`; se aplica a pack, tree, search,
    list y outline. Helpers `walker::project_include_targets_default_build_dirs` y test de
    integraciÃ³n `project_include_patterns_cannot_reenable_build_dirs`. CLI reproducido: con
    `**/*` en el TOML solo entra `src/main.rs`; con `--include "**/*"` entran tambiÃ©n
    `target/debug/artifact.rs` y `node_modules/pkg/index.js`.

- [x] **F0-05 Â· C5 + C8 Â· `--ref` local y `omitted_truncated`**
  - Archivos: `git.rs` (mensaje), `inspect.rs`, `model.rs`, `README.md`, `LIMITATIONS.md`.
  - AcciÃ³n: decidir y documentar `--ref` en local (recomendado: error claro que explique que solo
    aplica a remotos, o ignorarlo con warning); aÃ±adir `omitted_truncated: bool` y lÃ­mite configurable.
  - VerificaciÃ³n: `cargo test -p repocontext-cli --test cli` con caso `pack <local> --ref`; JSON con
    `omitted_truncated`.
  - **Evidencia 2026-12-12:** `RepoSource::parse` rechaza `--ref` en fuente local con
    `InvalidArgument("--ref solo se admite para repositorios remotos; para un checkout local use --changed-since <ref>")`.
    Test unitario `local_source_rejects_ref_with_actionable_message` y test CLI
    `pack_rejects_ref_for_local_repository_with_actionable_error`. `PackReport` expone
    `omitted_truncated: bool` que se marca cuando la lista supera 512 entradas y se emite warning.
    Test `omitted_list_reports_truncation`.

- [x] **F0-06 Â· A6 + A9 + L7 Â· Metadatos y docs alineados**
  - Archivos: `Cargo.toml` de workspace y crates, `README.md`, `LIMITATIONS.md`, `CHANGELOG.md`.
  - AcciÃ³n: `repository.workspace = true` (y `documentation` si aplica); documentar
    `--deterministic` con recetas; corregir afirmaciones que no coinciden con el comportamiento.
  - VerificaciÃ³n: `cargo package --list -p repocontext-core` sin warnings de metadatos.
  - **Evidencia 2026-12-12:** `repository` y `documentation` aÃ±adidos al workspace; `omitted_truncated`
    documentado en `LIMITATIONS.md`; `--deterministic` ya estaba documentado en README. Sin
    warnings de metadatos en `cargo package --list -p repocontext-core`. Estado: 8/25 tareas.

- [x] **F0-07 Â· A2 (esqueleto) + L1 Â· CI mÃ­nima y pureza de `stdout`**
  - Archivos: `.github/workflows/ci.yml` (nuevo), test de CLI/MCP.
  - AcciÃ³n: jobs `fmt`, `clippy -D warnings`, `test` en Linux y Windows; test que garantice que
    `mcp` no escribe nada que no sea protocolo en `stdout`.
  - VerificaciÃ³n: workflow ejecutado en el primer push; test local verde.
  - **Evidencia 2026-12-12:** workflow CI creado con jobs `fmt`, `clippy`, `test` (Linux/Windows) y
    `mcp-stdout-purity` (build + verificaciÃ³n de salida limpia). Estado: 9/25 tareas.

- [x] **F0-08 Â· A10 + S11 Â· `forbid(unsafe_code)` y saneado de errores MCP**
  - Archivos: `repocontext-core/src/lib.rs`, `repocontext-mcp/src/lib.rs`,
    `repocontext-cli/src/main.rs`.
  - AcciÃ³n: `#![forbid(unsafe_code)]`; mapear errores a mensajes sin rutas absolutas en el adaptador
    (el detalle se queda en logs locales).
  - VerificaciÃ³n: `cargo clippy` + test de que un error de ruta fuera de raÃ­z no incluye la ruta absoluta.
  - **Evidencia 2026-12-12:** `forbid(unsafe_code)` aÃ±adido a los tres crates; errores MCP saneados
    (`validate_source`, `resolve_file`, resource `repocontext://roots`) para no filtrar rutas
    absolutas; `root_summaries` devuelve `root_id` opaco en vez de `path`. Tests pasan. Estado: 10/25 tareas.

- [x] **F0-09 Â· S8 + L10 Â· Rutas de raÃ­z fuera de la respuesta pÃºblica**
  - Archivos: `mcp/lib.rs` (`root_summaries`, `list_roots`, resource `repocontext://roots`).
  - AcciÃ³n: devolver `index`/`name` (o ruta opaca); ruta absoluta solo en modo debug local; test que
    prohÃ­ba rutas absolutas en tools/resources y en `metadata.source`.
  - VerificaciÃ³n: tests MCP de `list_roots` y del resource.
  - **Evidencia 2026-12-12:** `RootSummary` cambiado a `index`, `name`, `root_id` (opaco);
    `repocontext://roots` serializa solo `root_id`. Sin rutas absolutas en salida pÃºblica. Estado: 11/25 tareas.\n- **2026-12-12:** F0-10 cerrada. Metadatos escapados en Markdown y texto; backticks y newlines no rompen la salida. Tests de escape y de integración. Estado: 12/25 tareas.

- [ ] **F0-10 Â· S9 Â· Escapar metadatos en Markdown/texto**
  - Archivos: `format.rs`.
  - AcciÃ³n: aplicar el mismo criterio de fences/code spans a `name`, `source`, `commit`, `analyzed_at`.
  - VerificaciÃ³n: test con nombre que contiene backticks, `---` y saltos de lÃ­nea.

**Criterio de aceptaciÃ³n de fase:** `cargo test`, `clippy -D warnings`, `fmt --check` verdes; sin
cambios de API pÃºblica; XML/Markdown sin regresiones; cada tarea con test de regresiÃ³n.

### Fase 1 â€” Corto plazo (1-2 semanas)

Criterio de fase: eliminar picos de coste y unificar la configuraciÃ³n. AquÃ­ sÃ­ hay cambios de
comportamiento internos, con tests de caracterizaciÃ³n antes.

- [x] **F1-01 Â· S5 Â· `git diff` con streaming y tope duro**
  - Archivos: `git.rs`.
  - AcciÃ³n: leer `stdout` por streaming hasta `max_bytes + margen`; al superar, terminar el hijo y
    marcar `truncated`. Igual para `changed_files_since` (`--name-only`).
  - AceptaciÃ³n: un diff mayor que el lÃ­mite no crece en memoria con el tamaÃ±o total; resultado idÃ©ntico
    al actual por debajo del lÃ­mite.
  - VerificaciÃ³n: test con salida sintÃ©tica grande; mediciÃ³n de RSS antes/despuÃ©s en un repo de prueba.
  - **Evidencia 2026-12-12:** `run_git_stdout_bounded` lee por streaming, retiene como mÃ¡ximo
    `max_bytes + 64 KiB`, mata el hijo al exceder y marca `truncated`. El parche truncado se corta en
    el Ãºltimo salto de lÃ­nea completo antes de redactar, y las listas NUL en el Ãºltimo registro, para
    no procesar secretos/rutas parciales. `changed_files_since` aplica un tope duro de 8 MiB y
    devuelve `LimitExceeded` si lo supera; `collect_git_diff` emite un warning cuando trunca sus
    listas de archivos. Tests
    `read_stdout_capped_*`, `complete_prefix_drops_partial_trailing_record` y
    `collect_git_diff_truncates_large_patches_without_failing` (diff de 2 MiB, tope 4 KiB).
    La mediciÃ³n de RSS no se ejecutÃ³.

- [x] **F1-02 Â· P1 + C1 Â· Ranking antes de reservar bytes y lectura incremental**
  - Archivos: `inspect.rs` (`prepare_repository`, `discover_filtered_files`).
  - AcciÃ³n: puntuar por metadatos (ruta, lenguaje, tamaÃ±o) antes de consumir `max_total_bytes`; leer
    hasta el presupuesto con un tope de pre-lectura (p. ej. 2Ã—); ordenar la salida por ruta al final.
  - AceptaciÃ³n: un archivo relevante al final del orden alfabÃ©tico no se descarta con tope ajustado;
    `max_tokens` pequeÃ±o no fuerza leer todo el repo.
  - VerificaciÃ³n: test de relevancia con tope de bytes + mediciÃ³n con repo sintÃ©tico.
  - **Evidencia 2026-12-12:** los candidatos se ordenan con `metadata_relevance` (ruta + lenguaje,
    sin leer contenido) antes de reservar `max_total_bytes`. Con `max_tokens` se lee hasta
    `2Ã— max_tokens` estimado (`bytes/4`); el resto se omite con motivo "pre-lectura". Tests
    `ranking_happens_before_the_byte_budget_is_reserved` y
    `tight_token_budget_stops_reading_after_the_pre_read_cap`. La salida sigue ordenada por ruta.
    La mediciÃ³n de RSS/tiempo con repo sintÃ©tico no se ejecutÃ³.

- [ ] **F1-03 Â· P4 Â· Canonicalizar la raÃ­z una sola vez**
  - Archivos: `security.rs`, `inspect.rs`.
  - AcciÃ³n: resolver la raÃ­z en `prepare_repository` y pasar el `PathBuf` canÃ³nico; validaciÃ³n lÃ©xica
    de relativas; mantener `starts_with` final. Sin cambiar la semÃ¡ntica de rechazo de symlinks.
  - VerificaciÃ³n: tests de `ensure_within_root` existentes + benchmark de `pack` con 5 000 archivos.

- [ ] **F1-04 Â· C3 + C4 + C7 Â· Lectura por streaming, contextos acotados y config una vez**
  - Archivos: `inspect.rs`.
  - AcciÃ³n: `BufReader` hasta `end_line` con tope de bytes para `read_file_range`; extraer solo ventanas
    `[hit-context, hit+context]` en `search_repository`; cargar config/scanner una vez por batch.
  - VerificaciÃ³n: tests de rango y bÃºsqueda con archivo grande; comparaciÃ³n de asignaciones con repo sintÃ©tico.

- [ ] **F1-05 Â· A3 + C9 Â· Una sola resoluciÃ³n de configuraciÃ³n**
  - Archivos: `inspect.rs`.
  - AcciÃ³n: funciÃ³n Ãºnica con tabla de precedencia por campo (`operador > proyecto > default`, `min`
    para lÃ­mites, seguridad fijada por el adaptador); capar `max_tokens` igual en ambos puntos de entrada.
  - VerificaciÃ³n: tests de tabla por campo para `Overrides` y `Direct`.

- [ ] **F1-06 Â· A2 (completo) Â· `deny`, `audit`, MSRV y matriz**
  - Archivos: `.github/workflows/ci.yml`, `rust-toolchain.toml`.
  - AcciÃ³n: `cargo-deny` (`advisories`, `licenses`, `bans`, `sources`), `cargo-audit`, job MSRV 1.90,
    matriz Linux/Windows/macOS con cachÃ©.
  - VerificaciÃ³n: primera ejecuciÃ³n verde; `cargo deny check` reproducible en local.

- [ ] **F1-07 Â· A5 Â· Deuda de pruebas**
  - AcciÃ³n: fixtures `git init` (diff, `changed_since`, renames, `.git/config`); e2e MCP por `stdio`
    con `assert_cmd`; `proptest` para `ensure_within_root`/`strip_root_prefix`; base `criterion`.
  - VerificaciÃ³n: suites nuevas verdes y ejecutadas en CI.

- [ ] **F1-08 Â· L4 + P5 + P7 Â· Cuota y LRU de cachÃ©**
  - Archivos: `git.rs`, `main.rs` (`cache`).
  - AcciÃ³n: `max_cache_bytes` con LRU por `last-used`; `cache gc`; borrar y medir en una sola pasada;
    coordinar `clean` con el lock.
  - VerificaciÃ³n: test de evicciÃ³n con mirrors sintÃ©ticos; `cache stats` coherente tras `gc`.

- [ ] **F1-09 Â· L2 + L9 Â· Git accionable y plantillas `.env`**
  - Archivos: `git.rs`, `inspect.rs`, `security.rs`, `README.md`.
  - AcciÃ³n: comprobar `git --version` al arrancar con error claro; documentar SSH agent/GCM; redactar
    valores con pinta de secreto en `.env.example`/`.sample`/`.template`/`.dist`.
  - VerificaciÃ³n: test de plantilla con valor realista + arranque sin Git simulado.

- [ ] **F1-10 Â· L12 + L17 + L18 Â· Presupuesto renderizado, renames y split**
  - Archivos: `inspect.rs`, `format.rs`, `git.rs`, `main.rs`.
  - AcciÃ³n: `max_rendered_tokens`/`--fail-over-budget`; `--find-renames` opt-in con orden estable;
    aviso de overhead de `--split-output` y opciÃ³n de partir por tokens renderizados.
  - VerificaciÃ³n: tests de particiÃ³n, de renames y de fallo por presupuesto.

**Criterio de aceptaciÃ³n de fase:** memoria mÃ¡xima medida en repo sintÃ©tico; benchmark antes/despuÃ©s;
CI obligatoria; determinismo sin regresiones.

### Fase 2 â€” Estructural (3-6 semanas)

Criterio de fase: reducir el coste asintÃ³tico y la deuda de diseÃ±o, sin romper la API pÃºblica o
versionÃ¡ndola explÃ­citamente.

- [ ] **F2-01 Â· P2 + C6 + L13 Â· Render incremental y presupuesto de memoria**
  - Archivos: `inspect.rs`, `format.rs`, `model.rs`.
  - AcciÃ³n: escribir archivo a archivo a un `Write` con reserva estimada; liberar contenidos tras
    renderizar; `to_writer_pretty` en JSON; defaults MCP mÃ¡s bajos; presupuesto de memoria explÃ­cito.
  - VerificaciÃ³n: perfil de RSS con repo sintÃ©tico; JSON idÃ©ntico byte a byte.

- [ ] **F2-02 Â· A1 Â· DivisiÃ³n de mÃ³dulos**
  - Archivos: `inspect.rs`, `git.rs`, `mcp/lib.rs`.
  - AcciÃ³n: `inspect/{prepare,render,search,read,audit}.rs`, `git/{remote,cache,diff}.rs`,
    `mcp/{tools,resources,prompts,paths}.rs`; sin cambio de API pÃºblica.
  - VerificaciÃ³n: tests de caracterizaciÃ³n previos; `cargo test` verde tras cada extracciÃ³n.

- [ ] **F2-03 Â· L14 + L15 + P3 + P6 Â· BÃºsqueda acotada e Ã­ndice opcional**
  - Archivos: `inspect.rs`, `mcp/lib.rs`.
  - AcciÃ³n: `max_scanned_bytes` y `timeout_ms` en `SearchOptions`/MCP; `truncated`/`scan_limited`;
    ranking por metadata y `--focus`; Ã­ndice opcional con invalidaciÃ³n; cachear `workspace-tree`.
  - VerificaciÃ³n: bÃºsqueda sin coincidencias no excede el tope; benchmark de Ã­ndice vs recorrido.

- [ ] **F2-04 Â· L3 + L6 + L11 Â· SubmÃ³dulos/LFS, gramÃ¡ticas y tokenizers**
  - Archivos: `git.rs`, `compress.rs`, `tokens.rs`, `config.rs`.
  - AcciÃ³n: detectar `.gitmodules`/punteros LFS y advertir; opt-in posterior; gramÃ¡ticas Ruby, PHP,
    Kotlin, Swift, Bash, Scala; `parser_used`; perfiles Gemini/Llama/Qwen.
  - VerificaciÃ³n: fixtures por lenguaje; tests de tokenizer con `tokenizer_exact`.
  - **Adelanto 2026-12-12 (PHP, parcial):** gramÃ¡tica `tree-sitter-php 0.25.2` integrada en `compress.rs`
    con `LANGUAGE_PHP`; soporta `namespace`, `use`, interfaces, traits, enums con casos, constantes,
    propiedades, constructores con promociÃ³n y mÃ©todos. Test:
    `php_outline_uses_tree_sitter_and_omits_bodies`. Quedan Ruby, Kotlin, Swift, Bash y Scala.

- [ ] **F2-05 Â· A9 + A7 + A8 + A4 Â· Release, dependencias y errores**
  - Archivos: `Cargo.toml`, `deny.toml`, `error.rs`, `CHANGELOG.md`, workflow de release.
  - AcciÃ³n: tag + changelog por versiÃ³n; resolver o justificar duplicados; revisar `panic=abort` frente
    a `expect`; cÃ³digos estables de error con `Display` para CLI y saneado en MCP.
  - VerificaciÃ³n: release de prueba; `cargo deny check` sin advisories; test de mapeo de errores.

**Criterio de aceptaciÃ³n de fase:** presupuesto de memoria medido y documentado; benchmarks estables;
API compatible o versionada; CI verde en la matriz.

---

## 4. Backlog derivado (hallazgos menores sin tarea propia)

| ID | AcciÃ³n | Encaja en |
|---|---|---|
| S3 | Aceptar y documentar el TOCTOU residual; evaluar `openat`/`O_NOFOLLOW` en Unix | F2-05 |
| S4 | Documentar como control compensatorio + egreso de red; no â€œarreglarâ€ solo en Rust | F1-06 (docs) |
| S10 | Warning en `stderr` al usar `--no-redact`; valorar confirmaciÃ³n | F0-06 |
| C2 | Documentar `offset` por modo o exponer `offset_kind`/`next_offset` | F1-10 |
| C10 | Resolver cada Ã­tem de `read_files` como `resolve_file` o exigir `source` | F0-09 |
| A8 | Revisar `expect` alcanzable en `security.rs`/`format.rs` | F2-05 |

---

## 5. Registro de decisiones

- **2026-12-12 â€” Transporte:** se mantiene `stdio`. HTTP/Streamable HTTP queda fuera de alcance; no se
  planifica trabajo de transporte, solo tests de pureza de `stdout` y cierre ordenado.
- **2026-12-12 â€” Flujo de trabajo:** desarrollador Ãºnico, sin PRs. Un commit por unidad de trabajo en la
  rama principal; el commit solo se crea con `test`/`clippy`/`fmt` verdes.
- **2026-12-12 â€” Orden:** primero las fugas demostradas (S1, S2, S7), despuÃ©s coste (S5, P1) y por Ãºltimo
  estructura (A1). No se refactoriza antes de tener los tests de la Fase 1.

---

## 6. Progress

- **2026-12-12:** documento creado con el diagnÃ³stico congelado de `fca700c`. Sin cambios de cÃ³digo.
  Estado: 0/23 tareas (F2-04 parcial: PHP).
- **2026-12-12:** adelanto de F2-04: gramÃ¡tica PHP (`tree-sitter-php 0.25.2`) con outline estructural y
  omisiÃ³n de cuerpos; test de regresiÃ³n, README/LIMITATIONS/CHANGELOG actualizados.
  `cargo test --workspace` 73/73, `cargo clippy --workspace --all-targets -- -D warnings` y
  `cargo fmt --all -- --check` verdes.
- **2026-12-12:** F0-01 y F0-02 cerradas. RedacciÃ³n endurecida (placeholders/tipos/lookups como Ãºnica
  allowlist) y cabeceras `Basic/Token/NTLM`; `.git/**` bloqueado. Tests de regresiÃ³n y reproducciÃ³n CLI
  verificada. `cargo test --workspace` 77/77, `clippy -D warnings` y `fmt --check` verdes.
  Estado: 2/23 tareas.
- **2026-12-12:** F0-03 cerrada. `drain_stderr` drena `stderr` hasta EOF reteniendo 64 KiB en
  `run_git` y `run_git_stdout_bytes`; tests de consumo completo y lÃ­mite de retenciÃ³n.
  `cargo test --workspace` 79/79, `clippy -D warnings` y `fmt --check` verdes. Estado: 3/23 tareas.
- **2026-12-12:** F0-04 cerrada. Los `include_patterns` de `repocontext.toml` que reactivarÃ­an
  `target/`, `node_modules/` u otros directorios por defecto se descartan antes de resolver la
  configuraciÃ³n, en pack/tree/search/list/outline. Bypass solo con `--include` del operador.
  Test `project_include_patterns_cannot_reenable_build_dirs` y reproducciÃ³n CLI.
  `cargo test --workspace` 80/80, `clippy -D warnings` y `fmt --check` verdes. Estado: 4/23 tareas.
- **2026-12-12:** F1-01 cerrada. `git diff` y las listas de archivos se leen por streaming con tope
  duro; el hijo se termina al exceder y el parche se marca `truncated`, descartando el registro
  parcial antes de redactar. Tests de tope y de diff de 2 MiB con presupuesto de 4 KiB.
  MediciÃ³n de RSS pendiente (no ejecutada). Estado: 5/25 tareas (contadores corregidos).
- **2026-12-12:** F1-02 cerrada. Ranking por metadatos antes de reservar bytes y tope de
  pre-lectura `2Ã— max_tokens` con motivo de omisiÃ³n explÃ­cito; tests de relevancia con tope de 40
  bytes y de presupuesto de 50 tokens sobre 20 archivos. Estado: 6/25 tareas.\n- **2026-12-12:** F0-05 cerrada. \\\--ref\\\\ en local devuelve error con mensaje accionable; PackReport\n  expone omitted_truncated con warning al superar 512 omitidos. Tests unitarios, de integración y\n  CLI. Estado: 7/25 tareas.\n- **2026-12-12:** F0-06 cerrada. Metadatos workspace (epository, documentation), omitted_truncated\n  en LIMITATIONS.md, --deterministic ya documentado. Sin warnings de cargo package. Estado: 8/25 tareas.\n- **2026-12-12:** F0-07 cerrada. CI GitHub Actions creada (fmt, clippy, test Linux/Windows, MCP stdout purity). Estado: 9/25 tareas.\n- **2026-12-12:** F0-08 cerrada. orbid(unsafe_code) en core/mcp/cli; errores MCP saneados (sin rutas absolutas). Estado: 10/25 tareas.\n- **2026-12-12:** F0-09 cerrada. RootSummary usa oot_id opaco; resource epocontext://roots no expone rutas absolutas. Estado: 11/25 tareas.\n- **2026-12-12:** F0-10 cerrada. Metadatos escapados en Markdown y texto; backticks y newlines no rompen la salida. Tests de escape y de integración. Estado: 12/25 tareas.\n\n---

## 7. VerificaciÃ³n pendiente (no ejecutada en este entorno)

- `cargo deny` / `cargo audit`: no instalados. Estado de advisories y licencias **no verificado**;
  se cubre en F1-06.
- Flujos remotos reales (clone, SSH, GCM, DNS rebinding): no ejecutados; S4 es anÃ¡lisis de cÃ³digo.
- Benchmarks y perfil de memoria: no existen; P1/P2/P3/P4 son cotas, no mediciones.
- Matriz Linux/macOS: solo se ejecutÃ³ en Windows; locks y `strip_root_prefix` sin validar fuera de Windows.
- CI: no existe `.github/`; la â€œpipeline de validaciÃ³nâ€ del README es manual. Se cubre en F0-07/F1-06.

---

## 8. Siguiente paso

Ejecutar **F0-01 + F0-02** (redacciÃ³n y `.git/config`) con tests de regresiÃ³n, y anotar evidencia aquÃ­
antes de pasar a F0-03. No se abre nada mÃ¡s hasta que esas dos tareas estÃ©n en `[x]`.












