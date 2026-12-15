# repocontext

**Motor de contexto de repositorios para LLMs y agentes de programación**, desarrollado en Rust. Combina CLI manual y servidor MCP local para inspeccionar código bajo demanda sin copiar archivos manualmente.

- Repositorios locales y remotos Git (HTTPS y SSH).
- Salida XML, Markdown o texto; modo completo o esqueleto estructural AST.
- Respeto a `.gitignore`, `.ignore`, reglas Git globales y `.repocontextignore`.
- Redacción de secretos, exclusión de archivos sensibles, control de symlinks y límites de recursos.
- Conteo de tokens exacto para perfiles BPE conocidos de OpenAI y estimación explícita para otros modelos.
- Re-ranking semántico opcional (`--semantic`) con embeddings ONNX locales (`all-MiniLM-L6-v2`).
- Índice de búsqueda invertido persistente opcional (`--use-index`) basado en trigramas redactados y con invalidación exacta.
- MCP `stdio`: tools, resources y prompts para Claude Code, OpenCode y Antigravity.
- Workspace Cargo separado en dominio (`core`), adaptador MCP y CLI.

> Estado de entrega: versión funcional (`0.2.0`). Revisa [LIMITATIONS.md](LIMITATIONS.md) y ejecuta el pipeline de validación en tu entorno antes de usarlo con repositorios sensibles o de gran tamaño.

### Stack principal

| Área | Dependencia |
|---|---|
| Protocolo MCP oficial | `rmcp` 3.12.1 |
| CLI | `clap` 4.6.10 |
| Recorrido e ignore Git | `ignore` 0.4.33 |
| AST | `tree-sitter` 0.27.2 + 16 lenguajes (Rust, Python, JS/TS/TSX, Go, Java, C#, C/C++, PHP, Ruby, Bash, Kotlin, Swift, Scala) |
| Conteo BPE | `tiktoken-rs` 0.12.1 |
| Runtime MCP | `tokio` |
| Re-ranking semántico | `ort` 2.0.0-rc.15 (ONNX Runtime 1.31 estático), `tokenizers` 0.20, `reqwest` 0.12 (descarga de modelo) |
| Errores y serialización | `thiserror`, `anyhow`, `serde`, `toml` |

Las versiones se centralizan en el `Cargo.toml` raíz. El archivo `Cargo.lock` se genera en el primer build y debe incorporarse al repositorio para reproducir exactamente las dependencias resueltas.

## 1. Requisitos

- Rust 1.90 o posterior (edition 2024).
- Git instalado y accesible por `PATH` para analizar repositorios remotos y obtener metadatos Git.
- Acceso de red solo cuando se consulta un remoto no almacenado en caché o, con `--semantic`, la primera vez que se descarga el modelo de embeddings (~90 MB desde Hugging Face). El modelo y el tokenizer se guardan en `dirs::cache_dir()/repocontext/embeddings`; puedes cambiar esa ubicación con `REPOCONTEXT_EMBEDDINGS_DIR`.

## 2. Compilar e instalar

Desde la raíz del proyecto:

```bash
cargo fmt --all
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo build --workspace --release
```

El primer `cargo build` resuelve las versiones compatibles y genera `Cargo.lock`; conserva ese archivo en control de versiones para fijar el árbol exacto de dependencias de los despliegues.

Instalar el binario en el entorno de Cargo:

```bash
cargo install --path repocontext-cli
```

Para compilar el soporte opcional de portapapeles:

```bash
cargo install --path repocontext-cli --features clipboard
```

El binario se llama `repocontext`.

## 3. CLI manual

### Empaquetar un proyecto local

```bash
repocontext pack . --format xml --output contexto.xml
```

El resultado también puede enviarse directamente a stdout y a un pipe:

```bash
repocontext pack ./mi-proyecto --stdout --format md | pbcopy
repocontext pack ./mi-proyecto --stdout --format txt | xclip -selection clipboard
```

En Windows, el pipe puede terminar en `clip.exe`. Para usar el backend integrado del portapapeles, compila con `--features clipboard` y ejecuta `--clipboard`.

### Empaquetar un remoto público

```bash
repocontext pack https://github.com/owner/repository.git \
  --ref main --mode compressed --format xml --output repository.xml
```

### Remotos privados por SSH

```bash
repocontext pack git@github.com:empresa/repositorio-privado.git \
  --ref release/2026.12 --format md --output privado.md
```

La autenticación SSH se delega a `ssh-agent`, claves y configuración SSH del sistema. Para HTTPS, si necesitas que Git Credential Manager use tu configuración global, habilita explícitamente `REPOCONTEXT_TRUST_GIT_CONFIG=1` en el proceso que ejecuta `repocontext`; esto confía también en reglas Git globales como `url.*.insteadOf`, por lo que úsalo solo con una configuración local confiable. Sin esa opción, se aíslan los archivos globales/system de Git durante las operaciones de red para evitar reescrituras de URL que eludan la validación de destinos. No incluyas contraseñas ni tokens dentro de la URL. El servidor MCP tampoco acepta credenciales embebidas.

### Elegir presupuesto, inclusiones y compresión

```bash
repocontext pack ./proyecto \
  --mode compressed \
  --max-tokens 50000 \
  --max-file-bytes 2097152 \
  --max-total-bytes 268435456 \
  --max-files 30000 \
  --include '**/*.rs' \
  --include '**/*.toml' \
  --exclude '**/generated/**' \
  --format xml --output contexto.xml
```

Los valores tienen límites máximos internos. El archivo `repocontext.toml` puede restringirlos todavía más, nunca aumentarlos por encima de los límites que pasó el operador.

### Inspección, auditoría y lectura segura

```bash
repocontext tree ./proyecto --json
repocontext audit https://github.com/owner/repository.git --ref main --format table
repocontext outline ./proyecto/src/lib.rs --root ./proyecto
repocontext read ./proyecto ./src/lib.rs
repocontext init ./proyecto
repocontext cache info
repocontext cache gc
repocontext cache clean
```

`outline` y `read` operan sobre archivos locales. `tree`, `audit` y `pack` aceptan origen local o remoto.

`outline` infiere la raíz del repositorio (directorio de trabajo para rutas relativas, o el ancestro más cercano con `repocontext.toml`/`.git` para rutas absolutas), por lo que los patrones personalizados de secretos de `repocontext.toml` se aplican sin necesidad de `--root`.

Para salidas reproducibles (CI, diffs, caché), añade `--deterministic`: omite `analyzed_at` para que dos ejecuciones con la misma entrada generen bytes idénticos. La etiqueta `source` de un repositorio local se expone de forma relativa (por ejemplo `./mi-proyecto`) para no filtrar rutas absolutas ni nombres de usuario.

Los archivos omitidos se listan con su motivo en el reporte (`report.omitted` en la API/JSON de auditoría y `omitted` en el reporte de `pack_repository` de MCP), no solo como un contador.

Cuando `--max-tokens` es limitado, el presupuesto se asigna por relevancia (manifiestos, README, entrypoints y código fuente antes que tests, vendor, lockfiles y artefactos generados) y la salida se renderiza en orden de ruta para seguir siendo reproducible.

`--max-tokens` cuenta solo el contenido de los archivos. Para acotar el documento completo (con árbol y marcado), usa `--max-rendered-tokens`; añade `--fail-over-budget` si prefieres que un exceso sea error en lugar de aviso. Con `--split-output`, el valor predeterminado `--split-by content` reparte por tokens de contenido y puede subestimar el overhead de árbol/marcado; `--split-by rendered` mide cada parte ya renderizada (más lento, pero respeta el límite real por parte).

En `--changed-since`, la detección de renames está desactivada por defecto (más rápida y estable); añade `--find-renames` para que Git detecte movimientos. El conjunto devuelto sigue ordenado y un rename aparece como su ruta destino.

### Re-ranking semántico opcional

```bash
# Empaquetar priorizando archivos relacionados con el foco semántico
repocontext pack ./proyecto --focus "autenticación de usuarios" --semantic --format xml --output contexto.xml

# En búsqueda, ordenar los archivos candidatos antes de aplicar el límite de resultados
repocontext search ./proyecto "verificación de contraseña" --semantic
```

`--semantic` es un flag booleano (sin valor) y está desactivado por defecto; aplica a `pack`, `audit`, `tree` y `search`. Usa el modelo local `all-MiniLM-L6-v2` (embeddings de 384 dimensiones) mediante ONNX Runtime y:

- Descarga el modelo (~90 MB) y `tokenizer.json` (~466 KB) la primera vez desde una revisión fija de Hugging Face, con timeouts de conexión/descarga, streaming a archivo temporal y escritura atómica. Verifica SHA-256 y tamaño exacto tanto de los archivos en caché como de los descargados; elimina entradas corruptas y reintenta fallos transitorios hasta 3 veces (HTTP 4xx, checksum o tamaño incorrectos son fatales). La caché de embeddings por repositorio se invalida por versión de esquema, ruta, tamaño y mtime en nanosegundos.
- Embebe como máximo los primeros 100 archivos de cada invocación. Cada archivo se divide en ventanas UTF-8-safe de hasta 1024 bytes respetando límites de línea, se eligen hasta 3 ventanas equiespaciadas (incluida la primera y la última) y se promedian sus embeddings normalizados; la inferencia usa lotes ONNX rellenados de hasta 16 textos. Los archivos no embebidos no se eliminan: se conservan tras los reordenados en su orden original.
- La caché de vectores por repositorio tiene una cuota predeterminada de 256 MiB, configurable con `REPOCONTEXT_EMBEDDINGS_MAX_BYTES` (bytes; `0` desactiva la cuota). Los assets del modelo se contabilizan por separado. Se aplica evicción LRU con marca `.used`, se podan entradas obsoletas o inválidas antes de guardar y se eliminan directorios huérfanos; `repocontext cache info|gc|clean` informa y gestiona tanto mirrors Git como embeddings y assets del modelo.
- En `pack`, `audit` y `tree` usa `--focus` como consulta (o `"important code"` si no se indicó foco); en `search` usa la consulta de búsqueda.
- Si el modelo no puede cargarse o la inferencia falla, continúa con el orden heurístico original y registra un aviso en `report.warnings` (o en los warnings de `search`).
- En MCP se activa con `"semantic": true` en `pack_repository`, `audit_context_tokens`, `get_project_tree` y `search_repository`.
- `semantic = true` en `repocontext.toml` se ignora: es una opción solo del operador (CLI/MCP/API) para que un repositorio no confiable no dispare descargas ni ejecución del modelo.

### Búsqueda, listado, diff y lectura por rangos

```bash
# Búsqueda literal (case-insensitive por defecto) con líneas de contexto
repocontext search ./mi-proyecto "PaymentService" -C 2

# Listar solo archivos que coinciden (ahorra tokens en repos grandes)
repocontext search ./mi-proyecto "PaymentService" -l

# Búsqueda regex con límite y paginación
repocontext search ./mi-proyecto "fn\s+\w+_async" --regex --max-results 50 --offset 0

# Acotar coste de búsqueda en monorepos
repocontext search ./mi-proyecto "TODO" --max-scanned-bytes 5000000 --timeout-ms 2000

# Acelerar búsquedas literales repetidas con el índice invertido persistente
repocontext search ./mi-proyecto "PaymentService" --use-index
repocontext search ./mi-proyecto "PaymentService" --use-cross-session-index

# Listar archivos descubiertos (sin cargar contenido)
repocontext list ./mi-proyecto --limit 500 --changed-since origin/main

# Leer solo el rango de líneas necesario
repocontext read-range ./mi-proyecto src/lib.rs --start-line 40 --end-line 80

# Ver cambios Git (archivos y diff unificado redactado)
repocontext diff ./mi-proyecto --base origin/main
```

`search` devuelve JSON con `path`, `line`, `column`, `before_context`/`after_context` opcionales y texto redactado antes de evaluar el patrón (evitando sondeo de secretos). `--max-scanned-bytes` y `--timeout-ms` detienen el escaneo entre lotes y marcan `scan_limited` (con `bytes_scanned` y un aviso) sin confundirlo con el truncado por `max_results`. `--use-index` usa el índice local de la raíz (`.repocontext.index` y `.repocontext.search-index`, ignorados por el walker) y `--use-cross-session-index` usa la caché de usuario; ambos exponen `index_used` e `index_prefiltered` en el JSON. El índice invertido solo prefiltra consultas literales ASCII de al menos 3 caracteres (las regex, consultas cortas o no ASCII usan el escaneo exacto), se construye sobre contenido ya redactado y solo persiste trigramas hash y metadatos, nunca contenido ni secretos; los candidatos se releen, redactan y evalúan exactamente, conservando presupuestos y timeouts. Se invalida si cambian los archivos, tamaños, mtimes, `max_file_bytes`, patrones personalizados de redacción o el esquema, y caduca a los 7 días. `list` devuelve rutas o JSON con tamaño y lenguaje. `read-range` devuelve la porción solicitada, `total_lines` y `next_start_line` si quedó truncado (máximo 5 000 líneas por llamada). `diff` devuelve la lista de archivos modificados/agregados/eliminados/no rastreados y el parche unificado redactado.

`outline` extrae firmas con rangos de línea (`[Linicio-Lfin]`), campos de structs e interfaces y variantes de enums (en 16 lenguajes vía Tree-sitter) y acepta tanto un archivo como una carpeta; también relativiza la ruta cuando está dentro del repositorio.

### Lockfiles, ignorados y secretos

- `.gitignore`, `.ignore`, exclusiones Git globales y `.repocontextignore` se aplican por defecto.
- Los lockfiles (`Cargo.lock`, `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, etc.) se omiten por defecto en `pack`, `audit` y `search` para no consumir presupuesto de contexto; usa `--include-lockfiles` (o `include_lockfiles = true` en `repocontext.toml` / MCP) para incluirlos.
- `--include-ignored` permite omitir las reglas de ignorado Git en la CLI manual. Las exclusiones sensibles y los directorios internos siguen bloqueados.
- Los secretos se redactan por defecto. `--no-redact` solo existe en CLI y debe reservarse para flujos locales controlados.
- Los archivos `.env` reales se excluyen, pero las plantillas comprometidas `.env.example`, `.env.sample`, `.env.template` y `.env.dist` sí se incluyen por ser seguras y útiles como contexto.
- MCP siempre mantiene la redacción activada y no permite activar archivos ignorados. Además, limita el tamaño de cada respuesta `pack_repository` con `mcp --max-tokens` y, por defecto, el origen agregado a 8 MiB (`max_total_bytes`, máximo 32 MiB).

## 4. Servidor MCP (stdio)

El transporte predeterminado es `stdio`. No escribe logs en stdout; los diagnósticos van a stderr mediante `tracing`.

```bash
repocontext mcp --allow-root ./proyecto --max-tokens 20000
```

`--max-tokens` limita la salida de cada llamada `pack_repository` (predeterminado **20 000**, compatible con clientes MCP como Claude Code; máximo **500 000**). El agente no puede elevarlo por encima del límite configurado al iniciar el servidor.

Se pueden declarar varias raíces repitiendo `--allow-root` (se conserva el orden indicado). Si no se indica ninguna, se autoriza únicamente el directorio de trabajo actual. Las rutas locales fuera de esas raíces son rechazadas. Los repositorios remotos se procesan mediante `source` en las tools y se validan por separado.

### Tools disponibles

Todas las tools declaran anotaciones MCP de solo lectura (`readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`).

| Tool | Propósito |
|---|---|
| `list_roots` | Lista las raíces locales autorizadas (`--allow-root`) en orden y el tope `max_pack_tokens`. |
| `get_project_tree` | Devuelve árbol y estadísticas ligeras (soporta `changed_since` y `deterministic`), sin contenido. |
| `list_files` | Lista archivos descubiertos (límite predeterminado 500; soporta `changed_since`). |
| `search_repository` | Busca texto o regex en modo `content` (con `context_lines` y `offset`), `files_with_matches` o `count`; soporta `use_index`, `use_cross_session_index` y `semantic`. |
| `extract_symbols_outline` | Extrae símbolos con `[Linicio-Lfin]`, campos y variantes de un archivo o múltiples archivos (local o remoto). |
| `read_filtered_file` | Lee un archivo local o remoto autorizado con límites y redacción. |
| `read_file_range` | Lee un rango de líneas acotado (máx. 5 000) con paginación (`next_start_line`), local o remoto. |
| `read_files` | Lee múltiples archivos o rangos de líneas en una sola llamada (máx. 50 items). |
| `git_diff` | Devuelve estados de archivos Git y parches unificados acotados y redactados. |
| `audit_context_tokens` | Ranking por consumo estimado de tokens y lenguaje (soporta `mode`, `changed_since`, `deterministic`, `semantic`). |
| `pack_repository` | Empaqueta repositorio local/remoto (`xml`/`markdown`/`text`/`json`, `full`/`compressed`, presupuesto, `changed_since`, redacción, `semantic`). Reporta `estimated_tokens` y `rendered_tokens` sin duplicar el texto completo en `structuredContent`. |

### Resources

- `repocontext://roots`
- `repocontext://workspace-tree`
- `repocontext://workspace-summary`
- `repocontext://security`

### Prompts

- `architecture_overview`
- `refactor_plan`
- `security_review`

Los prompts instruyen al agente a distinguir hechos de hipótesis, citar rutas, no copiar secretos y evitar acciones destructivas sin autorización.

## 5. Integración con agentes

### Claude Code

Con el binario instalado y desde la raíz de tu proyecto:

```bash
claude mcp add --transport stdio repocontext -- repocontext mcp --allow-root .
claude mcp list
```

Para autorizar más de una raíz, repite `--allow-root` en el comando configurado.

### Claude Desktop

Añade el servidor en `claude_desktop_config.json` (Windows: `%APPDATA%\Claude\claude_desktop_config.json`; macOS: `~/Library/Application Support/Claude/claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "repocontext": {
      "command": "repocontext",
      "args": ["mcp", "--allow-root", "C:/ruta/al/proyecto", "--max-tokens", "50000"]
    }
  }
}
```

En Linux, coloca el archivo en la ruta de configuración de Claude Desktop correspondiente a tu instalación. Usa rutas absolutas para evitar depender del directorio de trabajo que el cliente MCP herede.

### OpenCode

Agrega la siguiente entrada en `opencode.json`/`opencode.jsonc` del proyecto. En Windows, usa una ruta absoluta escapando las barras invertidas.

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "servers": {
      "repocontext": {
        "type": "local",
        "command": ["repocontext", "mcp", "--allow-root", "."],
        "environment": {
          "REPOCONTEXT_ALLOWED_REMOTE_HOSTS": "git.empresa.example"
        }
      }
    }
  }
}
```

La variable de entorno es opcional; solo se necesita para permitir un Git privado o interno bloqueado por la política de destinos remotos.

### Antigravity CLI / IDE

Antigravity CLI usa `mcp_config.json` global (`~/.gemini/config/mcp_config.json`) o de workspace (`<workspace>/.agents/mcp_config.json`). Una forma directa de registrar el servidor local es:

```bash
agy mcp add repocontext repocontext -- --allow-root .
agy mcp list
```

También puede configurarse manualmente siguiendo la estructura `mcpServers` propia de Antigravity. La configuración global está disponible para otros proyectos; es preferible la configuración de workspace cuando solo debe acceder a un repositorio.

> Para todas las integraciones, `repocontext` debe estar instalado y localizable por el `PATH` del proceso que arranca el agente. Para depurar, ejecuta `repocontext mcp --allow-root .` directamente: stdout queda reservado al protocolo JSON-RPC.

## 6. Repositorios remotos y caché

Se aceptan:

- `https://host/owner/repo.git`
- `ssh://git@host/owner/repo.git`
- `git@host:owner/repo.git`

Se admite seleccionar una rama, tag o commit mediante `--ref` / `revision`. No se admiten `file://`, `git://`, `ext::` ni contraseñas embebidas.

El primer acceso crea un mirror Git en la caché de usuario (`dirs::cache_dir()/repocontext/git-mirrors`) y reutiliza esa copia durante un TTL configurable con `REPOCONTEXT_REMOTE_CACHE_TTL_SECS` (60 segundos por defecto; `0` fuerza refresco en cada llamada) para evitar múltiples `git remote update` seguidos durante una misma sesión de agente. La caché respeta una cuota de bytes con evicción LRU (`REPOCONTEXT_GIT_CACHE_MAX_BYTES`, 2 GiB por defecto; `0` desactiva) que se aplica al reutilizar un mirror o con `repocontext cache gc`. Cada operación usa un checkout temporal aislado que se elimina al terminar. El repositorio fuente no se modifica. Las actualizaciones de caché se serializan mediante bloqueo entre procesos. Si la actualización falla pero ya existe un mirror correcto, se puede utilizar la última copia almacenada; revisa el commit del reporte para confirmar exactamente qué se analizó. Los mirrors completos pueden ser grandes: usa límites de red y almacenamiento en entornos que procesen fuentes no confiables. `repocontext cache info`, `cache gc` y `cache clean` también inspeccionan, ajustan a la cuota LRU (`REPOCONTEXT_EMBEDDINGS_MAX_BYTES`, 256 MiB por defecto para vectores) y purgan las cachés de embeddings y los assets del modelo; los assets se contabilizan aparte de los vectores por repositorio.

### Hosts privados y protección contra SSRF

Por seguridad, los destinos locales, IP privadas/reservadas y nombres locales se bloquean por defecto. Autoriza un host privado explícitamente con:

```bash
# Linux/macOS
export REPOCONTEXT_ALLOWED_REMOTE_HOSTS="git.empresa.local,10.10.20.15"

# PowerShell
$env:REPOCONTEXT_ALLOWED_REMOTE_HOSTS = "git.empresa.local,10.10.20.15"
```

La coincidencia es exacta por host. No se almacenan secretos en la configuración del proyecto. Esta comprobación reduce el riesgo de SSRF, pero no reemplaza las políticas de salida de red, firewall ni controles DNS de tu entorno. Para HTTPS privado con Git Credential Manager, configura además `REPOCONTEXT_TRUST_GIT_CONFIG=1` solo cuando confíes en el Git config de esa máquina.

## 7. Configuración del proyecto

```bash
repocontext init .
```

Crea `repocontext.toml` sin sobrescribir un archivo existente:

```toml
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
```

Perfiles tokenizador documentados: `cl100k_base`, `o200k_base`, `o200k_harmony`, `p50k_base`, `r50k_base`. Para modelos o proveedores sin tokenizador compatible, el motor usa una estimación determinista (no un conteo exacto). Configura `model = "qwen3:14b"`, por ejemplo, para que el reporte identifique el perfil solicitado, aunque el algoritmo seguirá siendo estimado.

`.repocontextignore` acepta reglas con sintaxis tipo `.gitignore` (incluso negaciones `!`, coincidencias en subdirectorios, rutas ancladas `/ruta` y directorios `dir/`), hasta 64 KiB y 512 reglas, con comentarios iniciados por `#`.

`repocontext.toml` no puede activar `semantic` (se ignora de forma deliberada): si necesitas re-ranking semántico, pásalo como `--semantic` en CLI, `"semantic": true` en MCP o mediante los overrides de la API. Tampoco puede elevar los límites de recursos.

## 8. Diseño y calidad

```text
repocontext/
├── Cargo.toml
├── deny.toml
├── repocontext-core/       # Dominio puro: Git, walker, seguridad, AST, tokens y formato
├── repocontext-mcp/        # Adaptador rmcp: tools, resources y prompts
├── repocontext-cli/        # CLI única y arranque MCP
├── docs/
└── examples/
```

Las operaciones de filesystem/Git se aíslan en el core. MCP delega tareas de CPU/I/O a `spawn_blocking`; el walker usa `ignore` + paralelismo; el conteo/compresión no requiere servicios externos. El renderer XML escapa el contenido en vez de confiar en CDATA. La salida a archivo de la CLI se escribe mediante un temporal y persistencia atómica.

Consulta [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/SECURITY.md](docs/SECURITY.md) y [LIMITATIONS.md](LIMITATIONS.md).
