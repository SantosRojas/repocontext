# Arquitectura

## Límites de crates

### `repocontext-core`

No depende de `clap` ni de `rmcp`. Contiene:

- Modelos de dominio y configuración (`PackConfig`, `PackReport`, `RepositoryMetadata`).
- Resolución de origen local/remoto y checkout temporal de Git.
- Descubrimiento concurrente con `ignore`, globset y `.repocontextignore`.
- Validación de rutas, exclusión de material sensible y escáner de secretos.
- Extracción de símbolos Tree-sitter y fallback determinista.
- Conteo BPE/estimación, selección por presupuesto y renderers XML/Markdown/texto.

### `repocontext-mcp`

Adaptador sobre el SDK oficial `rmcp`: publica tools, resources y prompts por `stdio`. No escribe contenido de diagnóstico en stdout. Las llamadas potencialmente largas se delegan a `tokio::task::spawn_blocking`.

### `repocontext-cli`

Binario único `repocontext`, con subcomandos `pack`, `tree`, `audit`, `outline`, `read`, `read-range`, `search`, `list`, `diff`, `init`, `cache` y `mcp`. Los logs van a stderr y `pack` reserva stdout para el contenido, permitiendo pipelines.

## Flujo de empaquetado

1. Validar la fuente y resolverla como directorio local o remoto Git.
2. Para un remoto: validar host, obtener/actualizar mirror bajo lock, crear checkout aislado y resolver la referencia solicitada.
3. Cargar configuración del repositorio. Sus límites solo pueden endurecer los límites entregados por el operador.
4. Descubrir candidatos respetando ignore rules, patrones y exclusiones seguras.
5. Reservar el presupuesto de bytes antes de leer; limitar cada lectura al tamaño observado en el recorrido.
6. Leer y procesar en paralelo: validar ruta, descartar binario/UTF-8 inválido, redactar secretos, comprimir si se solicitó y contar tokens.
7. Ordenar de forma determinista, seleccionar archivos según el presupuesto de tokens y construir el reporte.
8. Renderizar el documento y liberar el checkout temporal al salir de alcance.

## Decisiones

- `stdio` es el transporte MCP inicial porque encaja con agentes locales y evita exponer puertos. El proyecto no inicia un servidor HTTP.
- No se descargan gramáticas Tree-sitter en tiempo de ejecución. Esto evita conectividad implícita y hace reproducible la instalación.
- Se usa un tokenizer exacto para perfiles BPE conocidos de OpenAI; para otros modelos se prefiere una estimación explícitamente identificada antes que fingir exactitud.
- El orden de archivos del paquete es estable (orden lexicográfico) para favorecer diffs y cachés de prompt.
- Los repositorios no se consideran instrucciones confiables: el contenido es contexto no confiable para el agente.
