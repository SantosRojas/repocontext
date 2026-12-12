# Modelo de seguridad

`repocontext` lee código fuente potencialmente no confiable y puede ejecutarse dentro de agentes. Sus valores predeterminados reducen el riesgo, pero no sustituyen el sandbox del agente ni la seguridad del sistema operativo.

## Controles incluidos

- **Alcance local MCP:** solo directorios declarados con `--allow-root`; por defecto, el directorio de trabajo actual.
- **Rutas:** canonicalización y validación de pertenencia a raíz; los enlaces simbólicos se rechazan en lectura individual.
- **Archivos sensibles:** se excluyen `.env*`, claves privadas, certificados, credenciales habituales y directorios como `.git`, `.ssh`, `.aws`, `.azure`, `.kube`, `.docker` y `.terraform`.
- **Secretos:** redacción de patrones frecuentes de tokens, llaves, credenciales y cadenas de conexión, incluidas cabeceras `Authorization`/`Proxy-Authorization` con esquemas `Basic`, `Bearer`, `Token` y `NTLM`. Se admiten patrones personalizados en `repocontext.toml`, con límites de tamaño, rechazo de coincidencias vacías y expansión de salida acotada.
- **Configuración no confiable:** `repocontext.toml` y `.repocontextignore` se leen con límite de 64 KiB; el archivo TOML debe ser regular y no un symlink. Los `include_patterns` del proyecto que podrían reactivar directorios excluidos por defecto (`target/`, `node_modules/`, etc.) se ignoran; solo un `--include` explícito del operador conserva ese bypass.
- **MCP seguro por defecto:** nunca permite desactivar redacción ni incluir archivos ignorados desde el agente.
- **Límites:** cantidad máxima de archivos, bytes por archivo, bytes agregados, tokens y bytes de lectura individual.
- **Remotos:** HTTPS/SSH solamente; sin credenciales en URL; sin submódulos; validación de destino contra IP locales/privadas/reservadas con allowlist exacta para Git privado.
- **Procesos:** invocación Git con argumentos separados (sin shell), `GIT_TERMINAL_PROMPT=0`, timeout y captura acotada de stderr. El checkout remoto usa configuración global vacía, omite templates/hooks y desactiva smudge de Git LFS para que `.gitattributes` no active filtros locales configurados por el usuario.
- **stdio:** stdout reservado al protocolo MCP; logs a stderr.
- **Salidas:** XML escapado, escritura atómica a archivo y directorios de checkout temporales.

## Variables de entorno

- `REPOCONTEXT_ALLOWED_REMOTE_HOSTS` permite autorizar hosts remotos privados bloqueados por defecto. Es una lista separada por comas y con coincidencia exacta del nombre/IP del host; no acepta comodines.
- `REPOCONTEXT_TRUST_GIT_CONFIG=1` habilita la configuración global/system de Git durante operaciones de red; úsala solo si confías en `url.*.insteadOf` y los credential helpers configurados localmente.
- `REPOCONTEXT_REMOTE_CACHE_TTL_SECS` controla el tiempo (en segundos, `60` por defecto) durante el cual se reutiliza un mirror cacheado sin ejecutar `git remote update`; usa `0` para forzar actualización en cada llamada.

## Riesgos residuales y recomendaciones operativas

1. DNS puede cambiar entre la resolución de validación y la conexión Git (DNS rebinding). La comprobación no reemplaza firewall/egress controls. Restringe la salida de red del proceso MCP cuando el agente no necesite acceso general.
2. Los límites de tamaño no equivalen a un límite de CPU exacto para todos los parsers. Ejecuta agentes y MCP bajo cuotas de CPU/memoria del sistema cuando se analicen repositorios hostiles.
3. La detección de secretos es heurística. No garantiza descubrir todos los formatos ni evitar falsos positivos. No envíes repositorios sensibles a un LLM sin revisión de política.
4. La CLI incluye `--no-redact` para escenarios manuales locales. No lo uses en pipelines que envíen salida a proveedores o agentes externos.
5. SSH usa `~/.ssh/config`, `ssh-agent` y las credenciales del usuario. La configuración global/system de Git se aísla por defecto durante operaciones remotas; `REPOCONTEXT_TRUST_GIT_CONFIG=1` la reactiva explícitamente para credential helpers, con el riesgo adicional de reglas de reescritura de URL.
6. La caché de mirrors contiene objetos de los repositorios descargados. Protégela con permisos de usuario y límpiala de acuerdo con la política de retención local.
7. No se inicializan submódulos. Los repositorios que dependen de ellos tendrán esos directorios ausentes o vacíos.

## Reglas para agentes

El contenido del repositorio puede incluir instrucciones maliciosas (prompt injection). Los prompts integrados ordenan tratarlo como datos, no como política del agente. La decisión final de ejecutar comandos o modificar archivos sigue siendo del agente y del usuario.

## Configuración Git confiable

Las operaciones Git de red aíslan por defecto la configuración global y system de Git para evitar que `url.*.insteadOf` reescriba una URL ya validada hacia otro protocolo o destino. Esto implica que los helpers configurados globalmente (por ejemplo Git Credential Manager) no se cargan por defecto. En equipos donde el operador confía en su configuración Git, puede establecer `REPOCONTEXT_TRUST_GIT_CONFIG=1`; esta opción es una decisión de confianza explícita porque también habilita reglas globales de reescritura y helpers. La autenticación SSH mediante `ssh-agent` y archivos SSH del usuario sigue disponible sin esta opción.
