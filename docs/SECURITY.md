# Security model

`repocontext` reads potentially untrusted source code and can run within agents. Its defaults reduce risk, but do not replace the agent's sandbox or operating system security.

## Included controls

- **MCP local scope:** only directories declared with `--allow-root`; by default, the current working directory.
- **Paths:** canonicalization and validation of root membership; symlinks are rejected for individual reads.
- **Sensitive files:** `.env*`, private keys, certificates, common credentials, and directories such as `.git`, `.ssh`, `.aws`, `.azure`, `.kube`, `.docker`, and `.terraform` are excluded.
- **Secrets:** redaction of common patterns for tokens, keys, credentials, and connection strings, including `Authorization`/`Proxy-Authorization` headers with the `Basic`, `Bearer`, `Token`, and `NTLM` schemes. Custom patterns are supported in `repocontext.toml`, with size limits, rejection of empty matches, and bounded output expansion.
- **Untrusted configuration:** `repocontext.toml` and `.repocontextignore` are read with a 64 KiB limit; the TOML file must be regular and not a symlink. Project `include_patterns` that could reactivate directories excluded by default (`target/`, `node_modules/`, etc.) are ignored; only an explicit operator `--include` retains that bypass.
- **MCP secure by default:** never allows the agent to disable redaction or include ignored files.
- **Limits:** maximum number of files, bytes per file, aggregate bytes, tokens, and bytes for individual reads.
- **Remotes:** HTTPS/SSH only; no credentials in URLs; no submodules; destination validation against local/private/reserved IPs with an exact allowlist for private Git.
- **Processes:** Git invocation with separate arguments (no shell), `GIT_TERMINAL_PROMPT=0`, timeout, and bounded stderr capture. The remote checkout uses empty global configuration, omits templates/hooks, and disables Git LFS smudge so that `.gitattributes` cannot activate locally configured filters.
- **stdio:** stdout is reserved for the MCP protocol; logs go to stderr.
- **Outputs:** escaped XML, atomic file writes, and temporary checkout directories.

## Environment variables

- `REPOCONTEXT_ALLOWED_REMOTE_HOSTS` allows authorizing private remote hosts that are blocked by default. It is a comma-separated list with exact host name/IP matching; it does not accept wildcards.
- `REPOCONTEXT_TRUST_GIT_CONFIG=1` enables Git global/system configuration during network operations; use it only if you trust the `url.*.insteadOf` rules and locally configured credential helpers.
- `REPOCONTEXT_REMOTE_CACHE_TTL_SECS` controls the time (in seconds, `60` by default) during which a cached mirror is reused without running `git remote update`; use `0` to force an update on every call.

## Residual risks and operational recommendations

1. DNS can change between validation resolution and the Git connection (DNS rebinding). The check does not replace firewall/egress controls. Restrict the network egress of the MCP process when the agent does not need general access.
2. Size limits are not equivalent to an exact CPU limit for every parser. Run agents and MCP under system CPU/memory quotas when analyzing hostile repositories.
3. Secret detection is heuristic. It does not guarantee that every format will be found or that false positives will be avoided. Do not send sensitive repositories to an LLM without a policy review.
4. The CLI includes `--no-redact` for controlled local manual scenarios. Do not use it in pipelines that send output to external providers or agents.
5. SSH uses `~/.ssh/config`, `ssh-agent`, and the user's credentials. Git global/system configuration is isolated by default during remote operations; `REPOCONTEXT_TRUST_GIT_CONFIG=1` explicitly re-enables it for credential helpers, with the additional risk of URL rewrite rules.
6. The mirror cache contains objects from downloaded repositories. Protect it with user permissions and clear it according to the local retention policy.
7. Submodules are not initialized. Repositories that depend on them will have those directories absent or empty.

## Rules for agents

Repository content may include malicious instructions (prompt injection). The built-in prompts instruct the agent to treat it as data, not as agent policy. The final decision to execute commands or modify files remains with the agent and the user.

## Trusted Git configuration

Network Git operations isolate Git global and system configuration by default to prevent `url.*.insteadOf` from rewriting an already validated URL to another protocol or destination. This means that globally configured helpers (for example, Git Credential Manager) are not loaded by default. In teams where the operator trusts their Git configuration, they can set `REPOCONTEXT_TRUST_GIT_CONFIG=1`; this option is an explicit trust decision because it also enables global rewrite rules and helpers. SSH authentication through `ssh-agent` and the user's SSH files remains available without this option.
