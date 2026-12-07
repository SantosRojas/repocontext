#!/usr/bin/env sh
set -eu

# Local repository, structure only
repocontext tree .

# Full context to XML
repocontext pack . --format xml --output context.xml

# Remote Git repo with a pinned revision
repocontext pack https://github.com/owner/repository.git \
  --ref main --mode compressed --format md --output remote-context.md

# MCP stdio server, bounded to the active workspace
exec repocontext mcp --allow-root .
