#!/bin/sh
set -eu
: "${UPSTREAM_BASE:?UPSTREAM_BASE is required}"

# derive host[:port] and scheme for the workerd external service
UPSTREAM_ADDR=$(printf '%s' "$UPSTREAM_BASE" | sed -e 's|^[^/]*//||' -e 's|/.*$||')
SCHEME=$(printf '%s' "$UPSTREAM_BASE" | sed -e 's|^\([a-z]*\)://.*|\1|')
if [ "$SCHEME" = "https" ]; then
  UPSTREAM_PROTO=https
  UPSTREAM_TLS="tlsOptions = (trustBrowserCas = true)"
else
  UPSTREAM_PROTO=http
  UPSTREAM_TLS=""
fi

export UPSTREAM_ADDR UPSTREAM_PROTO UPSTREAM_TLS
export PORT="${PORT:-8080}"
export DEBUG_ECHO="${DEBUG_ECHO:-}"
export REDACT_KEY="${REDACT_KEY:-}"
export SESSION_HEADER="${SESSION_HEADER:-x-opencode-session}"
export GATEWAY_DEFAULT_SESSION="${GATEWAY_DEFAULT_SESSION:-gateway-default-v1}"

# render next to the modules: capnp `embed` paths are relative to the config file
envsubst < /app/shell/gw.capnp.tmpl > /app/shell/gw.capnp
exec workerd serve /app/shell/gw.capnp
