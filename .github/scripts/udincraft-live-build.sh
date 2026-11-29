#!/usr/bin/env bash
# Fork-only (miqbalf): PDFCRAFT_LIVE_BUILD for udincraft-release.yml. Not for upstream.
#
# The live build id is baked into PdfCraft at compile time (room schema pdfcraft/1_<id>). It must
# equal the web PdfCraft's, or the relay refuses the desktop app. The workflow's `live_build`
# input carries it; empty (the default until the web build id exists) bakes none in, and the
# variable is then not set at all, so the build sees no id rather than an empty one.
#
#   udincraft-live-build.sh check             checks $LIVE_BUILD_INPUT (1-40 ASCII letters and
#                                             digits) and exports PDFCRAFT_LIVE_BUILD when it is set
#   udincraft-live-build.sh binaries FILE...  with an id: every FILE with the live schema carries
#                                             it, and at least one has the schema
set -euo pipefail

schema="pdfcraft/1_"

case "${1:-}" in
  check)
    id="${LIVE_BUILD_INPUT:-}"
    if [ -z "$id" ]; then
      echo "no live build id: PDFCRAFT_LIVE_BUILD is not set"
      exit 0
    fi
    if ! [[ "$id" =~ ^[A-Za-z0-9]{1,40}$ ]]; then
      echo "::error::live_build (PDFCRAFT_LIVE_BUILD) must be 1-40 ASCII letters and digits"
      exit 1
    fi
    echo "PDFCRAFT_LIVE_BUILD=$id" >>"${GITHUB_ENV:?GITHUB_ENV is not set}"
    echo "PDFCRAFT_LIVE_BUILD=$id"
    ;;
  binaries)
    shift
    id="${PDFCRAFT_LIVE_BUILD:-}"
    seen=0
    for f in "$@"; do
      [ -f "$f" ] || continue
      if ! grep -a -q "$schema" "$f"; then
        echo "no live schema in $f"
        continue
      fi
      seen=1
      if [ -z "$id" ]; then
        echo "::warning::$f has the $schema live schema, but no live_build was given: it joins only rooms of its fallback id"
      elif grep -a -q "$id" "$f"; then
        echo "ok: $f has $schema and $id"
      else
        echo "::error::$f has $schema but not $id"
        exit 1
      fi
    done
    if [ -n "$id" ] && [ "$seen" = 0 ]; then
      echo "::error::live_build is $id, but no binary carries the $schema live schema"
      exit 1
    fi
    ;;
  *)
    echo "usage: $0 check | binaries FILE..." >&2
    exit 2
    ;;
esac
