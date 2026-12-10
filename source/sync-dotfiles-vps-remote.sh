#!/usr/bin/env bash
set -Eeuo pipefail

# Kept as the installed VPS entrypoint for existing launchers. The Mac
# coordinator installs sync-dotfiles-resolved alongside it and supplies the
# guarded resolved-payload arguments.
exec "$HOME/.local/bin/sync-dotfiles-resolved" "$@"
