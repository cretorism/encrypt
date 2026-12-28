# Laravel Packaging Rules

Defines how `encrypt` CLI detects a Laravel project, excludes secrets and mutable user data, and declares persistent paths to mount on the client VPS.

- `detect-rules.json` — Required markers, forbidden secret globs, excluded directories, and default persistent mount paths.
