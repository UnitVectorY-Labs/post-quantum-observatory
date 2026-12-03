---
layout: default
title: Migrations
nav_order: 5
---

# Migrations (`migrate`)

## Synopsis

```bash
post-quantum-observatory migrate up
post-quantum-observatory migrate status
```

## Description

Schema migrations are embedded in the binary under `internal/db/migrations/` and managed with `golang-migrate`.

Migrations are executed explicitly with `migrate up` rather than automatically during web server startup. The `serve-web`, `worker`, and `ingest-toplist` commands verify that the live database version matches `db.ExpectedVersion` and exit immediately if the schema is behind, ahead, or dirty.
