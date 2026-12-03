---
module: "root"
bump: "minor"
title: "Add `TimestampMs` to `GetExternalSignerTasksRequest`"
date: "2026-12-14"
---

Adds `GetExternalSignerTasksRequest.TimestampMs`, the time of the request in Unix milliseconds. `GetExternalSignerTasks` sets it to the current time when it is empty, so existing callers do not need a code change.

The API now requires this field and rejects a request whose timestamp is more than 5 minutes from the server's time, so a captured request cannot be replayed to claim tasks later.
