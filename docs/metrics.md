# filehost2 metrics -> Zabbix

## app side

`METRICS_ADDR` (e.g. `127.0.0.1:9090`, default unset = disabled) starts an
internal Prometheus-format listener at `/metrics`. It has **no
authentication** — bind it to localhost or an internal interface only. In a
podman deployment, publish it on loopback only:

```
-p 127.0.0.1:9090:9090
```

`METRICS_GAUGE_REFRESH_SECONDS` (default 60) controls how often the
DB-derived gauges are refreshed. A failed refresh sets `filehost_db_up` to 0
and grows `filehost_gauges_age_seconds`.

## zabbix side

Import `zabbix/template_filehost2.yaml` (Zabbix 7.0), link the template
`filehost2 by HTTP` to a host, and set the macro
`{$FILEHOST2.METRICS.URL}` (default `http://127.0.0.1:9090/metrics`).

Triggers included:

| trigger | severity |
|---|---|
| no scrape data for 3 minutes | High |
| `filehost_db_up` = 0 | High |
| gauges stale > 300s | Warning |
| 429 responses in the last 10m | Warning |
| clamd scan errors in the last 10m | Warning |
| 403 responses in the last 10m | Warning |

The reject-reason and status-class items are enumerated explicitly (no LLD);
adding a new label value in the Rust code means adding a matching item here.
