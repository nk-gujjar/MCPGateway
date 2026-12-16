# mcpgw Concurrent Load & Memory Benchmark

- **Generated:** `2026-12-16T10:55:14.879704+00:00`
- **Gateway Version:** `1.0.0`
- **Workload:** `MCP 2026-07-28 stateless HTTP + Bearer auth + enforce policy + evidence`

| Backend | Clients | Total Reqs | Throughput (RPS) | p50 (ms) | p95 (ms) | p99 (ms) | Peak Heap (MB) | RSS (MB) | Errors |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `sqlite` | 50 | 200 | 239.1 | 3.40 | 7.28 | 15.44 | 0.45 | 95.44 | 0 |
| `sqlite` | 100 | 400 | 211.6 | 3.49 | 8.56 | 16.63 | 0.57 | 95.44 | 0 |
| `sqlite` | 500 | 2000 | 287.2 | 3.04 | 5.13 | 9.15 | 1.84 | 95.44 | 0 |
| `ha-memory` | 50 | 200 | 162.5 | 317.15 | 359.85 | 380.62 | 3.55 | 95.44 | 0 |
| `ha-memory` | 100 | 400 | 171.8 | 576.33 | 703.46 | 727.07 | 7.93 | 101.66 | 0 |
| `ha-memory` | 500 | 2000 | 175.0 | 2827.26 | 3351.77 | 3711.85 | 36.38 | 148.08 | 0 |
