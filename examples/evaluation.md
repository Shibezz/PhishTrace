# PhishTrace evaluation

Historical labels come from published decisions and documented control domains. Historical scoring uses names only, with feeds, advisory matching and current infrastructure excluded. The separate synthetic scenarios exercise enrichment and cannot estimate production accuracy.

Offline demo investigation runtime: 3.234 ms on this machine.

## Historical · name-only

16 cases, 8 positives, 242.114 ms.

| Threshold | TP | FP | TN | FN | Precision | Recall | F1 | FPR |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 20 | 4 | 2 | 6 | 4 | 0.667 | 0.500 | 0.571 | 0.250 |
| 25 | 4 | 2 | 6 | 4 | 0.667 | 0.500 | 0.571 | 0.250 |
| 35 | 0 | 0 | 8 | 8 | — | 0.000 | 0.000 | 0.000 |
| 55 | 0 | 0 | 8 | 8 | — | 0.000 | 0.000 | 0.000 |
| 70 | 0 | 0 | 8 | 8 | — | 0.000 | 0.000 | 0.000 |

Coverage (available positive or negative responses included in this experiment): DNS 0/16, RDAP 0/16, certificates 0/16, URLhaus 0/16, ThreatFox 0/16, public advisories 0/16.

## Synthetic · heuristics

4 cases, 2 positives, 0.992 ms.

| Threshold | TP | FP | TN | FN | Precision | Recall | F1 | FPR |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 20 | 2 | 0 | 2 | 0 | 1.000 | 1.000 | 1.000 | 0.000 |
| 25 | 2 | 0 | 2 | 0 | 1.000 | 1.000 | 1.000 | 0.000 |
| 35 | 2 | 0 | 2 | 0 | 1.000 | 1.000 | 1.000 | 0.000 |
| 55 | 1 | 0 | 2 | 1 | 1.000 | 0.500 | 0.667 | 0.000 |
| 70 | 0 | 0 | 2 | 2 | — | 0.000 | 0.000 | 0.000 |

Coverage (available positive or negative responses included in this experiment): DNS 4/4, RDAP 3/4, certificates 0/4, URLhaus 0/4, ThreatFox 0/4, public advisories 0/4.

## Synthetic · feed-assisted

4 cases, 2 positives, 0.740 ms.

| Threshold | TP | FP | TN | FN | Precision | Recall | F1 | FPR |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 20 | 2 | 0 | 2 | 0 | 1.000 | 1.000 | 1.000 | 0.000 |
| 25 | 2 | 0 | 2 | 0 | 1.000 | 1.000 | 1.000 | 0.000 |
| 35 | 2 | 0 | 2 | 0 | 1.000 | 1.000 | 1.000 | 0.000 |
| 55 | 1 | 0 | 2 | 1 | 1.000 | 0.500 | 0.667 | 0.000 |
| 70 | 1 | 0 | 2 | 1 | 1.000 | 0.500 | 0.667 | 0.000 |

Coverage (available positive or negative responses included in this experiment): DNS 4/4, RDAP 3/4, certificates 0/4, URLhaus 4/4, ThreatFox 4/4, public advisories 0/4.

## Synthetic · full evidence

4 cases, 2 positives, 3.234 ms.

| Threshold | TP | FP | TN | FN | Precision | Recall | F1 | FPR |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 20 | 2 | 0 | 2 | 0 | 1.000 | 1.000 | 1.000 | 0.000 |
| 25 | 2 | 0 | 2 | 0 | 1.000 | 1.000 | 1.000 | 0.000 |
| 35 | 2 | 0 | 2 | 0 | 1.000 | 1.000 | 1.000 | 0.000 |
| 55 | 2 | 0 | 2 | 0 | 1.000 | 1.000 | 1.000 | 0.000 |
| 70 | 2 | 0 | 2 | 0 | 1.000 | 1.000 | 1.000 | 0.000 |

Coverage (available positive or negative responses included in this experiment): DNS 4/4, RDAP 3/4, certificates 4/4, URLhaus 4/4, ThreatFox 4/4, public advisories 4/4.

