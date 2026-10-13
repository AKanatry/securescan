### SecureScan

| Rule | Name | TP | FP | FN | Precision | Recall | F1 |
|---|---|--:|--:|--:|--:|--:|--:|
| SS001 | sql-injection | 4 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| SS002 | command-injection | 14 | 0 | 1 | 1.00 | 0.93 | 0.97 |
| SS004 | path-traversal | 7 | 6 | 0 | 0.54 | 1.00 | 0.70 |
| SS005 | ssrf | 3 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| SS006 | xss | 8 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| SS007 | ssti | 2 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| SS008 | unsafe-deserialization | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| SS009 | open-redirect | 2 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| SS010 | xxe | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| SS020 | weak-hash | 2 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| SS021 | weak-cipher | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| SS022 | insecure-random | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| SS023 | tls-verification-disabled | 2 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| SS024 | debug-enabled | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| SS025 | unsafe-yaml-load | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| SS026 | shell-true | 0 | 6 | 0 | 0.00 | 1.00 | 0.00 |
| SS027 | sql-string-building | 0 | 1 | 0 | 0.00 | 1.00 | 0.00 |
| SS028 | insecure-temp-file | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| SS029 | jwt-verification-disabled | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| SS031 | archive-traversal | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| SS033 | bind-all-interfaces | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| SS034 | insecure-cookie | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| SS035 | csrf-disabled | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| SS040 | hardcoded-secret | 2 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| SS042 | provider-token | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| SS043 | jinja-autoescape-disabled | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| SS044 | template-unescaped-output | 0 | 1 | 0 | 0.00 | 1.00 | 0.00 |
| **all** | | **60** | **14** | **1** | **0.81** | **0.98** | **0.89** |
