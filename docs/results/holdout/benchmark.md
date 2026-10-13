### SecureScan

| Rule | Name | TP | FP | FN | Precision | Recall | F1 |
|---|---|--:|--:|--:|--:|--:|--:|
| SS001 | sql-injection | 2 | 0 | 2 | 1.00 | 0.50 | 0.67 |
| SS002 | command-injection | 16 | 0 | 2 | 1.00 | 0.89 | 0.94 |
| SS004 | path-traversal | 7 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| SS005 | ssrf | 3 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| SS006 | xss | 9 | 0 | 0 | 1.00 | 1.00 | 1.00 |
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
| SS028 | insecure-temp-file | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| SS029 | jwt-verification-disabled | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| SS031 | archive-traversal | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| SS033 | bind-all-interfaces | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| SS034 | insecure-cookie | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| SS035 | csrf-disabled | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| SS040 | hardcoded-secret | 2 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| SS042 | provider-token | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| SS043 | jinja-autoescape-disabled | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| **all** | | **61** | **0** | **4** | **1.00** | **0.94** | **0.97** |

### Bandit (matched by CWE)

| Rule | Name | TP | FP | FN | Precision | Recall | F1 |
|---|---|--:|--:|--:|--:|--:|--:|
| SS001 | sql-injection | 4 | 1 | 0 | 0.80 | 1.00 | 0.89 |
| SS002 | command-injection | 17 | 14 | 1 | 0.55 | 0.94 | 0.69 |
| SS003 | code-injection | 0 | 2 | 0 | 0.00 | 1.00 | 0.00 |
| SS004 | path-traversal | 0 | 0 | 7 | 1.00 | 0.00 | 0.00 |
| SS005 | ssrf | 0 | 0 | 3 | 1.00 | 0.00 | 0.00 |
| SS006 | xss | 1 | 0 | 8 | 1.00 | 0.11 | 0.20 |
| SS007 | ssti | 0 | 0 | 2 | 1.00 | 0.00 | 0.00 |
| SS008 | unsafe-deserialization | 1 | 1 | 0 | 0.50 | 1.00 | 0.67 |
| SS009 | open-redirect | 0 | 0 | 2 | 1.00 | 0.00 | 0.00 |
| SS010 | xxe | 0 | 0 | 1 | 1.00 | 0.00 | 0.00 |
| SS020 | weak-hash | 2 | 1 | 0 | 0.67 | 1.00 | 0.80 |
| SS021 | weak-cipher | 0 | 0 | 1 | 1.00 | 0.00 | 0.00 |
| SS022 | insecure-random | 1 | 1 | 0 | 0.50 | 1.00 | 0.67 |
| SS023 | tls-verification-disabled | 1 | 0 | 1 | 1.00 | 0.50 | 0.67 |
| SS024 | debug-enabled | 0 | 0 | 1 | 1.00 | 0.00 | 0.00 |
| SS025 | unsafe-yaml-load | 0 | 0 | 1 | 1.00 | 0.00 | 0.00 |
| SS028 | insecure-temp-file | 1 | 1 | 0 | 0.50 | 1.00 | 0.67 |
| SS029 | jwt-verification-disabled | 0 | 0 | 1 | 1.00 | 0.00 | 0.00 |
| SS031 | archive-traversal | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| SS033 | bind-all-interfaces | 0 | 0 | 1 | 1.00 | 0.00 | 0.00 |
| SS034 | insecure-cookie | 0 | 0 | 1 | 1.00 | 0.00 | 0.00 |
| SS035 | csrf-disabled | 0 | 0 | 1 | 1.00 | 0.00 | 0.00 |
| SS040 | hardcoded-secret | 1 | 1 | 1 | 0.50 | 0.50 | 0.50 |
| SS042 | provider-token | 0 | 0 | 1 | 1.00 | 0.00 | 0.00 |
| SS043 | jinja-autoescape-disabled | 0 | 0 | 1 | 1.00 | 0.00 | 0.00 |
| **all** | | **30** | **22** | **35** | **0.58** | **0.46** | **0.51** |
