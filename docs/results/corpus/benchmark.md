### SecureScan

| Rule | Name | TP | FP | FN | Precision | Recall | F1 |
|---|---|--:|--:|--:|--:|--:|--:|
| SS001 | sql-injection | 19 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| SS002 | command-injection | 11 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| SS003 | code-injection | 5 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| SS004 | path-traversal | 11 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| SS005 | ssrf | 8 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| SS006 | xss | 7 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| SS007 | ssti | 4 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| SS008 | unsafe-deserialization | 5 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| SS009 | open-redirect | 3 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| SS010 | xxe | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| SS011 | redos | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| SS020 | weak-hash | 3 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| SS021 | weak-cipher | 2 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| SS022 | insecure-random | 3 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| SS023 | tls-verification-disabled | 4 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| SS024 | debug-enabled | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| SS025 | unsafe-yaml-load | 2 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| SS028 | insecure-temp-file | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| SS029 | jwt-verification-disabled | 2 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| SS030 | weak-tls-version | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| SS031 | archive-traversal | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| SS032 | permissive-file-mode | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| SS033 | bind-all-interfaces | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| SS034 | insecure-cookie | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| SS040 | hardcoded-secret | 8 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| SS041 | private-key | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| SS042 | provider-token | 4 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| SS043 | jinja-autoescape-disabled | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| **all** | | **112** | **0** | **0** | **1.00** | **1.00** | **1.00** |

### Bandit (matched by CWE)

| Rule | Name | TP | FP | FN | Precision | Recall | F1 |
|---|---|--:|--:|--:|--:|--:|--:|
| SS001 | sql-injection | 17 | 10 | 2 | 0.63 | 0.90 | 0.74 |
| SS002 | command-injection | 11 | 19 | 0 | 0.37 | 1.00 | 0.54 |
| SS003 | code-injection | 0 | 2 | 5 | 0.00 | 0.00 | 0.00 |
| SS004 | path-traversal | 0 | 2 | 11 | 0.00 | 0.00 | 0.00 |
| SS005 | ssrf | 0 | 0 | 8 | 1.00 | 0.00 | 0.00 |
| SS006 | xss | 1 | 0 | 6 | 1.00 | 0.14 | 0.25 |
| SS007 | ssti | 0 | 0 | 4 | 1.00 | 0.00 | 0.00 |
| SS008 | unsafe-deserialization | 3 | 2 | 2 | 0.60 | 0.60 | 0.60 |
| SS009 | open-redirect | 0 | 0 | 3 | 1.00 | 0.00 | 0.00 |
| SS010 | xxe | 0 | 0 | 1 | 1.00 | 0.00 | 0.00 |
| SS011 | redos | 0 | 0 | 1 | 1.00 | 0.00 | 0.00 |
| SS020 | weak-hash | 3 | 1 | 0 | 0.75 | 1.00 | 0.86 |
| SS021 | weak-cipher | 1 | 0 | 1 | 1.00 | 0.50 | 0.67 |
| SS022 | insecure-random | 3 | 1 | 0 | 0.75 | 1.00 | 0.86 |
| SS023 | tls-verification-disabled | 2 | 0 | 2 | 1.00 | 0.50 | 0.67 |
| SS024 | debug-enabled | 0 | 0 | 1 | 1.00 | 0.00 | 0.00 |
| SS025 | unsafe-yaml-load | 0 | 0 | 2 | 1.00 | 0.00 | 0.00 |
| SS028 | insecure-temp-file | 1 | 5 | 0 | 0.17 | 1.00 | 0.29 |
| SS029 | jwt-verification-disabled | 0 | 0 | 2 | 1.00 | 0.00 | 0.00 |
| SS030 | weak-tls-version | 0 | 0 | 1 | 1.00 | 0.00 | 0.00 |
| SS031 | archive-traversal | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| SS032 | permissive-file-mode | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| SS033 | bind-all-interfaces | 0 | 0 | 1 | 1.00 | 0.00 | 0.00 |
| SS034 | insecure-cookie | 0 | 0 | 1 | 1.00 | 0.00 | 0.00 |
| SS040 | hardcoded-secret | 6 | 7 | 2 | 0.46 | 0.75 | 0.57 |
| SS041 | private-key | 0 | 0 | 1 | 1.00 | 0.00 | 0.00 |
| SS042 | provider-token | 2 | 0 | 2 | 1.00 | 0.50 | 0.67 |
| SS043 | jinja-autoescape-disabled | 0 | 0 | 1 | 1.00 | 0.00 | 0.00 |
| **all** | | **52** | **49** | **60** | **0.52** | **0.46** | **0.49** |
