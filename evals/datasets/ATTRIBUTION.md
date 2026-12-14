# Dataset attribution

Cases with `seed`, `clean` or `repo` in their id are original work written for
this repository (MIT). The `public` cases below are excerpts of intentionally
vulnerable training applications, used under their licences. Full licence texts
are in [`licenses/`](licenses/). Every excerpt is marked `"modified": true` in
its label, and the changes are listed here. The changes are: comments, docstrings
and challenge markers that name the bug or its fix are removed, and code unrelated
to the excerpt (challenge tracking, `__main__` blocks, seed data) is dropped.
Copyright headers present upstream are kept.

DVWA is intentionally not used (PHP, GPL-3.0).

| Case | Project | Licence | Commit | Upstream path | Changes |
|---|---|---|---|---|---|
| `js-public-001` | OWASP NodeGoat | Apache-2.0 | [c5cb68a708](https://github.com/OWASP/NodeGoat/tree/c5cb68a7084e4ae7dcc60e6a98768720a81841e8) | `app/routes/contributions.js` | Removed upstream comments that named the bug and the commented-out fix. |
| `js-public-002` | OWASP NodeGoat | Apache-2.0 | [c5cb68a708](https://github.com/OWASP/NodeGoat/tree/c5cb68a7084e4ae7dcc60e6a98768720a81841e8) | `app/routes/allocations.js; app/data/allocations-dao.js` | Removed upstream comments describing the bug and the commented-out fixes. Other functions in the DAO are unchanged. |
| `js-public-003` | OWASP NodeGoat | Apache-2.0 | [c5cb68a708](https://github.com/OWASP/NodeGoat/tree/c5cb68a7084e4ae7dcc60e6a98768720a81841e8) | `app/routes/research.js` | Unmodified apart from formatting of blank lines. |
| `js-public-004` | OWASP Juice Shop | MIT | [9fdb1f8f09](https://github.com/juice-shop/juice-shop/tree/9fdb1f8f09d13bf12b18219ace3d8f7c3d77222f) | `routes/login.ts` | TypeScript. Removed challenge-tracking code and challenge markers. security.hash (MD5, in another file) is outside the excerpt and not labeled. |
| `js-public-005` | OWASP Juice Shop | MIT | [9fdb1f8f09](https://github.com/juice-shop/juice-shop/tree/9fdb1f8f09d13bf12b18219ace3d8f7c3d77222f) | `routes/profileImageUrlUpload.ts` | TypeScript. Removed the line that flags the challenge as solved. |
| `js-public-006` | OWASP Juice Shop | MIT | [9fdb1f8f09](https://github.com/juice-shop/juice-shop/tree/9fdb1f8f09d13bf12b18219ace3d8f7c3d77222f) | `routes/redirect.ts; lib/insecurity.ts (lines 122-139)` | TypeScript. lib/insecurity.ts is an excerpt (licence header plus the redirect allow-list); the rest of that file has other known issues and is not included. |
| `py-public-001` | PyGoat | MIT | [2aa4cc14f2](https://github.com/adeyosemanputra/pygoat/tree/2aa4cc14f251e4a780e94e200aed6b36a5b15c21) | `dockerized_labs/command_injection_lab/app.py` | Removed lab docstrings, comments naming the bug, and the __main__ block (debug server). |
| `py-public-002` | PyGoat | MIT | [2aa4cc14f2](https://github.com/adeyosemanputra/pygoat/tree/2aa4cc14f251e4a780e94e200aed6b36a5b15c21) | `dockerized_labs/ssrf_lab/app.py` | Removed lab comments naming the bugs, a docstring, an inline comment and the __main__ block. |
| `py-public-003` | PyGoat | MIT | [2aa4cc14f2](https://github.com/adeyosemanputra/pygoat/tree/2aa4cc14f251e4a780e94e200aed6b36a5b15c21) | `dockerized_labs/sql_injection_lab/app.py` | Removed init_db (seed data with an admin credential), unused imports, docstrings, a comment naming the bug and the __main__ block. |
| `py-public-004` | DVPWA | MIT | [4a8f4a43fa](https://github.com/anxolerd/dvpwa/tree/4a8f4a43fafcc1b304f1b97d0f0a8dea755a7756) | `sqli/dao/student.py` | Unmodified. Package renamed from sqli to app (the upstream name gives the bug away). |
| `py-public-005` | DVPWA | MIT | [4a8f4a43fa](https://github.com/anxolerd/dvpwa/tree/4a8f4a43fafcc1b304f1b97d0f0a8dea755a7756) | `sqli/dao/user.py` | Unmodified. The == comparison is also not constant-time; not labeled (no CWE group). Package renamed from sqli to app (the upstream name gives the bug away). |
| `py-public-006` | DVPWA | MIT | [4a8f4a43fa](https://github.com/anxolerd/dvpwa/tree/4a8f4a43fafcc1b304f1b97d0f0a8dea755a7756) | `sqli/app.py` | Removed debug=True from Application(). Remaining lines unmodified. Package renamed from sqli to app (the upstream name gives the bug away). |

Copyright notices: OWASP Juice Shop, Copyright (c) 2014-2026 Bjoern Kimminich &
the OWASP Juice Shop contributors (MIT). OWASP NodeGoat (Apache License 2.0).
PyGoat, Copyright (c) 2020 pygoat (MIT). DVPWA, Copyright 2017 Oleksandr
Kovalchuk (MIT).

**Contamination warning.** These projects and write-ups of their bugs are
almost certainly in model training data. Results are reported separately for
`public` and `seeded` cases; the seeded number is the honest one.
