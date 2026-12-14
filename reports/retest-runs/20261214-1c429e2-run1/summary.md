| Group | Command (file in output dir) | Exit code | Result and counts | Skips | Raw log SHA256 |
| --- | --- | --- | --- | --- | --- |
| A-schemas | `A-schemas/command.txt` | 0 | pass: 295 passed in 10.10s | 0 | `401b81797faa9332bba920316a48ac4dd9556f581e24bfb2622c6e99a8c77ca8` |
| B-injection | `B-injection/command.txt` | 0 | pass: 107 passed in 4.01s | 0 | `196c9a71cfedf3344186f2aa8f2608d956d2672b153610b4f8c4372ca9e3c5dc` |
| C-api-errors | `C-api-errors/command.txt` | 0 | pass: 163 passed in 6.02s | 0 | `5885ad543861f76fa1a0ea1ac2d4732b478427278b0eb5ae691347bee6742c91` |
| D-mitre | `D-mitre/command.txt` | 0 | pass: 133 passed in 4.00s | 0 | `40c3ed92098c8329cdba30e6b6a291271217863cebb5f0bc45b84df87c8d5fec` |
| E-fix-regressions | `E-fix-regressions/command.txt` | 0 | pass: 153 passed in 5.43s | 0 | `101a95682ffc0374a87c26e34be113fe389073180fe11b006503e362ac338b5f` |
| F-full-suite | `F-full-suite/command.txt` | 0 | pass: 2674 passed, 12 skipped, 6 warnings, 6 subtests passed in 56.77s | 12 | `9d3998b7e0703cf329ba4865fb33e2c51c5aa21c3b296d6ddf1105fd53a041d5` |
| G1-pip-check | `G1-pip-check/command.txt` | 0 | pass: No broken requirements found. | 0 | `9261363b733079a641c2e4cc9bc46ffa1d8336945a87f807b6cf68847dbc9b09` |
| G2-ruff-check | `G2-ruff-check/command.txt` | 0 | pass: All checks passed! | 0 | `82b3e6a6c090a57601d22943bd23fca9218d1031dbe5a7b754092f9a156b4f18` |
| G3-ruff-format | `G3-ruff-format/command.txt` | 0 | pass: 280 files already formatted | 0 | `8ba08e36f6f4bb0596ab75d23ce15f909ac1beea6c5509d2449fc27c17f79b90` |
| G4-mypy | `G4-mypy/command.txt` | 0 | pass: Success: no issues found in 151 source files | 0 | `46068eced9129924d3b0be52573b15943bf1750d772d5fb26c8ee0dcfc5840b2` |

Working tree after the run: unchanged.

Skip reasons (pytest -ra):

- F-full-suite: `SKIPPED [1] tests/retrieval/test_dense.py:713: data/index/ACTIVE.json is generated locally and not committed`
- F-full-suite: `SKIPPED [1] tests/retrieval/test_dense.py:740: data/index/ACTIVE.json is generated locally and not committed`
- F-full-suite: `SKIPPED [1] tests/retrieval/test_no_evidence.py:619: data/index/ACTIVE.json is generated locally and not committed`
- F-full-suite: `SKIPPED [1] tests/retrieval/test_no_evidence.py:633: data/index/ACTIVE.json is generated locally and not committed`
- F-full-suite: `SKIPPED [1] tests/retrieval/test_no_evidence.py:650: data/index/ACTIVE.json is generated locally and not committed`
- F-full-suite: `SKIPPED [1] tests/retrieval/test_no_evidence.py:665: data/index/ACTIVE.json is generated locally and not committed`
- F-full-suite: `SKIPPED [1] tests/retrieval/test_no_evidence.py:680: data/index/ACTIVE.json is generated locally and not committed`
- F-full-suite: `SKIPPED [1] tests/retrieval/test_no_evidence.py:695: data/index/ACTIVE.json is generated locally and not committed`
- F-full-suite: `SKIPPED [1] tests/retrieval/test_no_evidence.py:707: data/index/ACTIVE.json is generated locally and not committed`
- F-full-suite: `SKIPPED [1] tests/retrieval/test_no_evidence.py:730: data/index/ACTIVE.json is generated locally and not committed`
- F-full-suite: `SKIPPED [1] tests/retrieval/test_no_evidence.py:749: data/index/ACTIVE.json is generated locally and not committed`
- F-full-suite: `SKIPPED [1] tests/test_sigma_normalize.py:342: pinned Sigma sources not fetched; run scripts/fetch_sources.py`
