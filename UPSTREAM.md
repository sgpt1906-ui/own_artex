# Upstream sync

Base: BaaRai/ARTEX 5f504c424da3886668c925a46ddc41609e8cc1d4 (2026-12-24)

This repo has an unrelated git history from upstream, so syncs are tree-diff
based: apply `git diff <base> upstream/main` and hand-merge overlaps
(so far only `.github/workflows/ci.yml` and `scripts/posture_check.py`).
See docs/CODEBASE_GUIDE.md section 10 and its appendix for the sync log.
