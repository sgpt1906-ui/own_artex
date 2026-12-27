# Upstream sync

Base: BaaRai/ARTEX 46ab87a8b4a18f3c8ff14fc6e3b78468cc313b62 (2026-12-26)

This repo has an unrelated git history from upstream, so syncs are tree-diff
based: apply `git diff <base> upstream/main` and hand-merge overlaps.
Overlaps hand-merged in the 2026-12-26 sync: `.github/workflows/ci.yml`
(our Python test lines kept), `Dockerfile` (digest pins kept; the former Hermes stage was later removed),
upstream base-image bumps taken), `.gitignore` / `.dockerignore` (our
secret/runtime ignores kept). `scripts/posture_check.py`, `start.sh` and
`skills/edr-bypass-re/SKILL.md` remain locally modified (upstream did not
touch them in this range).

**Do not sync from codeload tarballs:** upstream marks `.github/**` and
root dotfiles `export-ignore`, so tarballs silently omit them and fake
"deletions". Use git trees as ground truth (`git fetch --filter=blob:none
upstream <base> <tip>`, compare `git ls-tree -r` blob ids), and take file
contents from a tarball only for paths present in it.

See docs/CODEBASE_GUIDE.md section 10 and its appendix for the sync log.
