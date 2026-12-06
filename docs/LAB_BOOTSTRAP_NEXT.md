# Verified saved credential — next setup step

The trusted read-only credential workflow passed:
https://github.com/sgpt1906-ui/own_artex/actions/runs/47556693402

Confirmed: the saved ARTEX_LAB_PAT can access the expected public
sgpt1906-ui/Artex-Lab repository and read Actions workflows. Neither actual
workflow dispatch nor Actions-write permission has been tested yet.
The token value was not retrieved into this development environment.

PR #14 and the read-only-check PR #15 are merged. The lab repository is empty.

## One-time reviewed initialization

Download `artex-lab-bootstrap.zip`, unzip locally, and upload its extracted
`.github` and `scripts` folders plus README to the ROOT of Artex-Lab on main.
Do not upload the ZIP itself; GitHub does not extract uploaded ZIPs into source.
Do not add a PAT or any credentials to that repository's files.

Bundle contents:

- .github/workflows/lab-preflight.yml
- scripts/lab/preflight.py
- README.md

These are harmless capability probes only. The Actions-only PAT is not being
used for repository/workflow content editing. Once the files are present on main,
the next test is actual credential-isolated preflight dispatch and status
correlation. No unknown-file execution is enabled by this bootstrap.
