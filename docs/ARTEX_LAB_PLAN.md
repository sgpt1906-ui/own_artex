# ARTEX lab plan — superseded

**Status: this active-plan path is retired as of 2026-12-14.** The former autonomous Windows/Android analysis-lab plan is preserved, unchanged except for this notice, in [history/ARTEX_LAB_PLAN_2026-12-14.md](history/ARTEX_LAB_PLAN_2026-12-14.md). Do not treat that historical document as current deployment instructions.

The consolidated current architecture for integrating Hermes into ARTEX is [ARTEX_HERMES_INTEGRATION_PLAN.md](ARTEX_HERMES_INTEGRATION_PLAN.md). It records the accepted boundaries: Hermes in the ARTEX app container, supported gateway Webapp, private Tailscale Serve on HTTPS `8443` only, root-built tools confined to task workers, and selected state in encrypted Drive snapshots. It also lists the still-blocking worker-execution adapter, packaging, restore, and live-route validation gates.

The separate sample-analysis lab remains **partial and default-off**. For its dated implementation and readiness evidence, read [LAB_RUNTIME_PROGRESS.md](LAB_RUNTIME_PROGRESS.md), [LAB_RUNTIME_PROGRESS_FINAL.md](LAB_RUNTIME_PROGRESS_FINAL.md), [LAB_SETUP.md](LAB_SETUP.md), and [security/LAB_IMPLEMENTATION_STATUS.md](security/LAB_IMPLEMENTATION_STATUS.md). Those reports establish only the tests they describe; they do not establish Hermes integration or safe sample execution.

The historical plan's public-Funnel and lab-controller decisions are not Hermes routing requirements. Hermes must never be exposed through Funnel; its reserved route is Tailscale Serve HTTPS `8443`, with a separate no-Funnel verification.
