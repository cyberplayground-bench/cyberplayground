"""Oracle shared core.

Host-agnostic pieces shared by every host form (http, library, ...):

  placeholders  the @@NONCE/CANARY/CAP@@ grammar the oracle controls
  findings      findings v2 document validation (envelope + three-part wall +
                cross-cutting recipe rules)

The per-host runners (http: run_recipe; library: run_variants) build on these.
Stdlib only; everything runs under `python3 -I`.
"""
