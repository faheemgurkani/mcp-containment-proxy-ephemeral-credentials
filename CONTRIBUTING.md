# Contributing

- Open an issue first (templates: bug, scenario proposal, proxy spec).
- Branch from `main` as `feat/…`, `fix/…`, `docs/…`, `test/…` or `chore/…`; open a pull
  request that links its issue (`Closes #n`).
- Before pushing: `make lint test`.
- A new attack scenario must state its success condition as a ladder level (R0–R5) and how
  the observer sees it, without trusting the proxy's logs.
- Do not commit secrets, model weights, or raw results that name an unfixed third-party
  project.
