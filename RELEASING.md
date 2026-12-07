# Releasing CanaryScan

Releases are built by `.github/workflows/release.yml` when a tag `vX.Y.Z` is pushed (or the workflow is run manually on `main`).
The workflow always tests, builds, writes SHA256SUMS and a CycloneDX SBOM and creates the GitHub release. **PyPI upload is
off**: the `publish-pypi` job runs only when the repository variable `PUBLISH_TO_PYPI` is `true`, and uses Trusted
Publishing (OIDC), so no PyPI API token is stored anywhere. v0.1.0 was released without PyPI.

## One-time setup for PyPI (not done yet)
1. GitHub: repository exists at https://github.com/aixtechx/canaryscan (default branch `main`).
2. GitHub → Settings → Environments → create `pypi` (optionally require a reviewer).
3. PyPI: create the account (2FA), then Account → Publishing → "Add a new pending publisher":
   project `canaryscan`, owner `<github org>`, repository `<repo>`, workflow `release.yml`, environment `pypi`.
4. Set the repository variable `PUBLISH_TO_PYPI=true` (Settings → Secrets and variables → Actions → Variables).
   If the repository moves to an organization, update the Trusted Publisher entry and the URLs in `canaryscan/brand.py`,
   `canaryscan/catalog.py`, `pyproject.toml`, `action.yml`, README and `docs/`.

## Each release
1. Bump `version` in pyproject.toml and `canaryscan/__init__.py`; update CHANGELOG/README numbers.
2. `python -m unittest discover -s tests` and `python tests/benchmark.py reports` must pass.
3. `git tag v0.1.0 && git push origin v0.1.0`.
4. The workflow tests, builds sdist+wheel, writes SHA256SUMS and a CycloneDX SBOM, creates the GitHub release with all
   artifacts and, only if `PUBLISH_TO_PYPI` is `true`, attests build provenance and publishes to PyPI.
5. Verify: `pip download canaryscan==0.1.0 --no-deps` and compare against SHA256SUMS;
   `gh attestation verify canaryscan-0.1.0-py3-none-any.whl --repo <org>/<repo>`.
