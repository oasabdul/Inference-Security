# GPU tests

There are no GPU tests in this repository. `inference-security` is a control
plane and does not require a GPU; tenant/GPU isolation is explicitly outside its
scope (see `docs/tenant-isolation.md`).

If GPU-backed integration tests are added later, mark them with
`@pytest.mark.gpu` and do not require them for basic contribution or CI.