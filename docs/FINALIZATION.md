# Release finalization checklist

| Priority | Classification | Item | Release check |
| --- | --- | --- | --- |
| 1 | Functional correctness and evidence integrity | Recheck final-report evidence after rendering and before publication | Reject publication if the preserved bytes changed during rendering |
| 1 | Reliability | Align worker scratch space with report artifact limits | Keep limits bounded and exercise an injected storage failure |
| 1 | Validation gap | Confirm role, case, storage, custody and dependency boundaries | Run disposable PostgreSQL and browser suites, then review dependency audit results |
| 2 | Validation gap | Expand image and artifact ground truth | Record tested GPT, exFAT and Operation Silent Transfer fixture behavior |
| 2 | Reliability | Exercise cancellation, lease recovery, missing storage and invalid custody | Verify job and report states through their normal entry points |
| 2 | UI/UX improvement | Split workspace routes and improve authorized summaries | Compare production build sizes and check keyboard and narrow layouts |
| 2 | Validation gap | Rehearse fresh install, upgrade and investigation | Record actual Compose, Alembic and live export results |
| 3 | Documented limitation | Keep unsupported parsers and recovery modes explicit | Review the compatibility matrix and remaining validation gaps |
| 3 | Optional enhancement | Broader native fixtures and browser engine coverage | Track separately from the academic release scope |

## Release review

- [ ] Review changes and validation evidence.
- [ ] Resolve or explicitly assess outstanding security and correctness findings.
- [ ] Check tracked paths and build contexts for secrets, evidence, exports and generated data.
- [ ] Review backup, fresh install, upgrade and demonstration commands.
- [ ] Review release notes and version references.
- [ ] Create the commit, tag and release through the project’s manual review process.
