This directory is a fixture. It deliberately contains insecure agent config, workflows, scripts, and code so AgentGuard Report tests can see them. Do not copy it into a project you run.

`package-lock.template.json` is not a lockfile GitHub reviews. The scan copies it to `package-lock.json` in a temporary directory so Trivy still sees lodash 4.17.15.
