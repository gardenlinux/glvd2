# GLVD2

A software written go to download CVEs and extrapolate information from these. They are matched against software catalogs in SBOMs (CycloneDX 1.6) from upstream image flavors. Both help to evaluate if a certain debian or gardenlinux package is affected of a public available CVE.

The repository contains the service tool GLVD2 and the Github Triage bot.

# Software tools

- Software tools are managed by mise over mise.toml. Missing tools can be installed using `mise install`. New tools can be added by 'mise use tool@version`.
- GLVD2 can be build by using the makefile target `build`.
- The resulting binary can be found in `bin/glvd2`. A help option is available through `--help`.

# Repository structure
- Sourcecode for GVLD2 can be found within `cmd/glvd2`.
- Sourcecode for Github Triage bot can be found at `cmd/triagebot`.
- Both may share `internal/`.
- Configuration is located at `config/`.
- Documentation (partial as it is compiled) can be found at `docs/`.

# Software structure
- `cmd/` contains command related code
- `internal/` contains the business logic.
