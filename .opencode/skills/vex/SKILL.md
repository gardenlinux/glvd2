---
name: vex
description: A vex file describes how one or many software vulnerabilities are affecting one piece of software, most likely an operating system/image flavor and more precisely a specific debian package. In the file examples/vex/vex-example.jsonc you can find, according to the CycloneDX standard, the desired structure of a vulnerability in this format.
---

## output format
- The vex file format is json without comments according to CycloneDX 1.6 json schema.
- A vex file contains all vulernerabilities for a image flavor.
- A software component is identified by it's purl, which can be found in the image flavor's matching SBOM.

## additional optional data
- each vulnerability can have optional additional properties
  - `github-issue-url`: a link to the CVE issue created by the triage bot
  - `glvd2-backlink`: link to glvd2 website showing information on this CVE
