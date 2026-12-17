# Offline image builder

[Installer inputs](../../docs/architecture/ISO_CREATION.md) · [Build checklist](../../docs/architecture/ISO_REBUILD_QUICKSTART.md) · [Tested media](../../docs/patch-notes/README.md)

GREYWARD boots into Anaconda. Use a matching Fedora Everything netinstall image with a verified digest. Live desktop images may defer account creation to a setup agent that GREYWARD does not ship.

## Source entry points

| Step | Code | What to check |
| --- | --- | --- |
| Read build inputs | [baseline.py](baseline.py) · [build-components.py](build-components.py) | Target Fedora version, verified desktop inputs, output directory and package receipts |
| Stage the installed system | [build.sh](build.sh) · [validate-production-stage.sh](validate-production-stage.sh) | Desktop manifest, session, enrollment, application RPMs and Security Center build manifest |
| Resolve offline packages | [build-offline.py](build-offline.py) | Repository contents and dependency closure |
| Assemble media | [build-iso.sh](build-iso.sh) | Required arguments in the usage block, upstream digest, matching source roots and signing keys |
| Install | [Keyboard chooser](installer_keyboard.py) · [Kickstart](installer.ks.tmpl) · [Installer checks](installer-contract.py) | Account creation, keyboard before encryption, payload checks and target provisioning |

Run builds in an isolated Fedora environment. Image assembly requires privileged tooling. Keep package compilation and tests under an unprivileged builder. Use fresh output locations and keep private inputs out of the public tree.

The [Fedora 44 build examples](https://github.com/MANTIS-devlab/GREYWARD/blob/3a0eec6bae6b3320f648391931adbdb29d5343e7/environment/image/README.md) describe earlier media. The [Fedora 45 receipt](../production/dms-fedora45-release.json) applies to Cicada.
