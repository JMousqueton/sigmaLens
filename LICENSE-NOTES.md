# Licence notes

The SigmaLens code is released under the MIT License (see `LICENSE`). The third-party material below keeps its own licences.

## Third-party material

- **Sigma rules** (SigmaHQ) are licensed under the Detection Rule License (DRL) 1.1: https://github.com/SigmaHQ/Software-License. Attribution to the rule authors is required, and the report embeds each rule's YAML including its `author`. `tests/rules/` includes two SigmaHQ rules. The ruleset fetch downloads rules at runtime and records the source and commit.
- **Hayabusa rules** (Yamato Security, https://github.com/Yamato-Security/hayabusa-rules, `sigma/` folder) are under the Detection Rule License 1.1 as well, with the same attribution duty. They are downloaded at runtime and not stored in this repository. The only change made to them is removing tags that have no namespace (a lone `sysmon`), which pySigma rejects.
- **MITRE ATT&CK** data (`sigmalens/report/attack_snapshot.json`, built by `tools/build_attack.py`) is used under the ATT&CK terms of use: https://attack.mitre.org/resources/terms-of-use/. The report records the ATT&CK version.
- **EVTX sample** `tests/samples/sysmon_mshta_sharpshooter.evtx` (from sbousseaden/EVTX-ATTACK-SAMPLES) is not part of this repository, because that repository's licence has not been confirmed. The tests that use it need the file placed there by hand; it is git-ignored.
- **Python dependencies** are listed with versions in `requirements.txt` and in the CycloneDX SBOM (`cyclonedx-py requirements requirements.txt`). Copyleft components, all used unmodified as libraries: pySigma (LGPL-2.1-only), pySigma-backend-sqlite (LGPL-3.0-only) and py7zr (LGPL-2.1-or-later). Others include MIT (evtx, FastAPI, argon2-cffi, PyYAML), Apache-2.0 or BSD (cryptography), PSF (defusedxml) and Apache-2.0 with CNRI-Python (regex). Check the LGPL obligations (relinking, notices) for how you distribute, and review the rest before redistribution.
- No code from other detection tools is included. The design was informed by public documentation only.
- **Font Awesome Free 6.7.2** (icons CC BY 4.0, fonts SIL OFL 1.1, code MIT) is vendored in `sigmalens/web/vendor/fa/` (solid and regular only) and served from the app itself, because the CSP forbids third-party hosts. Licence text: `sigmalens/web/vendor/fa/LICENSE.txt`.
