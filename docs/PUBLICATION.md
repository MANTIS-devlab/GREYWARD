# Publishing GREYWARD

The export reads working copies of Git-tracked files. Stage new source files and templates before review. Untracked files, private VM inputs and local scratch notes stay out of public snapshots. Review the diff before publishing.

[Current tracks](STATUS.md) · [Release history](patch-notes/README.md) · [Source validation](../.github/workflows/source-validation.yml)

## Source

1. Review the diff against the public branch. Preserve buildable sources, license files and generic checks. Keep credentials, host automation, private logs and machine-specific settings outside the export.
2. Check the [publication policy](../tools/publication-policy.json). Run `python3 -m unittest tests.test_public_export` and `python3 tools/public-export.py --source . --check-public` in the public checkout. Run the [repository checks](contributing/TESTING.md) and scan the candidate for secrets.
3. Review the rendered documentation and gallery. Confirm that each current guide has one owner and that the [source guide](REPOSITORY_MAP.md) points to the right files.

## Installer

Publish the tested ISO, matching source, checksums and manifest together. Record the SHA-256, installation results and unresolved limits in the versioned release notes. Verify the public mirror against the tested bytes before changing the default download, badges or release status.

A candidate can appear on `main` before its installer becomes available. The [download directory](https://sourceforge.net/projects/greyward/files/) lists published artifacts.
