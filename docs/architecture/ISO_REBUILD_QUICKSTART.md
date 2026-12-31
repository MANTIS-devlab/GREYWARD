# ISO source checklist

1. Read `docs/architecture/ISO_CREATION.md` and current status.
2. Prepare your own disposable Fedora builder and verify available storage.
3. Build matched component RPMs from verified upstream inputs and source receipts.
4. Use the argument contract in `environment/image/build-iso.sh`. With a Fedora
   45 baseline, staging selects the protected DMS receipt automatically. Include the
   [pinned desktop package](../../environment/production/external-rpms-fedora45.txt) built with the
   [DMS 2.2.2 instructions](../../packaging/greyward-dms/evolution/).
5. Check the embedded payload and solve the offline transaction in a fresh root.
6. Verify keyboard selection, encrypted installation, first login, a delayed
   admission, a denied admission and a subsequent clean login.

## Required bundle

Use a verified matching Fedora Everything/netinst ISO, a reviewed portable
baseline, matched application and enrollment RPMs, and matching Security Center
and Context inputs. The Fedora 45 DMS receipt lives in
`environment/production/dms-fedora45-release.json`. Include the pinned wlroots
RPM, signed Office channel and packages, signed MailCraft repository with its
key digest, and the media codec packages with their signing key.
Private factory credentials and machine-specific settings are excluded.
