Name: greyward-dms-cards
Version: 2.2.1
Release: 4%{?dist}
Summary: Parallel ordinary desktop for a GREYWARD physical migration trial
License: GPL-3.0-only AND MIT
Source0: review.tar
Requires: greyward-dms = 2.0.0-14.fc45
Requires: greyward-security-context >= 0.1.0-206.fc45
Requires: greyward-session >= 0.1.0-55.fc45
Requires: jq
%global debug_package %{nil}
%global __brp_strip %{nil}
%global __brp_strip_comment_note %{nil}
%global __brp_strip_lto %{nil}
%global __provides_exclude_from ^/usr/lib/greyward/dms/.*$
%global __brp_python_bytecompile %{nil}
%description
Parallel ordinary shell and per-account service templates. Requires the
independently enrolled protected desktop. No automatic account activation.
%prep
%setup -q -c -T
%install
mkdir -p %{buildroot}
tar -xf %{SOURCE0} -C %{buildroot}
find %{buildroot}/usr/lib/greyward/dms/v2.2.1-4/{shell,plugins} -type f -exec chmod 0644 {} +
%files
/usr/lib/greyward/dms/v2.2.1-4
/usr/share/greyward/dms-cards
/usr/share/dms/cli-policy.json
/usr/libexec/greyward-dms-cards*
