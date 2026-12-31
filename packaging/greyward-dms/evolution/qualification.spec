Name: greyward-dms-qualification
Version: 2.2.2
Release: 3%{?dist}
Summary: Inert GREYWARD 0.6.2 shell for offline qualification
License: GPL-3.0-only AND MIT
Source0: payload.tar
%global debug_package %{nil}
%global __brp_strip %{nil}
%global __brp_strip_comment_note %{nil}
%global __brp_strip_lto %{nil}
%global lab /usr/lib/greyward/qualification/dms/v2.2.2-1
%global __provides_exclude_from ^/usr/lib/greyward/qualification/.*$
%description
Test inputs only. No desktop selection, plugin registration, service or login hooks.
%prep
%setup -q -c -T
%install
mkdir -p %{buildroot}%{lab}
tar -xf %{SOURCE0} -C %{buildroot}%{lab}
find %{buildroot}%{lab}/shell %{buildroot}%{lab}/plugins -type f -exec chmod 0644 {} +
%files
%{lab}
