Name:           greyward-branding
Version:        0.1.0
Release:        35%{?dist}
Summary:        GREYWARD-owned shell, Anaconda, wallpaper, and Plymouth branding assets
License:        GPL-3.0-only AND LicenseRef-GREYWARD-Branding
BuildArch:      noarch
BuildRequires:  librsvg2-tools
BuildRequires:  python3
BuildRequires:  plymouth-plugin-script
Requires:       plymouth-plugin-script
Requires:       plymouth-plugin-label
Requires:       python3
Requires:       dracut
Source0:        greyward.plymouth
Source1:        greyward.script
Source2:        greyward-symbol-256.png
Source3:        greyward-update-status.service
Source4:        greyward-anaconda.css
Source5:        greyward-anaconda.conf
Source6:        greyward-symbol.svg
Source7:        greyward-cockpit-branding.css
Source8:        GREYWARD-Branding-NOTICE
Source9:        greyward-software.svg
Source10:       greyward-image-viewer.svg
Source11:       greyward-settings.svg
Source12:       org.gnome.Loupe.desktop
Source13:       software-runtime.desktop
Source14:       greyward-screenshot.svg
Source15:       verify-boot-theme.py
Source16:       greyward-plymouth-module.sh
Source18:       greyward-dot.svg
Source19:       greyward-entry.svg
Source21:       greyward-terminal.svg
Source22:       greyward-mailcraft.svg
Source23:       greyward-sheets.svg
Source24:       greyward-writer.svg
Source25:       greyward-slides.svg
Source26:       greyward-pdf.svg

%description
Canonical GREYWARD presentation assets. This package does not replace Fedora
release identity. The development-appliance installer selects the theme and
rebuilds initramfs; removal restores the prior theme when one was recorded.

%prep

%build
rsvg-convert %{SOURCE18} -o greyward-dot.png
rsvg-convert %{SOURCE19} -o greyward-entry.png
for item in software image-viewer settings screenshot terminal; do
  case "$item" in software) source=%{SOURCE9} ;; image-viewer) source=%{SOURCE10} ;; settings) source=%{SOURCE11} ;; screenshot) source=%{SOURCE14} ;; terminal) source=%{SOURCE21} ;; esac
  for size in 24 32 48 64 128 256; do
    rsvg-convert -w "$size" -h "$size" "$source" -o "$item-$size.png"
  done
done

%install
install -d %{buildroot}%{_datadir}/greyward/branding
install -d %{buildroot}%{_datadir}/plymouth/themes/greyward
install -d %{buildroot}%{_datadir}/anaconda/pixmaps
install -d %{buildroot}%{_sysconfdir}/anaconda/profile.d
install -d %{buildroot}%{_sysconfdir}/cockpit/branding
install -d %{buildroot}%{_unitdir}/system-update.target.wants
install -m 0644 %{SOURCE0} %{buildroot}%{_datadir}/plymouth/themes/greyward/greyward.plymouth
install -m 0644 %{SOURCE1} %{buildroot}%{_datadir}/plymouth/themes/greyward/greyward.script
install -m 0644 %{SOURCE2} %{buildroot}%{_datadir}/plymouth/themes/greyward/greyward-symbol-256.png
install -m 0644 greyward-dot.png greyward-entry.png %{buildroot}%{_datadir}/plymouth/themes/greyward/
install -m 0644 %{SOURCE2} %{buildroot}%{_datadir}/greyward/branding/greyward-symbol-256.png
install -m 0644 %{SOURCE3} %{buildroot}%{_unitdir}/greyward-update-status.service
install -Dm0755 %{SOURCE15} %{buildroot}%{_libexecdir}/greyward/verify-boot-theme
install -Dm0755 %{SOURCE16} %{buildroot}%{_prefix}/lib/dracut/modules.d/46greyward-plymouth/module-setup.sh
install -m 0644 %{SOURCE2} %{buildroot}%{_datadir}/anaconda/pixmaps/greyward-anaconda-logo.png
install -m 0644 %{SOURCE4} %{buildroot}%{_datadir}/anaconda/pixmaps/greyward-anaconda.css
install -m 0644 %{SOURCE5} %{buildroot}%{_sysconfdir}/anaconda/profile.d/greyward.conf
install -m 0644 %{SOURCE7} %{buildroot}%{_sysconfdir}/cockpit/branding/branding.css
install -m 0644 %{SOURCE6} %{buildroot}%{_sysconfdir}/cockpit/branding/greyward-symbol.svg
install -D -m 0644 %{SOURCE8} %{buildroot}%{_licensedir}/%{name}/GREYWARD-Branding-NOTICE
install -Dm0644 %{SOURCE12} %{buildroot}/usr/local/share/applications/org.gnome.Loupe.desktop
install -Dm0644 %{SOURCE13} %{buildroot}/usr/local/share/applications/io.github.kolunmi.Bazaar.desktop
for item in software image-viewer settings screenshot terminal; do
  case "$item" in software) source=%{SOURCE9}; alias=io.github.kolunmi.Bazaar ;; image-viewer) source=%{SOURCE10}; alias=org.gnome.Loupe ;; settings) source=%{SOURCE11}; alias=dms_settings ;; screenshot) source=%{SOURCE14}; alias=me.jtheoof.swappy ;; terminal) source=%{SOURCE21}; alias=com.raggesilver.BlackBox ;; esac
  install -Dm0644 "$source" %{buildroot}%{_datadir}/icons/hicolor/scalable/apps/greyward-$item.svg
  install -Dm0644 "$source" %{buildroot}%{_datadir}/icons/Greyward/scalable/apps/$alias.svg
  for size in 24 32 48 64 128 256; do
    install -Dm0644 "$item-$size.png" %{buildroot}%{_datadir}/icons/Greyward/${size}x${size}/apps/$alias.png
  done
done
ln -s ../greyward-update-status.service %{buildroot}%{_unitdir}/system-update.target.wants/greyward-update-status.service

# Theme only. Office and MailCraft retain independent upstream channels.
install -Dm0644 %{SOURCE22} %{buildroot}%{_datadir}/icons/Greyward/scalable/apps/io.github.billsecond.mailcraft.svg
install -Dm0644 %{SOURCE22} %{buildroot}%{_datadir}/icons/Greyward/scalable/apps/greyward-mailcraft.svg
install -Dm0644 %{SOURCE23} %{buildroot}%{_datadir}/icons/Greyward/scalable/apps/systems.mantis.greyward.Sheets.svg
install -Dm0644 %{SOURCE24} %{buildroot}%{_datadir}/icons/Greyward/scalable/apps/systems.mantis.greyward.Writer.svg
install -Dm0644 %{SOURCE25} %{buildroot}%{_datadir}/icons/Greyward/scalable/apps/systems.mantis.greyward.Slides.svg
install -Dm0644 %{SOURCE26} %{buildroot}%{_datadir}/icons/Greyward/scalable/apps/systems.mantis.greyward.PDF.svg

%check
# Presence/grep checks cannot detect a script rejected by Plymouth (e.g. CRLF).
python3 -I %{SOURCE15} --script %{buildroot}%{_datadir}/plymouth/themes/greyward/greyward.script

%posttrans
# Desktop-only artwork must not rewrite matching boot images. Verify the actual
# installed copies, including theme selection, fonts and graphical plugins.
# Do not select a theme for administrators or touch rescue images.
if [ "$(plymouth-set-default-theme 2>/dev/null)" = greyward ]; then
    set --
    for image in /boot/initramfs-[0-9]*.img; do
        case "$image" in */initramfs-0-rescue-*) continue ;; esac
        [ -f "$image" ] || continue
        set -- "$@" --initramfs "$image"
    done
    if [ "$#" -gt 0 ] && ! %{_libexecdir}/greyward/verify-boot-theme "$@"; then
        %{_libexecdir}/greyward/verify-boot-theme && dracut --regenerate-all --force
    fi
fi

%files
%{_libexecdir}/greyward/verify-boot-theme
%{_prefix}/lib/dracut/modules.d/46greyward-plymouth
/usr/local/share/applications/org.gnome.Loupe.desktop
/usr/local/share/applications/io.github.kolunmi.Bazaar.desktop
%{_datadir}/icons/hicolor/scalable/apps/greyward-*.svg
%{_datadir}/icons/Greyward/scalable/apps/*
%{_datadir}/icons/Greyward/*/apps/*.png
%{_datadir}/greyward
%{_datadir}/plymouth/themes/greyward
%{_datadir}/anaconda/pixmaps/greyward-anaconda-logo.png
%{_datadir}/anaconda/pixmaps/greyward-anaconda.css
%config(noreplace) %{_sysconfdir}/anaconda/profile.d/greyward.conf
%config(noreplace) %{_sysconfdir}/cockpit/branding/branding.css
%config(noreplace) %{_sysconfdir}/cockpit/branding/greyward-symbol.svg
%{_unitdir}/greyward-update-status.service
%{_unitdir}/system-update.target.wants/greyward-update-status.service
%license %{_licensedir}/%{name}/GREYWARD-Branding-NOTICE

%changelog
* Wed Dec 30 2026 MANTIS SYSTEMS - 0.1.0-35
- Give Terminal a dark window with a silver title bar and a bright prompt.

* Wed Dec 30 2026 MANTIS SYSTEMS - 0.1.0-34
- Refine Settings, Software and Terminal icons. Preserve the launcher and Office artwork.

* Tue Dec 29 2026 MANTIS SYSTEMS - 0.1.0-33
- Redraw six desktop tools, preserve Office and verify matching boot images before regeneration.

* Thu Dec 17 2026 MANTIS SYSTEMS - 0.1.0-32
- Give the four Office launchers matching graphite faces and coloured sheets.

* Wed Dec 16 2026 MANTIS SYSTEMS - 0.1.0-31
- Restore the original Office application icons in the Greyward theme.

* Wed Dec 16 2026 MANTIS SYSTEMS - 0.1.0-30
- Use object silhouettes for desktop launchers and Office applications

* Wed Dec 16 2026 MANTIS SYSTEMS - 0.1.0-29
- Redraw launcher artwork and simplify Plymouth entry and hexadecimal motion

* Wed Dec 16 2026 MANTIS SYSTEMS - 0.1.0-28
- Refresh launcher marks and add scalable Office and MailCraft theme entries.

* Tue Dec 15 2026 MANTIS SYSTEMS - 0.1.0-27
- Render the unlock field, return key and mask without font fallback.
- Coordinate Terminal, Screenshot, Software and Image Viewer launcher artwork.

* Sat Dec 12 2026 MANTIS SYSTEMS - 0.1.0-26
- Preserve Sophon boot branding with Fedora 45 keyboard selection.

* Fri Nov 20 2026 MANTIS SYSTEMS - 0.1.0-25
- Refine disk unlock and show a scrolling hexadecimal verification animation.

* Sun Nov 15 2026 MANTIS SYSTEMS - 0.1.0-23
- Recenter Plymouth sprites when the early-boot display canvas changes.

* Fri Nov 06 2026 MANTIS SYSTEMS - 0.1.0-22
- Reject CRLF and invalid native Plymouth scripts at RPM and initramfs build time.
- Refresh installed kernel images after a GREYWARD theme update.

* Mon Nov 02 2026 MANTIS SYSTEMS - 0.1.0-21
- Keep native keyboard selection visible with English defaults and no GeoIP guess.
- Hide only the empty software-selection page for the fixed offline package set.

* Sat Oct 31 2026 MANTIS SYSTEMS - 0.1.0-19
- Add the coordinated Screenshot Editor icon and native window/taskbar alias.

* Tue Oct 27 2026 MANTIS SYSTEMS - 0.1.0-18
- Select shutdown and reboot text from Plymouth's native lifecycle mode.

* Sun Oct 25 2026 MANTIS SYSTEMS - 0.1.0-17
- Package the coordinated Software, Image Viewer and Settings application icons.

* Sun Oct 11 2026 MANTIS SYSTEMS - 0.1.0-16
- Rebuild the package from the integrated GREYWARD branding sources.

* Sat Sep 19 2026 MANTIS SYSTEMS - 0.1.0-15
- Separate GPL scripts and configuration from reserved identity artwork

* Sat Sep 19 2026 MANTIS SYSTEMS - 0.1.0-14
- Record the superseded pre-publication GPL branding proposal

* Sun Sep 06 2026 MANTIS SYSTEMS - 0.1.0-13
- Show explicit update-mode copy and provider-reported Plymouth progress

* Sun Sep 06 2026 MANTIS SYSTEMS - 0.1.0-12
- Keep the installed desktop wallpaper collection limited to the two supplied JPGs

* Sat Sep 05 2026 MANTIS SYSTEMS - 0.1.0-11
- Keep GREYWARD account creation visible in both Anaconda UI generations

* Wed Sep 02 2026 MANTIS SYSTEMS - 0.1.0-10
- Make all Anaconda Web UI text and action states readable on dark surfaces
- Keep disabled, selected, hover, focus, dialog, and form text white

* Wed Sep 02 2026 MANTIS SYSTEMS - 0.1.0-8
- Load the stylesheet through an automatically detected Fedora-derived profile
- Keep the Fedora base identity while applying GREYWARD dark installer chrome

* Wed Sep 02 2026 MANTIS SYSTEMS - 0.1.0-9
- Brand the Anaconda Web UI through Cockpit's supported local branding path
- Use the canonical GREYWARD SVG and dark PatternFly installer chrome

* Tue Sep 01 2026 MANTIS SYSTEMS - 0.1.0-7
- Install the supported Anaconda product stylesheet and configuration hook

* Tue Sep 01 2026 MANTIS SYSTEMS - 0.1.0-6
- Reserve the canonical GREYWARD product branding slot in the installer

* Sun Aug 30 2026 MANTIS SYSTEMS - 0.1.0-5
- Require Fedora's Plymouth label plugin for scripted text rendering

* Sun Aug 30 2026 MANTIS SYSTEMS - 0.1.0-4
- Add the GREYWARD graphical LUKS unlock presentation
- Derive the Plymouth mark exclusively from the canonical symbol SVG

* Mon Aug 24 2026 MANTIS SYSTEMS - 0.1.0-3
- Show an explicit update-in-progress status during system-update boots

* Tue Aug 18 2026 MANTIS SYSTEMS - 0.1.0-2
- Install the new GREYWARD symbol and wordmark in boot and unlock branding

* Mon Aug 17 2026 MANTIS SYSTEMS - 0.1.0-1
- Initial deterministic GREYWARD branding package
