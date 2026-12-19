# VLC on GREYWARD Fedora 45

The desktop still uses Fedora VLC, its FFmpeg plugin and the private display
launcher. RPM Fusion Free provides libavcodec-freeworld alongside Fedora's
libavcodec-free. Its loader configuration also affects other native FFmpeg
clients using that ABI. The VLC plugins add x264 and x265 encoding. Neither
the full FFmpeg replacement nor the nonfree repository is required.

The two DNF sources in `greyward-codecs.repo` expose only the five listed
packages. The RPM Fusion Free 2020 public key comes from the Fedora-signed
distribution-gpg-keys package, Fedora 45 alias, fingerprint
`E9A4 91A3 DE24 7814 E7E0 67EA E06F 8ECD D651 FF2E`. The image stage
pins the key digest and verifies these five signatures separately. When
rotating keys or changing dependencies, review both repository filters,
the build pin and the expected package set. Installed systems use standard
DNF updates and can still update Fedora when a codec mirror is unavailable.
The imported RPM key is trusted system-wide. Repository filters only limit
package selection.

Leave container selection to VLC. Forcing the FFmpeg demuxer on every file
makes VLC 3 report embedded SubRip captions in MKV as an unidentified codec
even while the video and sound play. Native readers keep the track type
and VLC can still use FFmpeg for decoding.

For image qualification run `bash tests/vlc-playback.sh` as a regular user.
It generates short local clips and checks changing frames and non-silent PCM
from VLC in software mode, plus subtitle decoding for SubRip, ASS and MP4
timed text. Also open a Main 10 MKV with a default subtitle track from Files.
Check for visible captions, seeking, device audio and no codec dialog. Hardware acceleration and DRM are outside
the automated check. Review local codec redistribution requirements before
publishing media.
