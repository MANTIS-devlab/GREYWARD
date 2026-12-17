#!/usr/bin/env bash
# Run as an ordinary user on the installed desktop. No network or audio device needed.
set -euo pipefail
(( EUID != 0 )) || { echo "Run the playback test as a standard user." >&2; exit 1; }
umask 077
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
export HOME="$work" XDG_CONFIG_HOME="$work/config" XDG_CACHE_HOME="$work/cache"
unset DISPLAY WAYLAND_DISPLAY DBUS_SESSION_BUS_ADDRESS
cd "$work"
sample() {
  local file=$1 audio=$2
  shift 2
  mkdir "$file.test"
  pushd "$file.test" >/dev/null
  ffmpeg -nostdin -loglevel error -f lavfi -i testsrc2=size=352x192:rate=24 \
    -f lavfi -i sine=frequency=770:sample_rate=48000 -t 1.25 -threads 2 "$@" -c:a "$audio" "$file"
  # VLC may exit successfully even when only the audio stream was decoded.
  timeout 15 vlc -I dummy --ignore-config --no-media-library --no-metadata-network-access \
    --demux=avformat,any --avcodec-hw=none --play-and-exit --vout=dummy \
    --video-filter=scene --scene-path="$PWD" --scene-format=png --scene-ratio=5 \
    --aout=afile --audiofile-file="$PWD/a.wav" --no-audiofile-wav "$file" >play.log 2>&1 ||
    { cat play.log >&2; exit 1; }
  frames=(./*.png)
  if (( ${#frames[@]} < 2 )) || cmp -s "${frames[0]}" "${frames[1]}" ||
     [[ ! -s a.wav ]] || cmp -s -n 32768 a.wav /dev/zero || [[ $(stat -c%s a.wav) -lt 32768 ]]; then
    cat play.log >&2
    echo "Missing picture or sound for $file" >&2
    exit 1
  fi
  echo "PASS $file ($audio)"
  popd >/dev/null
}
sample avc.mp4 aac -c:v libx264 -profile:v high
sample avc10.mkv flac -c:v libx264 -pix_fmt yuv420p10le
sample hevc.mp4 aac -c:v libx265 -tag:v hvc1 -preset ultrafast -x265-params pools=none:log-level=error
sample hevc10.mkv eac3 -c:v libx265 -pix_fmt yuv420p10le -preset ultrafast -x265-params pools=none:log-level=error
sample vp9.webm libopus -c:v libvpx-vp9 -deadline realtime
sample av1.mkv libopus -c:v libaom-av1 -cpu-used 8
sample divx.avi libmp3lame -c:v mpeg4
sample mpeg2.ts ac3 -c:v mpeg2video
sample dts.mkv dca -c:v libx264 -strict -2
