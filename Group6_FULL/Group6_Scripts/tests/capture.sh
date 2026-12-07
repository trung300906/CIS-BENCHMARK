#!/usr/bin/env bash
# Chụp cửa sổ Kitty thật sau khi audit xong; cần desktop KDE đang hoạt động.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LAB_ROOT="$(cd "$HERE/../../.." && pwd)"
code="${1:?Dùng: capture.sh <mã CIS>}"
[[ $code =~ ^(10|[1-9])\.[0-9]+$ ]] || exit 2
for tool in kitty spectacle; do command -v "$tool" >/dev/null || { echo "Thiếu $tool" >&2; exit 2; }; done
[[ -n ${DISPLAY:-}${WAYLAND_DISPLAY:-} ]] || { echo 'Cần phiên desktop để chụp terminal' >&2; exit 2; }
out="${CIS_REPORT_DIR:-$LAB_ROOT/report}"
mkdir -p "$out/screenshots"
done_file=$(mktemp); rm -f "$done_file"
cleanup() {
  if [[ -n ${pid:-} ]]; then kill "$pid" 2>/dev/null || true; fi
  rm -f "$done_file"
}
trap cleanup EXIT
export CIS_CAPTURE_DONE="$done_file"
kitty --start-as=fullscreen --title "CIS BIND audit $code" bash -c '"$1" "$2"; printf "\nAudit hoàn tất. Nhấn Enter để đóng.\n"; read -r' bash "$HERE/shot-one.sh" "$code" &
pid=$!
for ((n=0; n<600; n++)); do
  [[ -f $done_file ]] && break
  kill -0 "$pid" 2>/dev/null || { echo 'Kitty đã đóng trước khi audit xong' >&2; exit 2; }
  sleep 1
done
[[ -f $done_file ]] || { echo 'Audit chưa hoàn tất sau 10 phút' >&2; exit 2; }
# Cho Kitty render hết dòng kết luận sau khi runner đã ghi mã thoát.
sleep 2
spectacle --background --nonotify --fullscreen --output "$out/screenshots/$code.png"
echo "Ảnh terminal thật: $out/screenshots/$code.png"
exit "$(cat "$done_file")"
