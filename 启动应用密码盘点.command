#!/bin/zsh
set -eu
base=${0:A:h}
export PATH="/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:${PATH}"
umask 077
if [[ -d "$base/runtime" ]]; then
  case "$(/usr/bin/uname -m)" in
    arm64) arch=aarch64; expected=36a3944fac60849b70a557f7b3ae6bbe71ffd8776a903b836e9517067de83f65 ;;
    x86_64) arch=x86_64; expected=67787e702e1deee0e5b718668371b122ae3df669298890c47a5a1b03874b1607 ;;
    *) print -u2 '未支持的 Mac 处理器。'; exit 1 ;;
  esac
  archive="$base/runtime/$arch.tar.gz"
  actual=$(/usr/bin/shasum -a 256 "$archive")
  if [[ "${actual%% *}" != "$expected" ]]; then print -u2 '运行时文件校验失败。'; exit 1; fi
  scratch=$(/usr/bin/mktemp -d "${TMPDIR:-/tmp}/mac-crypto-runtime.XXXXXXXX")
  trap '/bin/rm -rf -- "$scratch"' EXIT
  /usr/bin/tar -xzf "$archive" -C "$scratch"
  py="$scratch/python/bin/python3"
else
  py=$(command -v python3.12 || command -v python3)
fi
if (( $# )); then
  "$py" -IB "$base/app_inventory.py" "$@"
  exit $?
fi
print 'Mac 应用密码盘点'
read -r 'duration?观察时长（如 30m、2h、1h30m，回车为 10m）：'
opts=(--duration "${duration:-10m}" --open)
read -r 'project?项目目录（可留空；粘贴不带引号的完整路径）：'
[[ -z "$project" ]] || opts+=(--project "$project")
read -r 'endpoint?匿名测试的 HTTPS 网页或 API 地址（可留空）：'
[[ -z "$endpoint" ]] || opts+=(--url "$endpoint")
read -r 'watch?要检查已加载密码库的应用名（可留空，如 OneDrive）：'
[[ -z "$watch" ]] || opts+=(--observe-app "$watch")
if command -v tshark >/dev/null || [[ -x /Applications/Wireshark.app/Contents/MacOS/tshark ]]; then
  read -r 'admin?是否让系统 sudo 授权 tcpdump 读取实时握手？[y/N]：'
  [[ "$admin" != [yY] ]] || opts+=(--sudo-capture)
else
  print '未发现 TShark，本次将运行连接抽样、资产盘点和所选入口测试。'
fi
if "$py" -IB "$base/app_inventory.py" "${opts[@]}"; then
  print '扫描已结束。'
else
  read -r '?程序退出。按回车关闭窗口。'
  exit 1
fi
