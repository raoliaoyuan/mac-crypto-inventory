#!/bin/zsh
set -eu
base=${0:A:h}
export PATH="/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:${PATH}"
umask 077
# Finder may start with a different PATH from an interactive shell.
candidates=(/Library/Frameworks/Python.framework/Versions/Current/bin/python3
            /Library/Frameworks/Python.framework/Versions/3.*/bin/python3(NOn))
for dir in "${path[@]}"; do
  [[ "$dir" == /* ]] || continue
  candidates+=("$dir/python3" "$dir"/python3.<->(NOn))
done
py=''
for candidate in "${candidates[@]}"; do
  [[ -x "$candidate" && -f "$candidate" ]] || continue
  if [[ "$candidate" == /usr/bin/python3 ]] && ! /usr/bin/xcode-select -p >/dev/null 2>&1; then continue; fi
  if "$candidate" -IB -c 'import sys; sys.exit(sys.version_info[:2] < (3, 11))' >/dev/null 2>&1; then
    py="$candidate"
    break
  fi
done
if [[ -z "$py" && -d "$base/runtime" ]]; then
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
fi
if [[ -z "$py" ]]; then
  print -u2 '需要本机安装 Python 3.11 或更高版本。请前往 https://www.python.org/downloads/macos/ 安装适用于本机的稳定版 macOS 安装包，再重新启动盘点。'
  exit 1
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
if "$py" -IB "$base/app_inventory.py" --check-tshark; then
  # A user with BPF access can capture directly with dumpcap.
  bpf_devices=(/dev/bpf<->(N))
  has_access=false
  for device in "${bpf_devices[@]}"; do
    if [[ -r "$device" && -w "$device" ]]; then has_access=true; break; fi
  done
  if [[ "$has_access" == false ]]; then
    read -r 'admin?实时握手需要系统抓包权限。输入 y 并按回车授权，直接回车只做其他盘点 [y/N]：'
    if [[ "$admin" == [yY] ]]; then opts+=(--sudo-capture); else opts+=(--capture off); fi
  fi
else
  print '本次继续运行连接抽样、资产盘点和所选入口测试。'
  # Leave auto enabled so the report records why passive capture is unavailable.
fi
if "$py" -IB "$base/app_inventory.py" "${opts[@]}"; then
  print '扫描已结束。'
else
  read -r '?程序退出。按回车关闭窗口。'
  exit 1
fi
