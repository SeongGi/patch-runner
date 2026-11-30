#!/bin/bash
# patchd를 매일 04:40(조회, 알림)과 5분마다(승인 처리)와 매분(화면 요청 실행) cron으로 돌린다.
# 사용: scripts/patch/install-cron.sh            # 실행 사본을 맞추고 cron에 등록한다
#       scripts/patch/install-cron.sh --sync     # 실행 사본만 다시 맞춘다(assets.yml이나 patchd.json을 고친 뒤)
#       scripts/patch/install-cron.sh --uninstall
#
# macOS는 cron과 launchd가 띄운 프로세스가 데스크톱 같은 보호 폴더 아래 파일을 읽지 못하게 막는다.
# 그래서 patchd.py와 그것이 읽는 설정만 보호 폴더 밖의 실행 사본에 복사해 거기서 돌린다.
# 상태 파일도 그 사본의 state/에 쌓인다. 이 저장소에 수집기 compose가 있으면 .env의 SECDASH_STATE_DIR로 그 폴더를 연결한다.
# netwatch, 저장소의 .env, secrets/generated/ssh_targets, config/patchd.json은 원본이 있을 때만 다룬다.
set -euo pipefail
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
RUN="${SECDASH_PATCHD_HOME:-$HOME/.local/share/secdash-patchd}"
TAG="# secdash-patchd"
# 설치할 때 cron 줄에 박을 python3다. SECDASH_PYTHON, /usr/bin/python3, PATH의 python3 순으로 고른다.
if [ -n "${SECDASH_PYTHON:-}" ]; then
  PYTHON="$SECDASH_PYTHON"
elif [ -x /usr/bin/python3 ]; then
  PYTHON=/usr/bin/python3
else
  PYTHON="$(command -v python3 2>/dev/null || true)"
fi

sync_copy() {
  mkdir -p "$RUN/scripts/patch" "$RUN/config" "$RUN/secrets/generated" "$RUN/state"
  # 화면의 patch 컨테이너가 요청 파일을 쓰는 폴더다. 0777이 아니라 이 사용자 소유 0755로 만든다.
  # 컨테이너가 이 폴더에 쓸 수 있는지는 Docker 마운트의 소유자 변환에 달려 있어 배포 때 실제로 확인한다.
  mkdir -p "$RUN/state/web-requests"
  chmod 0755 "$RUN/state/web-requests"
  cp "$REPO/scripts/patch/patchd.py" "$RUN/scripts/patch/patchd.py"
  if [ -f "$REPO/scripts/netwatch/netwatch.py" ]; then
    mkdir -p "$RUN/scripts/netwatch"
    cp "$REPO/scripts/netwatch/netwatch.py" "$RUN/scripts/netwatch/netwatch.py"
  fi
  cp "$REPO/config/assets.yml" "$RUN/config/assets.yml"
  if [ -f "$REPO/config/patchd.json" ]; then
    cp "$REPO/config/patchd.json" "$RUN/config/patchd.json"
  else
    rm -f "$RUN/config/patchd.json"
  fi
  if [ -f "$REPO/secrets/generated/ssh_targets" ]; then
    cp "$REPO/secrets/generated/ssh_targets" "$RUN/secrets/generated/ssh_targets"
  fi
  chmod 700 "$RUN"
  echo "실행 사본을 맞췄습니다: $RUN"
}

# compose를 관리 호스트의 컨테이너 안에서 돌리는 docker:cli 이미지를 고정 digest로 미리 받아 둔다.
# 이미지 참조는 patchd.py의 CLI_IMAGE를 그대로 읽는다. 받지 못해도 설치는 계속한다.
# docker 명령이 없으면 이 단계를 건너뛴다(컨테이너 갱신 기능을 쓰지 않는 호스트).
pull_cli_image() {
  local image docker_bin
  docker_bin="${SECDASH_DOCKER:-/usr/local/bin/docker}"
  if [ ! -x "$docker_bin" ] && [ -z "${SECDASH_DOCKER:-}" ]; then
    docker_bin="$(command -v docker 2>/dev/null || true)"
  fi
  if [ -z "$docker_bin" ] || [ ! -x "$docker_bin" ]; then
    echo "docker 명령이 없어 docker:cli 이미지를 미리 받는 단계를 건너뜁니다."
    return 0
  fi
  image="$(sed -n 's/^CLI_IMAGE = "\(.*\)"$/\1/p' "$REPO/scripts/patch/patchd.py")"
  if [ -z "$image" ]; then
    echo "경고: patchd.py에서 CLI_IMAGE를 읽지 못했습니다." >&2
  elif "$docker_bin" pull "$image" >/dev/null 2>&1; then
    echo "docker:cli 이미지를 받았습니다: $image"
  else
    echo "경고: $image 를 받지 못했습니다. Docker가 켜진 뒤 다시 실행하십시오." >&2
  fi
}

remove_cron() {
  { crontab -l 2>/dev/null || true; } | { grep -v -F "$TAG" || true; } | crontab -
}

case "${1:-}" in
  --uninstall)
    remove_cron
    echo "cron 등록을 지웠습니다. $RUN 폴더는 남깁니다."
    exit 0 ;;
  --sync)
    sync_copy
    exit 0 ;;
  "") ;;
  *) echo "사용법: $(basename "$0") [--sync | --uninstall]" >&2; exit 2 ;;
esac

# cron은 PATH가 짧아 절대 경로가 필요하다. 설치 전에 Python 3.9 이상인지 확인한다.
case "$PYTHON" in
  /*) ;;
  *) PYTHON="" ;;
esac
if [ -z "$PYTHON" ] || [ ! -x "$PYTHON" ] \
   || ! "$PYTHON" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' >/dev/null 2>&1; then
  echo "Python 3.9 이상을 찾지 못했습니다. SECDASH_PYTHON=/절대/경로/python3 로 지정해 다시 실행하세요." >&2
  exit 1
fi

sync_copy
line="40 4 * * * cd $RUN && $PYTHON scripts/patch/patchd.py run >> state/patchd.log 2>&1 $TAG"
line2="*/5 * * * * cd $RUN && $PYTHON scripts/patch/patchd.py approvals >> state/patchd.log 2>&1 $TAG"
line4="* * * * * cd $RUN && $PYTHON scripts/patch/patchd.py jobs >> state/patchd.log 2>&1 $TAG"
summary="매일 04:40(조회와 알림), 5분마다(텔레그램 승인 처리), 매분(화면 요청 실행)"
have_netwatch=0
if [ -f "$REPO/scripts/netwatch/netwatch.py" ]; then
  have_netwatch=1
  summary="매일 04:40(조회와 알림), 5분마다(텔레그램 승인 처리), 5분마다(공유기 새 기기 알림), 매분(화면 요청 실행)"
fi
{ { crontab -l 2>/dev/null || true; } | { grep -v -F "$TAG" || true; }; echo "$line"; echo "$line2"
  if [ "$have_netwatch" = 1 ]; then
    echo "*/5 * * * * cd $RUN && $PYTHON scripts/netwatch/netwatch.py run >> state/netwatch.log 2>&1 $TAG"
  fi
  echo "$line4"; } | crontab -
echo "cron에 등록했습니다: $summary"
pull_cli_image
# 이 저장소의 수집기 compose가 SECDASH_STATE_DIR을 읽을 때만 .env에 연결한다.
if [ -f "$REPO/.env" ] && [ -f "$REPO/docker-compose.yml" ] \
   && grep -q 'SECDASH_STATE_DIR' "$REPO/docker-compose.yml" \
   && ! grep -q '^SECDASH_STATE_DIR=' "$REPO/.env"; then
  echo "SECDASH_STATE_DIR=$RUN/state" >> "$REPO/.env"
  echo ".env에 SECDASH_STATE_DIR을 넣었습니다. 수집기를 다시 띄웁니다: docker compose up -d collector"
fi
echo "상태 폴더: $RUN/state (화면 compose의 PATCHD_STATE에 이 경로를 넣으세요)"
