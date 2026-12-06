#!/usr/bin/env bash
set -euo pipefail

# Some NAS/SSH/su login shells start with HOME unset, which trips `set -u` on
# the first ${HOME} reference (e.g. CF_CONFIG). Derive it from the login name
# rather than the uid, since on TOS the admin user shares uid 0 with root
# (looking up by uid would wrongly yield /root). Fall back to /root.
if [ -z "${HOME:-}" ]; then
  _login="${USER:-${LOGNAME:-$(logname 2>/dev/null || id -un)}}"
  HOME="$(getent passwd "$_login" 2>/dev/null | cut -d: -f6)"
  : "${HOME:=/root}"
  export HOME
  unset _login
fi

# Deploy/redeploy this ttyd-auth project on the local machine.
# Manages all components: sshd, nginx, auth.py, cloudflared tunnel.
# Health-checks each component and only starts what's actually down.

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# On macOS, non-interactive SSH sessions get a minimal PATH that omits
# Homebrew's bin dirs, so brew-installed nginx/ttyd/sshpass/cloudflared
# wouldn't be found. Prepend both common prefixes (Apple Silicon + Intel).
if [ "$(uname -s)" = "Darwin" ]; then
  PATH="/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/bin:/usr/local/sbin:${PATH}"
  export PATH
fi

NGINX_SRC_CONF="${PROJECT_DIR}/nginx/ttyd.conf"
AUTH_PY="${PROJECT_DIR}/auth.py"
TRANSCRIPTION_REQUIREMENTS="${PROJECT_DIR}/requirements-transcription.txt"
if [ "$(uname -s)" = "Darwin" ]; then
  AUTH_LOG="${HOME}/Library/Logs/ttyd-auth.log"
else
  AUTH_LOG="${PROJECT_DIR}/auth.log"
fi
AUTH_PID_FILE="${PROJECT_DIR}/.auth.pid"
AUTH_PORT="7682"
NGINX_PORT="7680"
AUTH_LAUNCHD_LABEL="com.ttyd-auth"
AUTH_PLIST="${HOME}/Library/LaunchAgents/${AUTH_LAUNCHD_LABEL}.plist"

CF_CONFIG="${HOME}/.cloudflared/config.yml"
CF_LOG="${PROJECT_DIR}/cloudflared.log"
CF_TMUX_SESSION="cloudflared"

DEFAULT_SERVER_REPO_URL="https://tnas_d.micsapp.com/s/web-terminal-servers/serverlist.json"
SERVER_REPO_CONFIG="${WEBTERMINAL_SERVER_REPO_CONFIG:-$HOME/.config/micsapp-webterminal/server-repo.conf}"
SERVER_REPO_HELPER="${PROJECT_DIR}/server-repo.py"
REMOTE_SSH_CONFIG="${WEBTERMINAL_SSH_CONFIG:-$HOME/.ssh/config}"

say() { printf '%s\n' "$*"; }
err() { printf 'ERROR: %s\n' "$*" >&2; }

usage() {
  cat <<EOF
Usage:
  ./deploy.sh              Deploy/start services (only starts what's down)
  ./deploy.sh --restart    Force restart all components
  ./deploy.sh --refresh-web  Redeploy/restart only nginx and the auth web app
  ./deploy.sh --status     Show current health/status only
  ./deploy.sh --remote-setup  Configure/test remote SSH tabs, then deploy
  ./deploy.sh --status --public-url https://example.com
  ./deploy.sh -h|--help    Show this help
EOF
}

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || {
    err "Missing required command: $1"
    exit 1
  }
}

ensure_transcription_runtime() {
  if python3 -c 'import faster_whisper' >/dev/null 2>&1; then
    return 0
  fi
  if [ ! -f "$TRANSCRIPTION_REQUIREMENTS" ]; then
    printf 'WARNING: Voice transcription is unavailable. Missing %s.\n' "$TRANSCRIPTION_REQUIREMENTS" >&2
    return 0
  fi
  if ! python3 -m pip --version >/dev/null 2>&1; then
    printf 'WARNING: Voice transcription is unavailable. python3 has no working pip.\n' >&2
    return 0
  fi
  say "Installing local voice transcription runtime..."
  if ! python3 -m pip install -r "$TRANSCRIPTION_REQUIREMENTS"; then
    printf 'WARNING: Voice transcription is unavailable. Dependency installation failed.\n' >&2
  fi
}

normalize_server_repo_url() {
  local repo_url="${1%/}"
  case "$repo_url" in
    http://*|https://*) ;;
    *) return 1 ;;
  esac
  if [[ "$repo_url" != *.json ]]; then
    repo_url="${repo_url}/serverlist.json"
  fi
  printf '%s\n' "$repo_url"
}

load_remote_repo_settings() {
  REMOTE_REPO_URL="${WEBTERMINAL_SERVER_REPO_URL:-}"
  REMOTE_REPO_PASSCODE="${WEBTERMINAL_SERVER_REPO_PASSCODE:-}"

  if [ -f "$SERVER_REPO_CONFIG" ]; then
    local saved_url="" saved_passcode=""
    IFS= read -r saved_url < "$SERVER_REPO_CONFIG" || true
    saved_passcode="$(sed -n '2p' "$SERVER_REPO_CONFIG")"
    REMOTE_REPO_URL="${REMOTE_REPO_URL:-$saved_url}"
    REMOTE_REPO_PASSCODE="${REMOTE_REPO_PASSCODE:-$saved_passcode}"
  fi

  REMOTE_REPO_URL="${REMOTE_REPO_URL:-$DEFAULT_SERVER_REPO_URL}"
  REMOTE_REPO_URL="$(normalize_server_repo_url "$REMOTE_REPO_URL" 2>/dev/null || true)"
}

fetch_remote_repository() {
  local repo_url="$1" passcode="$2" output_file="$3"
  local auth_header_file="${output_file}.auth-header" status rc

  (umask 077
    printf 'X-Droppy-Share-Passcode: %s\n' "$passcode" > "$auth_header_file"
  )

  set +e
  status="$(curl --silent --show-error --connect-timeout 10 --max-time 30 \
    -o "$output_file" -w '%{http_code}' -H "@$auth_header_file" "$repo_url")"
  rc=$?
  set -e
  rm -f "$auth_header_file"

  if [ "$rc" -ne 0 ]; then
    err "Could not reach the remote-server repository"
    return 1
  fi
  if [ "$status" != "200" ]; then
    err "Repository returned HTTP $status; check the URL and passcode"
    return 1
  fi
}

ensure_remote_client_tools() {
  need_cmd ssh
  if command -v cloudflared >/dev/null 2>&1; then
    say "cloudflared : OK ($(command -v cloudflared))"
    return 0
  fi

  say "cloudflared is required for repository entries using tunnel SSH."
  say "Installing it with the project's Cloudflare installer..."
  if [ ! -f "${PROJECT_DIR}/cf_tunnel_install.sh" ]; then
    err "Missing ${PROJECT_DIR}/cf_tunnel_install.sh"
    return 1
  fi
  bash -c 'source "$1"; install_cloudflared' _ "${PROJECT_DIR}/cf_tunnel_install.sh"
  need_cmd cloudflared
}

save_remote_repo_settings() {
  local repo_url="$1" passcode="$2"
  local settings_dir settings_tmp
  settings_dir="$(dirname "$SERVER_REPO_CONFIG")"
  mkdir -p "$settings_dir"
  chmod 700 "$settings_dir"
  settings_tmp="$(mktemp "$settings_dir/.server-repo.XXXXXX")"
  chmod 600 "$settings_tmp"
  printf '%s\n%s\n' "$repo_url" "$passcode" > "$settings_tmp"
  mv "$settings_tmp" "$SERVER_REPO_CONFIG"
}

append_new_tunnel_ssh_hosts() {
  local repo_file="$1"
  local cloudflared_bin ssh_user sync_result
  cloudflared_bin="${CLOUDFLARED_BIN:-$(command -v cloudflared 2>/dev/null || printf '%s' cloudflared)}"
  ssh_user="${WEBTERMINAL_REMOTE_SSH_USER:-$(id -un)}"
  sync_result="$(python3 "$SERVER_REPO_HELPER" sync-ssh-config "$repo_file" \
    --config "$REMOTE_SSH_CONFIG" --user "$ssh_user" \
    --cloudflared "$cloudflared_bin")" || return 1
  say "SSH proxy config: ${sync_result}"
}

configure_remote_repository() {
  load_remote_repo_settings

  local entered_url entered_passcode repo_url passcode
  local work_dir repo_file display_file
  say ""
  say "=== Remote SSH tab setup ==="
  printf 'Droppy/TNAS repository URL [%s]: ' "$REMOTE_REPO_URL"
  IFS= read -r entered_url
  entered_url="${entered_url:-$REMOTE_REPO_URL}"
  if ! repo_url="$(normalize_server_repo_url "$entered_url")"; then
    err "Repository URL must start with http:// or https://"
    return 1
  fi
  if [[ "$repo_url" == http://* ]]; then
    say "WARNING: HTTP sends the repository passcode without TLS; HTTPS is recommended."
  fi

  if [ -n "$REMOTE_REPO_PASSCODE" ]; then
    printf 'Droppy share passcode [Enter keeps saved value]: '
  else
    printf 'Droppy share passcode: '
  fi
  IFS= read -rs entered_passcode
  printf '\n'
  passcode="${entered_passcode:-$REMOTE_REPO_PASSCODE}"
  if [ -z "$passcode" ]; then
    err "Repository passcode is required"
    return 1
  fi
  case "$passcode" in
    *$'\r'*|*$'\n'*) err "Repository passcode cannot contain a newline"; return 1 ;;
  esac

  work_dir="$(mktemp -d)"
  chmod 700 "$work_dir"
  repo_file="${work_dir}/serverlist.json"
  display_file="${work_dir}/serverlist.txt"

  say "Validating protected repository..."
  if ! fetch_remote_repository "$repo_url" "$passcode" "$repo_file"; then
    rm -f "$repo_file" "$display_file"
    rmdir "$work_dir" 2>/dev/null || true
    return 1
  fi
  if ! python3 "$SERVER_REPO_HELPER" show "$repo_file" > "$display_file"; then
    err "Downloaded JSON is not a valid web-terminal server repository"
    rm -f "$repo_file" "$display_file"
    rmdir "$work_dir" 2>/dev/null || true
    return 1
  fi

  save_remote_repo_settings "$repo_url" "$passcode"
  REMOTE_REPO_URL="$repo_url"
  REMOTE_REPO_PASSCODE="$passcode"
  say "Saved repository configuration: $SERVER_REPO_CONFIG (mode 600)"
  say ""
  sed -n '1,40p' "$display_file"

  say ""
  ensure_remote_client_tools
  append_new_tunnel_ssh_hosts "$repo_file"
  rm -f "$repo_file" "$display_file"
  rmdir "$work_dir" 2>/dev/null || true
  say "Remote repository and local SSH client are ready."
}

is_macos() {
  [ "$(uname -s)" = "Darwin" ]
}

is_linux() {
  [ "$(uname -s)" = "Linux" ]
}

# TerraMaster TOS NAS detection. This box runs systemd but behaves unlike a
# normal Debian/Ubuntu host: polkit-mediated `systemctl` auth is broken
# (polkit-agent-helper-1 is not setuid root), nginx is vendor-managed (not a
# systemd unit; configured via an http-level include — no sites-available), and
# the login user is uid 0. So on the NAS we manage the web terminal with
# system-level systemd units + direct `nginx -s reload`, and never use sudo.
is_tos_nas() {
  [ -f /etc/nginx/tnasonline.conf ] || grep -qi 'TNAS' /etc/issue 2>/dev/null
}

# NAS-specific locations.
NAS_NGINX_CONF="/etc/nginx/webterminal.conf"   # full server{} block lives here
NAS_NGINX_MAIN="/etc/nginx/nginx.conf"         # http-level include added here
NAS_SYSTEMD_DIR="/etc/systemd/system"          # system units (not --user)

# Run a command with elevated privileges. When already root (the NAS login user
# is uid 0) run directly to avoid sudo→polkit prompts; otherwise sudo on Linux,
# plain on macOS.
_priv() {
  if [ "$(id -u)" -eq 0 ]; then
    "$@"
  elif is_linux; then
    sudo "$@"
  else
    "$@"
  fi
}

ensure_linux_deps() {
  is_linux || return 0

  local need_apt=false

  # Map of command -> apt package name
  local -A cmd_pkg=(
    [nginx]=nginx
    [sshpass]=sshpass
    [tmux]=tmux
    [python3]=python3
    [curl]=curl
    [lsof]=lsof
    [sshd]=openssh-server
  )

  for cmd in "${!cmd_pkg[@]}"; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
      say "${cmd} not found, will install ${cmd_pkg[$cmd]}..."
      need_apt=true
    fi
  done

  if $need_apt && command -v apt-get >/dev/null 2>&1; then
    local pkgs=()
    for cmd in "${!cmd_pkg[@]}"; do
      command -v "$cmd" >/dev/null 2>&1 || pkgs+=("${cmd_pkg[$cmd]}")
    done
    sudo apt-get update -qq
    sudo apt-get install -y "${pkgs[@]}"
  fi

  if ! command -v ttyd >/dev/null 2>&1; then
    say "ttyd not found, installing native binary..."
    local arch
    arch="$(uname -m)"
    case "$arch" in
      x86_64)  arch="x86_64" ;;
      aarch64) arch="aarch64" ;;
      armv7l)  arch="armhf" ;;
      *)       err "Unsupported architecture: $arch"; exit 1 ;;
    esac
    sudo curl -fSL -o /usr/local/bin/ttyd \
      "https://github.com/tsl0922/ttyd/releases/latest/download/ttyd.${arch}"
    sudo chmod +x /usr/local/bin/ttyd
    say "ttyd installed: $(ttyd --version)"
  fi
}

detect_nginx_conf_dest() {
  local hostname
  hostname="$(detect_tunnel_hostname)"
  local conf_dir=""

  # NAS: dedicated http-level-included file (see is_tos_nas notes).
  if is_tos_nas; then
    printf '%s\n' "$NAS_NGINX_CONF"
    return 0
  fi

  if [ -d "/usr/local/etc/nginx/servers" ]; then
    conf_dir="/usr/local/etc/nginx/servers"
  elif [ -d "/opt/homebrew/etc/nginx/servers" ]; then
    conf_dir="/opt/homebrew/etc/nginx/servers"
  elif [ -d "/etc/nginx/sites-available" ]; then
    conf_dir="/etc/nginx/sites-available"
  elif [ -d "/etc/nginx/conf.d" ]; then
    conf_dir="/etc/nginx/conf.d"
  else
    err "Cannot find nginx config directory."
    err "Expected one of: /usr/local/etc/nginx/servers, /opt/homebrew/etc/nginx/servers, /etc/nginx/sites-available, /etc/nginx/conf.d"
    exit 1
  fi

  # Prefer hostname-based config (e.g. dev-ssh.wetigu.com.conf) created by
  # cf_tunnel_install.sh.  Fall back to ttyd.conf for fresh installs.
  if [ -n "$hostname" ] && [ -f "${conf_dir}/${hostname}.conf" ]; then
    printf '%s\n' "${conf_dir}/${hostname}.conf"
  elif [ -n "$hostname" ]; then
    # No config exists yet — use hostname-based name for new installs.
    printf '%s\n' "${conf_dir}/${hostname}.conf"
  else
    printf '%s\n' "${conf_dir}/ttyd.conf"
  fi
}

install_nginx_conf() {
  local dest_conf="$1"
  local dest_dir
  dest_dir="$(dirname "$dest_conf")"

  say "Installing nginx config -> ${dest_conf}"

  if [ ! -f "${NGINX_SRC_CONF}" ]; then
    err "Source nginx config not found: ${NGINX_SRC_CONF}"
    exit 1
  fi

  if [ ! -d "$dest_dir" ]; then
    _priv mkdir -p "$dest_dir"
  fi

  # Clean up legacy backups that may get included by brew nginx configs that do
  # `include servers/*;`. Those backups can create duplicate/conflicting servers.
  local legacy
  for legacy in "${dest_dir}/$(basename "$dest_conf").bak."*; do
    [ -f "$legacy" ] || continue
    local hidden="${dest_dir}/.$(basename "$legacy")"
    _priv mv "$legacy" "$hidden" 2>/dev/null || _priv rm -f "$legacy" 2>/dev/null || true
  done

  # Build the effective source config: substitute server_name with the tunnel
  # hostname so the template works regardless of which machine it's deployed on.
  local hostname
  hostname="$(detect_tunnel_hostname)"
  local effective_src="${NGINX_SRC_CONF}"
  local tmp_conf=""
  if [ -n "$hostname" ]; then
    local src_hostname
    # Portable extraction (BSD grep has no -P): take the first `server_name`
    # directive's value and strip the trailing semicolon.
    src_hostname="$(awk '/^[[:space:]]*server_name[[:space:]]+/ { sub(/;.*$/, "", $2); print $2; exit }' "${NGINX_SRC_CONF}")"
    if [ -n "$src_hostname" ] && [ "$src_hostname" != "$hostname" ]; then
      tmp_conf="$(mktemp)"
      sed "s/server_name ${src_hostname};/server_name ${hostname};/" "${NGINX_SRC_CONF}" > "$tmp_conf"
      effective_src="$tmp_conf"
    fi
  fi

  local updated=false
  if [ -f "$dest_conf" ] && cmp -s "$effective_src" "$dest_conf"; then
    say "nginx config unchanged."
  else
    if [ -f "$dest_conf" ]; then
      # IMPORTANT: brew nginx often does `include servers/*;` so backups inside that dir
      # can get loaded as live config. Use a dotfile backup name to avoid inclusion.
      local backup_dir
      backup_dir="$(dirname "$dest_conf")"
      local backup="${backup_dir}/.$(basename "$dest_conf").bak.$(date +%Y%m%d_%H%M%S)"
      say "Backing up existing config -> ${backup}"
      _priv cp "$dest_conf" "$backup"
    fi
    _priv cp "$effective_src" "$dest_conf"
    say "nginx config updated."
    updated=true
  fi

  # Clean up temp file.
  [ -n "$tmp_conf" ] && rm -f "$tmp_conf"

  # Debian/Ubuntu: ensure site is enabled.
  if [ -d "/etc/nginx/sites-enabled" ]; then
    local conf_name
    conf_name="$(basename "$dest_conf")"
    _priv ln -sf "$dest_conf" "/etc/nginx/sites-enabled/${conf_name}"
  fi

  # NAS: nginx.conf has no sites-available/enabled, and its `include conf.d/*`
  # sits *inside* server{} blocks — so our server{} block must be included at
  # http level. Add the include exactly once, right after the vendor's
  # `include tnasonline.conf;` line (which is at http level). A firmware update
  # can regenerate nginx.conf and drop this; re-running deploy.sh restores it.
  if is_tos_nas; then
    if ! grep -qE '^[[:space:]]*include[[:space:]]+webterminal\.conf;' "$NAS_NGINX_MAIN" 2>/dev/null; then
      say "Adding http-level include for webterminal.conf to ${NAS_NGINX_MAIN}"
      _priv cp "$NAS_NGINX_MAIN" "${NAS_NGINX_MAIN}.bak.$(date +%Y%m%d_%H%M%S)"
      if grep -qE '^[[:space:]]*include[[:space:]]+tnasonline\.conf;' "$NAS_NGINX_MAIN"; then
        _priv sed -i '/^[[:space:]]*include[[:space:]]\+tnasonline\.conf;/a\    include webterminal.conf;' "$NAS_NGINX_MAIN"
      else
        err "Could not find an http-level anchor in ${NAS_NGINX_MAIN}; add 'include webterminal.conf;' inside the http{} block manually."
      fi
      updated=true
    fi
  fi

  # Return 0 if config was updated (caller uses this to decide whether to reload).
  $updated
}

reload_nginx() {
  say "Testing nginx config..."
  _priv nginx -t
  say "Reloading nginx..."
  if is_tos_nas; then
    # Vendor nginx is not a systemd unit here, and systemctl→polkit is broken.
    _priv nginx -s reload
  elif is_linux && pidof systemd >/dev/null 2>&1; then
    sudo systemctl reload nginx
  elif is_linux && command -v service >/dev/null 2>&1; then
    sudo service nginx reload
  else
    nginx -s reload
  fi
}

start_nginx() {
  say "Starting nginx..."
  if is_tos_nas; then
    _priv nginx
  elif is_linux && pidof systemd >/dev/null 2>&1; then
    sudo systemctl start nginx
  elif is_linux && command -v service >/dev/null 2>&1; then
    sudo service nginx start
  else
    nginx
  fi
}

stop_auth_service() {
  # NAS: managed as a system-level systemd unit. Stop via systemctl ONLY — never
  # pkill the python process, because a clean SIGTERM is not a failure so
  # Restart= won't bring it back, leaving the site down (and a stray pkill could
  # hit unrelated processes). systemctl stop is the safe, complete stop.
  if is_tos_nas; then
    _priv systemctl stop ttyd-auth.service 2>/dev/null || true
    return 0
  fi

  # macOS launchd-managed auth service.
  if is_macos && [ -f "$AUTH_PLIST" ] && command -v launchctl >/dev/null 2>&1; then
    launchctl unload "$AUTH_PLIST" 2>/dev/null || true
  fi

  # Linux systemd user service.
  if is_linux && pidof systemd >/dev/null 2>&1; then
    systemctl --user stop ttyd-auth.service 2>/dev/null || true
  fi

  # Best-effort stop by PID file first.
  if [ -f "$AUTH_PID_FILE" ]; then
    local pid
    pid="$(cat "$AUTH_PID_FILE" 2>/dev/null || true)"
    if [ -n "${pid}" ] && kill -0 "$pid" 2>/dev/null; then
      say "Stopping existing auth service PID ${pid}"
      kill "$pid" || true
      sleep 1
      kill -9 "$pid" 2>/dev/null || true
    fi
    rm -f "$AUTH_PID_FILE"
  fi

  # Also stop any existing instance started elsewhere.
  if command -v lsof >/dev/null 2>&1; then
    lsof -ti:"${AUTH_PORT}" 2>/dev/null | xargs kill 2>/dev/null || true
  fi
  pkill -f "python3[^ ]* ${AUTH_PY}" 2>/dev/null || true
}

wait_for_auth_ready() {
  local i
  for i in $(seq 1 20); do
    if command -v curl >/dev/null 2>&1; then
      local code
      code="$(curl -s -o /dev/null -w "%{http_code}" "http://127.0.0.1:${AUTH_PORT}/api/auth" || true)"
      if [ "$code" = "200" ] || [ "$code" = "401" ]; then
        return 0
      fi
    fi
    sleep 0.5
  done

  return 1
}

write_auth_plist() {
  local pybin
  local sshpass_bin
  local ttyd_bin
  local path_value
  pybin="$(command -v python3)"
  sshpass_bin="$(command -v sshpass)"
  ttyd_bin="$(command -v ttyd)"
  path_value="/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin"

  mkdir -p "$(dirname "$AUTH_PLIST")"
  mkdir -p "$(dirname "$AUTH_LOG")"

  cat > "$AUTH_PLIST" <<PLISTEOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>${AUTH_LAUNCHD_LABEL}</string>
  <key>ProgramArguments</key>
  <array>
    <string>${pybin}</string>
    <string>${AUTH_PY}</string>
  </array>
  <key>WorkingDirectory</key>
  <string>${PROJECT_DIR}</string>
  <key>EnvironmentVariables</key>
  <dict>
    <key>PYTHONUNBUFFERED</key>
    <string>1</string>
    <key>PATH</key>
    <string>${path_value}</string>
    <key>AUTH_PORT</key>
    <string>${AUTH_PORT}</string>
    <key>SSHPASS_BIN</key>
    <string>${sshpass_bin}</string>
    <key>TTYD_BIN</key>
    <string>${ttyd_bin}</string>
  </dict>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>${AUTH_LOG}</string>
  <key>StandardErrorPath</key>
  <string>${AUTH_LOG}</string>
</dict>
</plist>
PLISTEOF
}

write_auth_systemd_unit() {
  local pybin sshpass_bin ttyd_bin
  pybin="$(command -v python3)"
  sshpass_bin="$(command -v sshpass)"
  ttyd_bin="$(command -v ttyd)"

  # NAS: system-level unit. --user units don't auto-start at boot without
  # lingering, and the login user is root anyway. Restart=always so even an
  # external SIGTERM (e.g. a stray pkill) self-heals.
  if is_tos_nas; then
    _priv tee "${NAS_SYSTEMD_DIR}/ttyd-auth.service" >/dev/null <<SVCEOF
[Unit]
Description=ttyd web terminal auth service
After=network.target

[Service]
Type=simple
User=root
Environment=PYTHONUNBUFFERED=1
Environment=AUTH_PORT=${AUTH_PORT}
Environment=SSHPASS_BIN=${sshpass_bin}
Environment=TTYD_BIN=${ttyd_bin}
# systemd derives HOME from User=, i.e. /root — but on TOS the uid-0 login user's
# real home is ${HOME}, and that is where deploy.sh --remote-setup saves the
# remote-server repo config (~/.config/micsapp-webterminal/server-repo.conf) and
# the cloudflared ProxyCommand entries (~/.ssh/config). Without this the service
# resolves ~ to /root, finds neither, and the remote server list comes back empty.
# Elsewhere the auth service is a --user unit, so this mismatch cannot arise.
Environment=HOME=${HOME}
# Dedicated ttyd port range so this host deployment never collides with a
# Dockerized webterminal on the same box (the ubuntu container SSHes to the
# host and spawns ttyd in the default 7700+ range as the same user). Keep
# these disjoint. Override with TTYD_START_PORT in the environment if needed.
Environment=TTYD_START_PORT=${TTYD_START_PORT:-7900}
# Dedicated tmux session name so this host deployment doesn't share/clobber a
# co-located webterminal's windows (e.g. the ubuntu container, which uses the
# default "main"). Override with TMUX_SESSION in the environment if needed.
Environment=TMUX_SESSION=${TMUX_SESSION:-main-host}
WorkingDirectory=${PROJECT_DIR}
ExecStart=${pybin} ${AUTH_PY}
Restart=always
RestartSec=5
# Kill ONLY auth.py on stop/restart — not the whole cgroup. The spawned
# sshpass/ssh clients carry the users' ttyd terminals; the default
# control-group kill took every live terminal down on each deploy (mass 502s /
# forced re-logins). Orphaned ssh/ttyd chains persist instead, exactly like the
# non-systemd (WSL/nohup) deployments where only the python process is killed.
KillMode=process
StandardOutput=append:${AUTH_LOG}
StandardError=append:${AUTH_LOG}

[Install]
WantedBy=multi-user.target
SVCEOF
    return 0
  fi

  local svc_dir="${HOME}/.config/systemd/user"
  mkdir -p "$svc_dir"

  cat > "${svc_dir}/ttyd-auth.service" <<SVCEOF
[Unit]
Description=ttyd web terminal auth service
After=network.target

[Service]
Type=simple
Environment=PYTHONUNBUFFERED=1
Environment=AUTH_PORT=${AUTH_PORT}
Environment=SSHPASS_BIN=${sshpass_bin}
Environment=TTYD_BIN=${ttyd_bin}
WorkingDirectory=${PROJECT_DIR}
ExecStart=${pybin} ${AUTH_PY}
Restart=on-failure
RestartSec=5
StandardOutput=append:${AUTH_LOG}
StandardError=append:${AUTH_LOG}

[Install]
WantedBy=default.target
SVCEOF
}

start_auth_service() {
  [ -f "${AUTH_PY}" ] || { err "Missing ${AUTH_PY}"; exit 1; }

  mkdir -p "$(dirname "$AUTH_LOG")"
  say "Starting auth service..."

  if is_macos && command -v launchctl >/dev/null 2>&1; then
    write_auth_plist
    launchctl unload "$AUTH_PLIST" 2>/dev/null || true
    launchctl load "$AUTH_PLIST"
    if wait_for_auth_ready; then
      say "Auth service running via launchd (${AUTH_LAUNCHD_LABEL})"
      rm -f "$AUTH_PID_FILE"
      return 0
    fi
    err "Auth service failed to become ready via launchd. Check log: ${AUTH_LOG}"
    exit 1
  fi

  if is_tos_nas; then
    write_auth_systemd_unit
    _priv systemctl daemon-reload
    _priv systemctl enable ttyd-auth.service >/dev/null 2>&1 || true
    _priv systemctl restart ttyd-auth.service
    if wait_for_auth_ready; then
      say "Auth service running via systemd (ttyd-auth.service, system)"
      rm -f "$AUTH_PID_FILE"
      return 0
    fi
    err "Auth service failed to become ready via systemd. Check log: ${AUTH_LOG}"
    exit 1
  fi

  if is_linux && pidof systemd >/dev/null 2>&1; then
    write_auth_systemd_unit
    systemctl --user daemon-reload
    systemctl --user restart ttyd-auth.service
    if wait_for_auth_ready; then
      say "Auth service running via systemd (ttyd-auth.service)"
      rm -f "$AUTH_PID_FILE"
      return 0
    fi
    err "Auth service failed to become ready via systemd. Check log: ${AUTH_LOG}"
    exit 1
  fi

  # Fallback mode (no launchd/systemd).
  nohup python3 "${AUTH_PY}" >>"${AUTH_LOG}" 2>&1 &
  local pid=$!
  printf '%s\n' "$pid" > "$AUTH_PID_FILE"

  if wait_for_auth_ready; then
    say "Auth service running (pid: ${pid})"
    return 0
  fi

  err "Auth service failed to become ready. Check log: ${AUTH_LOG}"
  rm -f "$AUTH_PID_FILE"
  exit 1
}

# ─── Cloudflared tunnel helpers ───────────────────────────────────────────────

detect_tunnel_name() {
  if [ -f "$CF_CONFIG" ]; then
    grep -E '^tunnel:' "$CF_CONFIG" 2>/dev/null | head -1 | awk '{print $2}' | tr -d '"' || true
  fi
}

detect_tunnel_hostname() {
  if [ -f "$CF_CONFIG" ]; then
    grep -E '^\s*-\s*hostname:' "$CF_CONFIG" 2>/dev/null | head -1 | awk '{print $NF}' | tr -d '"' || true
  fi
}

check_sshd() {
  pgrep -x sshd >/dev/null 2>&1
}

# Ensure sshd allows password auth on localhost (required by auth.py)
# while keeping it disabled for external connections.
check_sshd_localhost_password_auth() {
  is_linux || return 0
  local needs_fix=false

  # Check if password auth is globally disabled.
  local global_off=false
  if grep -rqE '^\s*PasswordAuthentication\s+no' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/ 2>/dev/null; then
    global_off=true
  fi

  if ! $global_off; then
    return 0
  fi

  # Password auth is off globally. Check if there's a Match block for localhost.
  if grep -A2 -E '^\s*Match\s+Address\s+127\.0\.0\.1' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null \
    | grep -qE '^\s*PasswordAuthentication\s+yes'; then
    return 0
  fi

  # Need to fix: add localhost Match block.
  say "  Fixing sshd: enabling password auth on localhost only (required by auth.py)..."
  local conf="/etc/ssh/sshd_config.d/60-cloudimg-settings.conf"
  if [ ! -f "$conf" ]; then
    conf="/etc/ssh/sshd_config.d/99-webterminal.conf"
  fi
  sudo tee "$conf" >/dev/null <<'SSHEOF'
PasswordAuthentication no

Match Address 127.0.0.1,::1
    PasswordAuthentication yes
SSHEOF

  sudo sshd -t 2>/dev/null || { err "sshd config test failed after edit"; return 1; }
  restart_sshd
}

restart_sshd() {
  if is_tos_nas; then
    # systemctl→polkit is broken here; HUP the running master to reload config.
    _priv kill -HUP "$(pgrep -x sshd | head -1)" 2>/dev/null || true
    return 0
  fi
  if pidof systemd >/dev/null 2>&1; then
    local sshd_name="sshd"
    if ! systemctl list-unit-files "${sshd_name}.service" >/dev/null 2>&1; then
      sshd_name="ssh"
    fi
    sudo systemctl restart "$sshd_name"
  elif command -v service >/dev/null 2>&1; then
    sudo service ssh restart
  else
    sudo kill -HUP "$(cat /var/run/sshd.pid 2>/dev/null || pgrep -x sshd | head -1)" 2>/dev/null || sudo /usr/sbin/sshd
  fi
}

start_sshd() {
  say "Starting sshd..."
  if is_tos_nas; then
    # sshd is vendor-managed and normally already running; don't poke systemctl.
    if check_sshd; then
      say "  sshd already running (NAS-managed)."
      return 0
    fi
    _priv /usr/sbin/sshd && return 0
    err "Could not start sshd on NAS."
    return 1
  fi
  # Install openssh-server if sshd is missing (Linux only)
  if is_linux && ! command -v sshd >/dev/null 2>&1; then
    say "  sshd not found, installing openssh-server..."
    if command -v apt-get >/dev/null 2>&1; then
      sudo apt-get update -qq
      sudo apt-get install -y openssh-server
    fi
  fi
  if is_macos; then
    if sudo systemsetup -getremotelogin 2>/dev/null | grep -qi "on"; then
      say "  SSH (Remote Login) already enabled."
    else
      sudo systemsetup -setremotelogin on
    fi
  elif pidof systemd >/dev/null 2>&1; then
    local sshd_name="sshd"
    if ! systemctl list-unit-files "${sshd_name}.service" >/dev/null 2>&1; then
      sshd_name="ssh"
    fi
    sudo systemctl start "$sshd_name"
  elif command -v service >/dev/null 2>&1; then
    sudo service ssh start
  else
    sudo /usr/sbin/sshd
  fi
}

_port_listening() {
  local port="$1"
  # Try multiple methods; return 0 on first success.
  if command -v lsof >/dev/null 2>&1; then
    _priv lsof -nP -iTCP:"${port}" -sTCP:LISTEN >/dev/null 2>&1 && return 0
  fi
  # Resolve `ss` from the system paths FIRST, and only then fall back to PATH.
  # A user-local shim earlier in PATH (e.g. ~/bin/ss) can be broken and would
  # silently report nothing listening — which makes deploy.sh restart healthy
  # services. Some NAS builds only ship /usr/bin/ss, hence both candidates.
  local ss_bin=""
  local _c
  for _c in /usr/sbin/ss /usr/bin/ss; do
    [ -x "$_c" ] && { ss_bin="$_c"; break; }
  done
  [ -n "$ss_bin" ] || ss_bin="$(command -v ss || true)"
  if [ -n "$ss_bin" ] && "$ss_bin" -tlnp 2>/dev/null | grep -q ":${port} "; then
    return 0
  fi
  # Last resort: try curl.
  if command -v curl >/dev/null 2>&1; then
    curl -s -o /dev/null --max-time 2 "http://127.0.0.1:${port}/" 2>/dev/null && return 0
  fi
  return 1
}

check_nginx() {
  # Check if nginx master process is running AND listening on our port.
  # `pgrep -x` requires exact comm match; on macOS the master's comm is
  # truncated to "nginx: master pr" (15 chars), so use -f instead which
  # matches the full command line on both Linux and macOS.
  if ! pgrep -f '(^|/)nginx($|: master)' >/dev/null 2>&1; then
    return 1
  fi
  _port_listening "${NGINX_PORT}"
}

check_auth() {
  if command -v curl >/dev/null 2>&1; then
    local code
    code="$(curl -s -o /dev/null -w "%{http_code}" "http://127.0.0.1:${AUTH_PORT}/api/auth" 2>/dev/null || true)"
    [ "$code" = "200" ] || [ "$code" = "401" ]
  else
    _port_listening "${AUTH_PORT}"
  fi
}

cloudflared_service_unit() {
  local tunnel_name="${1:-}"
  [ -n "$tunnel_name" ] || tunnel_name="$(detect_tunnel_name)"
  tunnel_name="$(printf '%s' "$tunnel_name" | tr -c 'A-Za-z0-9_.@-' '-')"
  printf 'cloudflared-%s.service\n' "$tunnel_name"
}

has_systemd() {
  is_linux && pidof systemd >/dev/null 2>&1
}

check_cloudflared() {
  local tunnel_name unit
  tunnel_name="$(detect_tunnel_name)"
  [ -n "$tunnel_name" ] || return 1
  if has_systemd; then
    unit="$(cloudflared_service_unit "$tunnel_name")"
    systemctl is-active --quiet "$unit" 2>/dev/null
  else
    legacy_cloudflared_tmux_uses_tunnel "$tunnel_name"
  fi
}

write_cloudflared_systemd_unit() {
  local tunnel_name="$1"
  local cf_bin unit
  cf_bin="$(command -v cloudflared)"
  unit="$(cloudflared_service_unit "$tunnel_name")"
  _priv tee "${NAS_SYSTEMD_DIR}/${unit}" >/dev/null <<SVCEOF
[Unit]
Description=cloudflared tunnel (${tunnel_name})
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
ExecStart=${cf_bin} --no-autoupdate --config ${CF_CONFIG} tunnel run ${tunnel_name}
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
SVCEOF
}

legacy_cloudflared_service_uses_tunnel() {
  local tunnel_name="$1" legacy_config="/etc/cloudflared/config.yml" legacy_tunnel
  [ -f "$legacy_config" ] || return 1
  systemctl cat cloudflared.service >/dev/null 2>&1 || return 1
  systemctl is-active --quiet cloudflared.service 2>/dev/null \
    || systemctl is-enabled --quiet cloudflared.service 2>/dev/null \
    || return 1
  systemctl cat cloudflared.service 2>/dev/null \
    | grep -Eq -- '--config([=[:space:]])+/etc/cloudflared/config\.yml([[:space:]]|$)' || return 1
  legacy_tunnel="$(awk '$1 == "tunnel:" {print $2; exit}' "$legacy_config" | tr -d "\"'")"
  [ "$legacy_tunnel" = "$tunnel_name" ]
}

migrate_legacy_cloudflared_service() {
  local tunnel_name="$1"
  if legacy_cloudflared_service_uses_tunnel "$tunnel_name"; then
    say "Migrating legacy cloudflared.service to $(cloudflared_service_unit "$tunnel_name")..."
    _priv systemctl disable --now cloudflared.service >/dev/null 2>&1 || true
  fi
}

legacy_cloudflared_tmux_uses_tunnel() {
  local tunnel_name="$1" command
  tmux has-session -t "$CF_TMUX_SESSION" 2>/dev/null || return 1
  while IFS= read -r command; do
    case "$command" in
      *cloudflared*"run ${tunnel_name}"|*cloudflared*"run ${tunnel_name} "*) return 0 ;;
    esac
  done < <(tmux list-panes -t "$CF_TMUX_SESSION" -F '#{pane_start_command}' 2>/dev/null)
  return 1
}

migrate_legacy_cloudflared_tmux() {
  local tunnel_name="$1"
  if legacy_cloudflared_tmux_uses_tunnel "$tunnel_name"; then
    say "Migrating legacy tmux connector to $(cloudflared_service_unit "$tunnel_name")..."
    tmux kill-session -t "$CF_TMUX_SESSION"
  fi
}

tunnel_has_active_connections() {
  local tunnel_name="$1" output
  output="$(cloudflared tunnel info "$tunnel_name" 2>/dev/null)" || return 1
  ! printf '%s\n' "$output" | grep -qi 'does not have any active connection' \
    && printf '%s\n' "$output" | grep -qi 'connector'
}

wait_for_cloudflared_connection() {
  local tunnel_name="$1" i
  for i in $(seq 1 15); do
    if check_cloudflared && tunnel_has_active_connections "$tunnel_name"; then
      return 0
    fi
    sleep 1
  done
  return 1
}

# Return 0 (true) if auth.py on disk is newer than the running process.
auth_py_changed() {
  [ -f "${AUTH_PY}" ] || return 1
  local pid
  pid="$(pgrep -f "python3[^ ]* ${AUTH_PY}" | head -1 || true)"
  [ -n "$pid" ] || return 1
  # Compare file mtime vs process start time using /proc (Linux) or ps (macOS).
  if [ -d "/proc/${pid}" ]; then
    # auth.py is newer than the process's start time?
    [ "${AUTH_PY}" -nt "/proc/${pid}" ]
  elif is_macos; then
    local proc_start file_mod
    proc_start="$(ps -o lstart= -p "$pid" 2>/dev/null | xargs -I{} date -j -f "%c" "{}" +%s 2>/dev/null || echo 0)"
    file_mod="$(stat -f %m "${AUTH_PY}" 2>/dev/null || echo 0)"
    [ "$file_mod" -gt "$proc_start" ]
  else
    return 1
  fi
}

stop_cloudflared() {
  local tunnel_name unit
  tunnel_name="$(detect_tunnel_name)"
  say "Stopping cloudflared tunnel '${tunnel_name}'..."
  if has_systemd; then
    unit="$(cloudflared_service_unit "$tunnel_name")"
    _priv systemctl stop "$unit" 2>/dev/null || true
  fi
  if legacy_cloudflared_tmux_uses_tunnel "$tunnel_name"; then
    tmux kill-session -t "$CF_TMUX_SESSION" 2>/dev/null || true
  fi
  sleep 1
}

start_cloudflared() {
  local tunnel_name
  tunnel_name="$(detect_tunnel_name)"
  if [ -z "$tunnel_name" ]; then
    err "Cannot detect tunnel name from ${CF_CONFIG}. Run cf_tunnel_install.sh first."
    return 1
  fi

  if ! command -v cloudflared >/dev/null 2>&1; then
    err "cloudflared not found. Run cf_tunnel_install.sh first."
    return 1
  fi

  if has_systemd; then
    local unit
    unit="$(cloudflared_service_unit "$tunnel_name")"
    say "Starting cloudflared tunnel '${tunnel_name}' via systemd (${unit})..."
    migrate_legacy_cloudflared_service "$tunnel_name"
    migrate_legacy_cloudflared_tmux "$tunnel_name"
    write_cloudflared_systemd_unit "$tunnel_name"
    _priv systemctl daemon-reload
    _priv systemctl enable "$unit" >/dev/null 2>&1 || true
    _priv systemctl restart "$unit"
    say "Waiting for tunnel to connect..."
    if wait_for_cloudflared_connection "$tunnel_name"; then
      say "  Tunnel '${tunnel_name}' connected via ${unit}."
      return 0
    fi
    err "Tunnel '${tunnel_name}' did not connect. Check: journalctl -u ${unit}"
    return 1
  fi

  say "Starting cloudflared tunnel '${tunnel_name}' in tmux session '${CF_TMUX_SESSION}'..."

  # Kill existing tmux session if present (stale).
  if tmux has-session -t "$CF_TMUX_SESSION" 2>/dev/null; then
    tmux kill-session -t "$CF_TMUX_SESSION" 2>/dev/null || true
    sleep 1
  fi

  tmux new-session -d -s "$CF_TMUX_SESSION" \
    "cloudflared tunnel run ${tunnel_name} 2>&1 | tee -a ${CF_LOG}"

  say "Waiting for tunnel to connect..."
  if wait_for_cloudflared_connection "$tunnel_name"; then
    say "  Tunnel '${tunnel_name}' connected."
    return 0
  fi

  err "Tunnel '${tunnel_name}' did not connect. Check log: ${CF_LOG}"
  return 1
}

# ─── Smart component management ──────────────────────────────────────────────

# ensure_component NAME CHECK_FN START_FN
# Returns 0 if component is (now) running, 1 if start failed.
ensure_component() {
  local name="$1" check_fn="$2" start_fn="$3"

  if "$check_fn" 2>/dev/null; then
    say "[OK]  ${name}"
    return 0
  fi

  say "[DOWN] ${name} - starting..."
  if "$start_fn"; then
    # Verify it came up.
    sleep 1
    if "$check_fn" 2>/dev/null; then
      say "[OK]  ${name} - started"
      return 0
    fi
  fi

  err "${name} - failed to start"
  return 1
}

# ─── Status report ────────────────────────────────────────────────────────────

status_report() {
  local public_url="${1:-}"
  local rc=0
  local dest_conf
  local code

  say ""
  say "=== Status Report ==="
  say "project    : ${PROJECT_DIR}"
  say "auth log   : ${AUTH_LOG}"
  say "tunnel log : ${CF_LOG}"
  say ""

  # ── sshd ──
  if check_sshd; then
    say "sshd         : OK (running)"
  else
    say "sshd         : FAIL (not running)"
    rc=1
  fi

  # Check localhost password auth (needed by auth.py).
  if is_linux; then
    local pw_off=false
    if grep -rqE '^\s*PasswordAuthentication\s+no' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/ 2>/dev/null; then
      pw_off=true
    fi
    if $pw_off; then
      if grep -A2 -rE '^\s*Match\s+Address\s+127\.0\.0\.1' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/ 2>/dev/null \
        | grep -qE 'PasswordAuthentication\s+yes'; then
        say "sshd pw-auth : OK (localhost only)"
      else
        say "sshd pw-auth : FAIL (password auth disabled, login will fail)"
        rc=1
      fi
    else
      say "sshd pw-auth : OK"
    fi
  fi

  # ── nginx ──
  if is_macos && command -v launchctl >/dev/null 2>&1; then
    if launchctl list | grep -q "${AUTH_LAUNCHD_LABEL}"; then
      say "launchd auth : OK (${AUTH_LAUNCHD_LABEL} loaded)"
    else
      say "launchd auth : WARN (${AUTH_LAUNCHD_LABEL} not loaded)"
    fi
  fi

  if is_tos_nas; then
    if _priv systemctl is-active --quiet ttyd-auth.service 2>/dev/null; then
      say "systemd auth : OK (ttyd-auth.service active, system)"
    else
      say "systemd auth : WARN (ttyd-auth.service not active)"
    fi
  elif is_linux && pidof systemd >/dev/null 2>&1; then
    if systemctl --user is-active --quiet ttyd-auth.service 2>/dev/null; then
      say "systemd auth : OK (ttyd-auth.service active)"
    else
      say "systemd auth : WARN (ttyd-auth.service not active)"
    fi
  fi

  if dest_conf="$(detect_nginx_conf_dest 2>/dev/null)"; then
    local conf_dir
    conf_dir="$(dirname "$dest_conf")"
    if [ -f "$dest_conf" ]; then
      say "nginx conf   : OK (${dest_conf})"
    else
      # cf_tunnel_install.sh creates hostname-based configs (e.g. dev-ssh.wetigu.com.conf).
      local alt_conf
      alt_conf="$(ls "${conf_dir}"/*.conf 2>/dev/null | head -1 || true)"
      if [ -n "$alt_conf" ]; then
        say "nginx conf   : OK (${alt_conf})"
      else
        say "nginx conf   : FAIL (no config in ${conf_dir})"
        rc=1
      fi
    fi
  else
    say "nginx conf   : FAIL (path not detected)"
    rc=1
  fi

  if _priv nginx -t >/dev/null 2>&1; then
    say "nginx test   : OK"
  else
    say "nginx test   : FAIL"
    rc=1
  fi

  if check_nginx; then
    say "nginx :${NGINX_PORT} : OK (listening)"
  else
    say "nginx :${NGINX_PORT} : FAIL (not listening)"
    rc=1
  fi

  # ── auth.py ──
  if check_auth; then
    say "auth  :${AUTH_PORT} : OK (responding)"
  else
    say "auth  :${AUTH_PORT} : FAIL (not responding)"
    rc=1
  fi

  # ── cloudflared ──
  local tunnel_name
  tunnel_name="$(detect_tunnel_name)"
  if [ -n "$tunnel_name" ]; then
    if check_cloudflared; then
      say "cloudflared  : OK (running, tunnel: ${tunnel_name})"
      if has_systemd; then
        say "cloudflared  : (systemd $(cloudflared_service_unit "$tunnel_name"))"
      elif tmux has-session -t "$CF_TMUX_SESSION" 2>/dev/null; then
        say "tmux session : OK (${CF_TMUX_SESSION})"
      fi
    else
      say "cloudflared  : FAIL (not running, tunnel: ${tunnel_name})"
      rc=1
    fi
  else
    say "cloudflared  : SKIP (no tunnel configured in ${CF_CONFIG})"
  fi

  # ── HTTP health checks ──
  say ""
  if command -v curl >/dev/null 2>&1; then
    code="$(curl -s -o /dev/null -w "%{http_code}" "http://127.0.0.1:${NGINX_PORT}/login" || true)"
    if [ "$code" = "200" ]; then
      say "GET :${NGINX_PORT}/login     : OK (200)"
    else
      say "GET :${NGINX_PORT}/login     : FAIL (${code:-no response})"
      rc=1
    fi

    code="$(curl -s -o /dev/null -w "%{http_code}" "http://127.0.0.1:${AUTH_PORT}/api/auth" || true)"
    if [ "$code" = "200" ] || [ "$code" = "401" ]; then
      say "GET :${AUTH_PORT}/api/auth   : OK (${code})"
    else
      say "GET :${AUTH_PORT}/api/auth   : FAIL (${code:-no response})"
      rc=1
    fi
  else
    say "http checks  : SKIP (curl not available)"
  fi

  # ── Public URL check ──
  # Auto-detect from tunnel config if not provided.
  if [ -z "$public_url" ]; then
    local hostname
    hostname="$(detect_tunnel_hostname)"
    if [ -n "$hostname" ]; then
      public_url="https://${hostname}"
    fi
  fi

  if [ -n "$public_url" ] && command -v curl >/dev/null 2>&1; then
    code="$(curl -k -s -o /dev/null -w "%{http_code}" --max-time 10 "${public_url%/}/login" || true)"
    if [ "$code" = "200" ] || [ "$code" = "302" ]; then
      say "GET ${public_url}/login : OK (${code})"
    else
      say "GET ${public_url}/login : FAIL (${code:-no response})"
      rc=1
    fi
  fi

  say ""
  if [ "$rc" -eq 0 ]; then
    say "All components healthy."
  else
    say "Some components have issues (see above)."
  fi

  return "$rc"
}

# Refresh only the components that serve the browser application. This is used
# by server registration to make an existing installation embeddable without
# interrupting sshd or restarting a healthy Cloudflare connector.
refresh_web_services() {
  local public_url="${1:-}"
  local dest_conf nginx_conf_changed=false had_failure=false

  need_cmd python3
  need_cmd nginx
  ensure_transcription_runtime
  dest_conf="$(detect_nginx_conf_dest)"

  say ""
  say "=== Refreshing Web Terminal services ==="
  install_nginx_conf "$dest_conf" && nginx_conf_changed=true

  if ! check_nginx; then
    start_nginx || had_failure=true
    reload_nginx 2>/dev/null || true
  elif $nginx_conf_changed; then
    reload_nginx || had_failure=true
  else
    say "[OK]  nginx (:${NGINX_PORT})"
  fi

  stop_auth_service
  start_auth_service || had_failure=true

  if ! check_nginx; then
    err "nginx is not healthy after the Web Terminal refresh"
    had_failure=true
  fi
  if ! check_auth; then
    err "auth service is not healthy after the Web Terminal refresh"
    had_failure=true
  fi

  say ""
  say "=== Web Terminal refresh complete ==="
  [ -n "$public_url" ] && say "Public URL: ${public_url%/}/login"
  if $had_failure; then
    return 1
  fi
  return 0
}

# ─── Main ─────────────────────────────────────────────────────────────────────

main() {
  local mode=""
  local public_url=""
  local force_restart=false
  local remote_setup=false
  local refresh_web=false

  while [ $# -gt 0 ]; do
    case "$1" in
      -h|--help)
        usage
        return 0
        ;;
      --status)
        mode="status"
        shift
        ;;
      --restart)
        force_restart=true
        shift
        ;;
      --refresh-web)
        refresh_web=true
        shift
        ;;
      --remote-setup)
        remote_setup=true
        shift
        ;;
      --public-url)
        if [ $# -lt 2 ]; then
          err "--public-url requires a value"
          return 1
        fi
        public_url="$2"
        shift 2
        ;;
      "")
        shift
        ;;
      *)
        err "Unknown argument: $1"
        usage
        return 1
        ;;
    esac
  done

  case "$mode" in
    status)
      status_report "$public_url"
      return $?
      ;;
    "")
      ;;
    *)
      err "Unexpected mode: $mode"
      return 1
      ;;
  esac

  if $refresh_web; then
    refresh_web_services "$public_url"
    return $?
  fi

  ensure_linux_deps
  need_cmd python3
  ensure_transcription_runtime
  need_cmd nginx
  need_cmd sshpass
  need_cmd ttyd

  if $remote_setup; then
    need_cmd curl
    [ -f "$SERVER_REPO_HELPER" ] || {
      err "Missing repository helper: $SERVER_REPO_HELPER"
      return 1
    }
    configure_remote_repository
  fi

  local dest_conf
  dest_conf="$(detect_nginx_conf_dest)"
  local had_failure=false

  say ""
  say "=== Checking components ==="
  say ""

  # ── 1. sshd ──
  if $force_restart || ! check_sshd; then
    start_sshd || had_failure=true
  else
    say "[OK]  sshd"
  fi
  check_sshd_localhost_password_auth || had_failure=true

  # ── 2. nginx config + process ──
  local nginx_conf_changed=false
  install_nginx_conf "$dest_conf" && nginx_conf_changed=true
  if $force_restart; then
    reload_nginx || had_failure=true
  elif ! check_nginx; then
    say "[DOWN] nginx - starting..."
    start_nginx || had_failure=true
    # Also reload to pick up any config changes.
    reload_nginx 2>/dev/null || true
  else
    # nginx is running; reload only if config was updated.
    if $nginx_conf_changed; then
      reload_nginx || had_failure=true
    else
      say "[OK]  nginx (:${NGINX_PORT})"
    fi
  fi

  # ── 3. auth.py ──
  if $force_restart || $remote_setup; then
    stop_auth_service
    start_auth_service || had_failure=true
  elif ! check_auth; then
    say "[DOWN] auth service - starting..."
    stop_auth_service
    start_auth_service || had_failure=true
  elif auth_py_changed; then
    say "[STALE] auth service - auth.py changed, restarting..."
    stop_auth_service
    start_auth_service || had_failure=true
  else
    say "[OK]  auth (:${AUTH_PORT})"
  fi

  # ── 4. cloudflared tunnel ──
  local tunnel_name
  tunnel_name="$(detect_tunnel_name)"
  if [ -n "$tunnel_name" ]; then
    if $force_restart; then
      stop_cloudflared
      start_cloudflared || had_failure=true
    elif ! check_cloudflared; then
      say "[DOWN] cloudflared - starting..."
      start_cloudflared || had_failure=true
    else
      say "[OK]  cloudflared (tunnel: ${tunnel_name})"
    fi
  else
    say "[SKIP] cloudflared (no tunnel in ${CF_CONFIG})"
  fi

  # ── Final status ──
  say ""
  say "=== Deploy complete ==="
  status_report "$public_url"

  if $remote_setup; then
    say ""
    say "=== Remote SSH readiness ==="
    say "Repository : configured and validated"
    say "Nginx/API  : deployed"
    say "SSH client : available"
    say "cloudflared: available for tunnel-mode targets"
    say ""
    say "Each destination must still be registered and reachable by SSH."
    say "Users need a matching remote account, SSH config, key, or interactive password."
  fi
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
