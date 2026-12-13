#!/usr/bin/env bash
set -euo pipefail

# cf_tunnel_install.sh
# Standalone installer/configurator for a Cloudflare Tunnel that exposes a local service.
# Supports --web-terminal mode for a full multi-tenant web terminal setup.
# Compatible with macOS + Linux (best-effort). Requires Cloudflare-managed DNS.
#
# NOTE: `cloudflared tunnel login` requires an interactive browser/URL step.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AUTH_DIR="${SCRIPT_DIR}"

usage() {
  cat <<'EOF'
Usage:
  cf_tunnel_install.sh [options]

Options:
  --name NAME           Tunnel name (required)
  --hostname HOST       Public hostname to route (e.g. app.example.com) (required)
  --service URL         Local service URL (e.g. http://localhost:3000)
                        (required unless --web-terminal is used)

  --credentials FILE    Path to tunnel credentials JSON (optional; auto-detected)
  --config FILE         Path to cloudflared config.yml (default: ~/.cloudflared/config.yml)

  --replace-config      Replace config.yml with a new file containing ONLY this tunnel
  --no-dns              Skip `cloudflared tunnel route dns ...`
  --run-foreground      After setup, run `cloudflared tunnel run NAME` for testing

  --install-service     Install as a persistent service (tunnel + auth if --web-terminal)
                        - Linux: uses systemd
                        - macOS: uses launchd

  --web-terminal        Set up full web terminal stack:
                        ttyd + nginx auth proxy + Python auth service + sshpass
                        Overrides --service to http://localhost:<nginx-port>
  --ssh-tunnel          Also expose local SSH through the same named tunnel.
                        The hostname is ssh-<name> plus the web hostname's
                        domain suffix (for example, name minipc2 and hostname
                        minipc2.example.com produce ssh-minipc2.example.com).
  --nginx-port PORT     Nginx listen port (default: 7680, only with --web-terminal)
  --auth-port PORT      Auth service port (default: 7682, only with --web-terminal)
  --tmux-session NAME   tmux session name for this deployment (default: main).
                        Auto-set to a unique name if another webterminal (host or
                        in a Docker container) is detected, to avoid clobbering it.
  --ttyd-start-port N   First per-user ttyd port (default: 7700). Auto-bumped past
                        any detected webterminal's ports to avoid collisions.

  --yes                 Non-interactive where possible (won't skip required browser auth)
  -h, --help            Show help

Examples:
  # Basic tunnel
  ./cf_tunnel_install.sh --name myapp --hostname app.example.com --service http://localhost:3000

  # Full web terminal
  ./cf_tunnel_install.sh --name myterminal --hostname term.example.com --web-terminal --install-service --ssh-tunnel --replace-config

  # Full web terminal plus SSH through the same Cloudflare tunnel
  ./cf_tunnel_install.sh --name myterminal --hostname term.example.com \
    --web-terminal --ssh-tunnel --install-service

Notes:
  1) You must have your domain managed by Cloudflare.
  2) First-time auth requires: cloudflared tunnel login
  3) This script will create/update ~/.cloudflared/config.yml and add a catch-all 404.
EOF
}

say() { printf '%s\n' "$*"; }
err() { printf 'ERROR: %s\n' "$*" >&2; }

# Ensure Homebrew paths are available (Apple Silicon: /opt/homebrew, Intel: /usr/local)
for _brew_prefix in /opt/homebrew /usr/local; do
  [ -d "$_brew_prefix/bin" ] && case ":$PATH:" in
    *":$_brew_prefix/bin:"*) ;;
    *) export PATH="$_brew_prefix/bin:$PATH" ;;
  esac
done
unset _brew_prefix

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || { err "Missing required command: $1"; return 1; }
}

is_macos() { [ "$(uname -s)" = "Darwin" ]; }

cloudflared_service_unit() {
  local tunnel_name="$1"
  tunnel_name="$(printf '%s' "$tunnel_name" | tr -c 'A-Za-z0-9_.@-' '-')"
  printf 'cloudflared-%s.service\n' "$tunnel_name"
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

install_cloudflared_systemd_service() {
  local tunnel_name="$1" cfg="$2" cf_bin unit
  cf_bin="$(command -v cloudflared)"
  unit="$(cloudflared_service_unit "$tunnel_name")"
  if legacy_cloudflared_service_uses_tunnel "$tunnel_name"; then
    say "Migrating legacy cloudflared.service to $unit..."
    sudo systemctl disable --now cloudflared.service >/dev/null 2>&1 || true
  fi
  if legacy_cloudflared_tmux_uses_tunnel "$tunnel_name"; then
    say "Migrating legacy tmux connector to $unit..."
    tmux kill-session -t cloudflared
  fi
  sudo tee "/etc/systemd/system/${unit}" >/dev/null <<SVCEOF
[Unit]
Description=cloudflared tunnel (${tunnel_name})
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
ExecStart=${cf_bin} --no-autoupdate --config ${cfg} tunnel run ${tunnel_name}
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
SVCEOF
  sudo systemctl daemon-reload
  sudo systemctl enable "$unit" >/dev/null
  sudo systemctl restart "$unit"
  say "Linux: cloudflared service installed (${unit})."
}

legacy_cloudflared_tmux_uses_tunnel() {
  local tunnel_name="$1" command
  command -v tmux >/dev/null 2>&1 || return 1
  tmux has-session -t cloudflared 2>/dev/null || return 1
  while IFS= read -r command; do
    case "$command" in
      *cloudflared*"run ${tunnel_name}"|*cloudflared*"run ${tunnel_name} "*) return 0 ;;
    esac
  done < <(tmux list-panes -t cloudflared -F '#{pane_start_command}' 2>/dev/null)
  return 1
}

tunnel_has_active_connections() {
  local tunnel_name="$1" output
  output="$(cloudflared tunnel info "$tunnel_name" 2>/dev/null)" || return 1
  ! printf '%s\n' "$output" | grep -qi 'does not have any active connection' \
    && printf '%s\n' "$output" | grep -qi 'connector'
}

# ─── Cloudflare Tunnel helpers ─────────────────────────────────────────────────

install_cloudflared() {
  if command -v cloudflared >/dev/null 2>&1; then
    return 0
  fi

  say "cloudflared not found. Attempting install..."

  if is_macos; then
    if command -v brew >/dev/null 2>&1; then
      brew install cloudflared
      return 0
    fi
    err "Homebrew not found. Install cloudflared manually: https://github.com/cloudflare/cloudflared/releases"
    return 1
  fi

  # Linux best-effort: try package manager if available, else instruct.
  if command -v apt-get >/dev/null 2>&1; then
    say "Detected apt-get. Installing cloudflared via Cloudflare repo..."
    set +e
    sudo mkdir -p /usr/share/keyrings >/dev/null 2>&1
    curl -fsSL https://pkg.cloudflare.com/cloudflare-main.gpg | sudo tee /usr/share/keyrings/cloudflare-main.gpg >/dev/null
    echo "deb [signed-by=/usr/share/keyrings/cloudflare-main.gpg] https://pkg.cloudflare.com/cloudflared $(. /etc/os-release && echo "$VERSION_CODENAME") main" | sudo tee /etc/apt/sources.list.d/cloudflared.list >/dev/null
    sudo apt-get update && sudo apt-get install -y cloudflared
    rc=$?
    set -e
    if [ $rc -eq 0 ]; then return 0; fi
    err "apt install failed. Install manually: https://github.com/cloudflare/cloudflared/releases"
    return 1
  fi

  if command -v yum >/dev/null 2>&1 || command -v dnf >/dev/null 2>&1; then
    err "RPM-based install not implemented. Install cloudflared manually: https://github.com/cloudflare/cloudflared/releases"
    return 1
  fi

  err "Unknown Linux environment. Install cloudflared manually: https://github.com/cloudflare/cloudflared/releases"
  return 1
}

ensure_auth() {
  mkdir -p "$HOME/.cloudflared"
  if ls "$HOME/.cloudflared"/*cert.pem >/dev/null 2>&1; then
    say "Cloudflare auth already present (~/.cloudflared/*cert.pem)."
    return 0
  fi

  say "No Cloudflare login cert found. Running: cloudflared tunnel login"
  say "A browser window (or a URL) will appear. Complete authorization, then return here."
  cloudflared tunnel login

  if ! ls "$HOME/.cloudflared"/*cert.pem >/dev/null 2>&1; then
    err "Auth still not detected. Did login complete?"
    return 1
  fi
}

validate_hostname() {
  local h="$1"
  if [[ "$h" == *"_"* ]]; then
    err "Hostname contains underscore (_) which is invalid in DNS: $h"
    return 1
  fi
}

derive_ssh_hostname() {
  local name="$1" web_hostname="$2"

  if [[ ! "$name" =~ ^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?$ ]]; then
    err "--name must be a single DNS-safe label when --ssh-tunnel is used: $name"
    return 1
  fi
  if [ "${#name}" -gt 59 ]; then
    err "--name is too long to prefix with 'ssh-': $name"
    return 1
  fi
  if [[ "$web_hostname" != *.* ]]; then
    err "--hostname needs a domain suffix to derive the SSH hostname: $web_hostname"
    return 1
  fi

  local derived="ssh-${name}.${web_hostname#*.}"
  validate_hostname "$derived"
  printf '%s\n' "$derived"
}

write_or_merge_config() {
  local name="$1" hostname="$2" service="$3" cfg="$4" creds="$5" replace="$6"

  mkdir -p "$(dirname "$cfg")"

  if [ "$replace" = true ] || [ ! -f "$cfg" ]; then
    [ -f "$cfg" ] && cp -a "$cfg" "${cfg}.bak.$(date +%Y%m%d_%H%M%S)"
    cat >"$cfg" <<EOF
tunnel: $name
credentials-file: $creds

ingress:
  - hostname: $hostname
    service: $service
  - service: http_status:404
EOF
    say "Wrote config: $cfg"
    return 0
  fi

  local existing_tunnel
  existing_tunnel="$(awk '$1=="tunnel:" {print $2; exit}' "$cfg" 2>/dev/null | tr -d '"'\''')"
  if [ -n "$existing_tunnel" ] && [ "$existing_tunnel" != "$name" ]; then
    err "Config $cfg is for tunnel '$existing_tunnel', not '$name'."
    err "Re-run with --replace-config to switch this config to '$name', or use --name '$existing_tunnel'."
    return 1
  fi

  local existing_service
  existing_service="$(awk -v h="$hostname" '
    $1 == "-" && $2 == "hostname:" && $3 == h { found=1; next }
    found && $1 == "service:" { print $2; exit }
  ' "$cfg")"
  if [ -n "$existing_service" ]; then
    if [ "$existing_service" = "$service" ]; then
      say "Config already contains ingress $hostname -> $service"
      return 0
    fi
    cp -a "$cfg" "${cfg}.bak.$(date +%Y%m%d_%H%M%S)"
    awk -v h="$hostname" -v s="$service" '
      $1 == "-" && $2 == "hostname:" && $3 == h { target=1; print; next }
      target && $1 == "service:" {
        print "    service: " s
        target=0
        next
      }
      { print }
    ' "$cfg" >"${cfg}.tmp" && mv "${cfg}.tmp" "$cfg"
    say "Updated config ingress: $hostname -> $service"
    return 0
  fi

  # Merge: insert a new ingress rule before the catch-all rule if present.
  cp -a "$cfg" "${cfg}.bak.$(date +%Y%m%d_%H%M%S)"

  if grep -qE '^[[:space:]]*-[[:space:]]*service:[[:space:]]*http_status:404[[:space:]]*$' "$cfg"; then
    awk -v h="$hostname" -v s="$service" '
      BEGIN{added=0}
      {line=$0}
      /^[[:space:]]*-[[:space:]]*service:[[:space:]]*http_status:404[[:space:]]*$/ && added==0 {
        print "  - hostname: " h
        print "    service: " s
        added=1
      }
      {print line}
      END{if(added==0){
        print "  - hostname: " h
        print "    service: " s
      }}
    ' "$cfg" >"${cfg}.tmp" && mv "${cfg}.tmp" "$cfg"
  else
    cat >>"$cfg" <<EOF

ingress:
  - hostname: $hostname
    service: $service
  - service: http_status:404
EOF
  fi

  if ! grep -qE '^tunnel:' "$cfg"; then
    printf 'tunnel: %s\n' "$name" | cat - "$cfg" >"${cfg}.tmp" && mv "${cfg}.tmp" "$cfg"
  fi
  if ! grep -qE '^credentials-file:' "$cfg"; then
    awk -v c="$creds" 'NR==1{print; print "credentials-file: " c; next} {print}' "$cfg" >"${cfg}.tmp" && mv "${cfg}.tmp" "$cfg"
  fi

  say "Updated config (merged): $cfg"
}

ensure_dns_route() {
  local name="$1" hostname="$2" overwrite="${3:-false}"
  local output rc
  local -a route_args=(tunnel --config /dev/null route dns)

  if [ "$overwrite" = true ]; then
    route_args+=(--overwrite-dns)
  fi
  route_args+=("$name" "$hostname")

  set +e
  output="$(cloudflared "${route_args[@]}" 2>&1)"
  rc=$?
  set -e

  if [ "$rc" -eq 0 ]; then
    [ -n "$output" ] && say "$output"
    return 0
  fi

  if printf '%s\n' "$output" | grep -qiE 'already exists|record.*exist'; then
    err "Cloudflare reported an existing DNS record while creating $hostname:"
    printf '%s\n' "$output" >&2
    err "If this DNS record is already correct, re-run with --no-dns."
    return "$rc"
  fi

  [ -n "$output" ] && printf '%s\n' "$output" >&2
  return "$rc"
}

# ─── Web Terminal helpers ──────────────────────────────────────────────────────

install_web_terminal_deps() {
  say ""
  say "=== Installing web terminal dependencies ==="

  # --- ttyd ---
  if command -v ttyd >/dev/null 2>&1; then
    say "ttyd already installed: $(command -v ttyd)"
  else
    say "Installing ttyd..."
    if is_macos; then
      brew install ttyd
    else
      # Install native binary directly (works on WSL and headless Linux where snap/apt may lack ttyd)
      say "Downloading ttyd native binary..."
      local arch
      arch="$(uname -m)"
      case "$arch" in
        x86_64)  arch="x86_64" ;;
        aarch64) arch="aarch64" ;;
        armv7l)  arch="armhf" ;;
        *)       err "Unsupported architecture: $arch"; return 1 ;;
      esac
      sudo curl -fSL -o /usr/local/bin/ttyd \
        "https://github.com/tsl0922/ttyd/releases/latest/download/ttyd.${arch}"
      sudo chmod +x /usr/local/bin/ttyd
      say "ttyd installed: $(ttyd --version)"
    fi
  fi

  # --- sshpass ---
  if command -v sshpass >/dev/null 2>&1; then
    say "sshpass already installed: $(command -v sshpass)"
  else
    say "Installing sshpass..."
    if is_macos; then
      brew install sshpass 2>/dev/null || brew install hudochenkov/sshpass/sshpass
    else
      if command -v apt-get >/dev/null 2>&1; then
        sudo apt-get install -y sshpass
      elif command -v yum >/dev/null 2>&1; then
        sudo yum install -y sshpass
      elif command -v dnf >/dev/null 2>&1; then
        sudo dnf install -y sshpass
      else
        err "Cannot auto-install sshpass. Install manually."
        return 1
      fi
    fi
  fi

  # --- apt-based packages: python3, nginx, tmux, openssh-server, curl, lsof ---
  if ! is_macos; then
    local need_apt=false
    local -A cmd_pkg=(
      [python3]=python3
      [nginx]=nginx
      [tmux]=tmux
      [sshd]=openssh-server
      [curl]=curl
      [lsof]=lsof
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
    # Verify critical commands after install attempt
    for cmd in python3 nginx; do
      if ! command -v "$cmd" >/dev/null 2>&1; then
        err "${cmd} is required but could not be installed."
        return 1
      fi
    done
  else
    # macOS: check and suggest brew
    if ! command -v python3 >/dev/null 2>&1; then
      err "python3 is required but not found. Install: brew install python3"
      return 1
    fi
    say "python3 already installed: $(python3 --version 2>&1)"
    if ! command -v nginx >/dev/null 2>&1; then
      err "nginx is required but not found. Install: brew install nginx"
      return 1
    fi
    say "nginx already installed: $(nginx -v 2>&1)"
  fi
}

enable_ssh_server() {
  say ""
  say "=== Enabling SSH server ==="
  if is_macos; then
    # macOS: use systemsetup (idempotent)
    if sudo systemsetup -getremotelogin 2>/dev/null | grep -qi "on"; then
      say "SSH (Remote Login) is already enabled."
    else
      say "Enabling Remote Login (SSH)..."
      sudo systemsetup -setremotelogin on
    fi
  else
    # Install openssh-server if sshd is missing
    if ! command -v sshd >/dev/null 2>&1; then
      say "sshd not found, installing openssh-server..."
      if command -v apt-get >/dev/null 2>&1; then
        sudo apt-get update -qq
        sudo apt-get install -y openssh-server
      elif command -v yum >/dev/null 2>&1; then
        sudo yum install -y openssh-server
      elif command -v dnf >/dev/null 2>&1; then
        sudo dnf install -y openssh-server
      else
        err "Cannot auto-install openssh-server. Install manually."
        return 1
      fi
    fi

    # Linux: start sshd via systemd or fallback to service/sshd binary
    local sshd_name="sshd"
    if ! systemctl list-unit-files "${sshd_name}.service" >/dev/null 2>&1; then
      sshd_name="ssh"  # Debian/Ubuntu uses 'ssh' not 'sshd'
    fi

    # Check if systemd is running as PID 1
    if pidof systemd >/dev/null 2>&1; then
      if systemctl is-active --quiet "$sshd_name" 2>/dev/null; then
        say "SSH server ($sshd_name) is already running."
      else
        say "Enabling and starting SSH server ($sshd_name)..."
        sudo systemctl enable --now "$sshd_name" 2>/dev/null \
          || sudo systemctl start "$sshd_name"
      fi
    elif command -v service >/dev/null 2>&1; then
      # WSL2 or non-systemd: use SysVinit service command
      if service ssh status >/dev/null 2>&1; then
        say "SSH server is already running."
      else
        say "Starting SSH server via service command..."
        sudo service ssh start
      fi
    else
      # Last resort: start sshd directly
      if pgrep -x sshd >/dev/null 2>&1; then
        say "SSH server is already running."
      else
        say "Starting sshd directly..."
        sudo /usr/sbin/sshd
      fi
    fi

    # Ensure password auth is allowed on localhost (auth.py needs it)
    # while keeping it disabled for external SSH connections.
    local _pw_off=false
    if grep -rqE '^\s*PasswordAuthentication\s+no' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/ 2>/dev/null; then
      _pw_off=true
    fi
    if $_pw_off; then
      if ! grep -A2 -rE '^\s*Match\s+Address\s+127\.0\.0\.1' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/ 2>/dev/null \
        | grep -qE 'PasswordAuthentication\s+yes'; then
        say "Enabling password auth on localhost only (required for web terminal login)..."
        local _conf="/etc/ssh/sshd_config.d/60-cloudimg-settings.conf"
        [ -f "$_conf" ] || _conf="/etc/ssh/sshd_config.d/99-webterminal.conf"
        sudo tee "$_conf" >/dev/null <<'SSHEOF'
PasswordAuthentication no

Match Address 127.0.0.1,::1
    PasswordAuthentication yes
SSHEOF
        if sudo sshd -t 2>/dev/null; then
          if pidof systemd >/dev/null 2>&1; then
            sudo systemctl restart "$sshd_name" 2>/dev/null || sudo service ssh restart
          elif command -v service >/dev/null 2>&1; then
            sudo service ssh restart
          fi
          say "sshd restarted with localhost password auth."
        else
          err "sshd config test failed after edit. Check /etc/ssh/sshd_config.d/"
        fi
      fi
    fi
  fi
}

get_nginx_conf_dir() {
  if is_macos; then
    local prefix
    prefix="$(brew --prefix 2>/dev/null || echo /usr/local)"
    echo "${prefix}/etc/nginx/servers"
  else
    echo "/etc/nginx/sites-available"
  fi
}

configure_nginx() {
  local hostname="$1" nginx_port="$2" auth_port="$3"

  say ""
  say "=== Configuring nginx ==="

  local conf_dir
  conf_dir="$(get_nginx_conf_dir)"
  local conf_file="${conf_dir}/${hostname}.conf"

  if is_macos; then
    mkdir -p "$conf_dir"
  else
    sudo mkdir -p "$conf_dir"
  fi

  # Write nginx config to a temp file first, then move into place.
  # Avoids $(cat <<HEREDOC) which breaks when heredoc content has parentheses.
  local tmp_conf
  tmp_conf="$(mktemp)"
  cat > "$tmp_conf" <<NGINXEOF
server {
    listen ${nginx_port};
    server_name ${hostname};

    # CRITICAL: use relative redirects so Cloudflare's HTTPS is preserved.
    # Without this, nginx redirects to http://<hostname>:<port>/... which breaks.
    absolute_redirect off;

    # Security headers for this app come from auth.py, not nginx. This one
    # add_header exists to BREAK INHERITANCE of any http{}-level add_header
    # set by the host's global nginx config (nginx replaces ALL inherited
    # add_headers once a block defines any of its own). Without it, e.g.
    # TerraMaster TOS injects its portal CSP and X-Frame-Options SAMEORIGIN
    # onto every response here, which blocks embedding peer web terminals
    # ("This content is blocked") and blocks peers from embedding this one.
    add_header X-Content-Type-Options nosniff always;

    # Secure session cookies are rejected by browsers on plain HTTP.
    # Cloudflare Tunnel sends the original visitor scheme in X-Forwarded-Proto.
    if (\$http_x_forwarded_proto = "http") {
        return 301 https://\$host\$request_uri;
    }

    # Auth subrequest
    location = /api/auth {
        internal;
        proxy_pass http://127.0.0.1:${auth_port};
        proxy_pass_request_body off;
        proxy_set_header Content-Length "";
        proxy_set_header Cookie \$http_cookie;
        # Pass Authorization header so bearer tokens work for API scripting.
        proxy_set_header Authorization \$http_authorization;
        # Used by auth.py to authorize /ut/<port>/ access (prevents cross-user port access).
        proxy_set_header X-TTYD-Port \$ttyd_port;
        # Must match the largest client_max_body_size of any location using auth_request,
        # because nginx checks this limit on the subrequest before stripping the body.
        client_max_body_size 40m;
    }

    # Login page and login API (no auth required)
    location /login {
        proxy_pass http://127.0.0.1:${auth_port};
    }
    location /api/login {
        proxy_pass http://127.0.0.1:${auth_port};
    }

    # PWA assets (no auth required — manifest, service worker, icons, offline page)
    location ~ ^/(manifest\.webmanifest|sw\.js|offline\.html|icon\.svg|icon-192\.png|icon-512\.png|apple-touch-icon\.png)$ {
        proxy_pass http://127.0.0.1:${auth_port};
    }

    # File browser API (requires auth)
    location /api/files/ {
        auth_request /api/auth;
        error_page 401 = @login_redirect;
        proxy_pass http://127.0.0.1:${auth_port};
        client_max_body_size 40m;
    }

    # Shell command execution (requires auth)
    location = /api/exec {
        auth_request /api/auth;
        error_page 401 = @login_redirect;
        proxy_pass http://127.0.0.1:${auth_port};
        client_max_body_size 64k;
    }

    # Quick commands API (requires auth)
    location /api/quick-commands {
        auth_request /api/auth;
        error_page 401 = @login_redirect;
        proxy_pass http://127.0.0.1:${auth_port};
        client_max_body_size 8m;
    }

    # Persistent session notes (requires auth)
    location = /api/notes {
        auth_request /api/auth;
        error_page 401 = @login_redirect;
        proxy_pass http://127.0.0.1:${auth_port};
        client_max_body_size 64k;
    }

    # Complete note voice recordings (requires auth; local Whisper transcription)
    location = /api/transcribe {
        auth_request /api/auth;
        error_page 401 = @login_redirect;
        proxy_pass http://127.0.0.1:${auth_port};
        client_max_body_size 25m;
        proxy_read_timeout 300s;
    }

    # API token management (requires auth)
    location /api/tokens {
        auth_request /api/auth;
        error_page 401 = @login_redirect;
        proxy_pass http://127.0.0.1:${auth_port};
    }

    # Per-user shared settings (e.g. browser tab-title) (requires auth)
    location = /api/settings {
        auth_request /api/auth;
        error_page 401 = @login_redirect;
        proxy_pass http://127.0.0.1:${auth_port};
        client_max_body_size 64k;
    }

    # Interactive shell over WebSocket (requires auth)
    location = /api/shell {
        auth_request /api/auth;
        error_page 401 = @login_redirect;
        proxy_pass http://127.0.0.1:${auth_port};
        proxy_http_version 1.1;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host \$host;
        proxy_set_header Authorization \$http_authorization;
        proxy_buffering off;
        proxy_request_buffering off;
        proxy_read_timeout 86400s;
        proxy_send_timeout 86400s;
    }

    # Remote SSH server catalog and tab creation (requires auth)
    location = /api/servers {
        auth_request /api/auth;
        error_page 401 = @login_redirect;
        proxy_pass http://127.0.0.1:${auth_port};
    }
    location = /api/server-status {
        auth_request /api/auth;
        error_page 401 = @login_redirect;
        proxy_pass http://127.0.0.1:${auth_port};
        # Probing every endpoint can outlast the default 60s read timeout when
        # several are unreachable and each waits out WEBTERMINAL_SERVER_STATUS_TIMEOUT.
        proxy_read_timeout 90s;
    }
    location = /api/remote-tab {
        auth_request /api/auth;
        error_page 401 = @login_redirect;
        proxy_pass http://127.0.0.1:${auth_port};
        client_max_body_size 16k;
    }

    # Wrapper app page (requires auth)
    location = / {
        auth_request /api/auth;
        error_page 401 = @login_redirect;
        proxy_pass http://127.0.0.1:${auth_port}/app;
    }

    # Per-user ttyd instances (dynamic port from URL path). Named captures:
    # positional $1/$2 are the *last executed regex* in nginx and get clobbered
    # (e.g. by the PCRE2-patched 1.24.0 build on Ubuntu 24.04/26.04, or by
    # auth_request subrequest regex evaluation), which made X-TTYD-Port carry
    # "/ut/" instead of the port and bounced every terminal iframe back to login.
    location ~ ^/ut/(?<ttyd_port>\d+)/(?<ttyd_path>.*) {
        auth_request /api/auth;
        error_page 401 = @login_redirect;

        proxy_pass http://127.0.0.1:\$ttyd_port/\$ttyd_path\$is_args\$args;
        proxy_http_version 1.1;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host \$host;
        # Allow sub_filter to operate (disable upstream compression).
        proxy_set_header Accept-Encoding "";

        # Inject a helper script into ttyd HTML so the iframe exposes the xterm instance.
        # Use an external script (same-origin) to avoid CSP issues with inline scripts.
        sub_filter_once on;
        sub_filter '</head>' '<script src="/api/term-hook.js"></script></head>';
        proxy_read_timeout 86400s;
        proxy_send_timeout 86400s;
    }

    # Helper script used by /ut/... injection (requires auth)
    location = /api/term-hook.js {
        auth_request /api/auth;
        error_page 401 = @login_redirect;
        proxy_pass http://127.0.0.1:${auth_port};
    }

    # Desktop API (requires auth)
    location = /api/desktop {
        auth_request /api/auth;
        error_page 401 = @login_redirect;
        proxy_pass http://127.0.0.1:${auth_port};
    }

    # Help manual (requires auth)
    location /api/help {
        auth_request /api/auth;
        error_page 401 = @login_redirect;
        proxy_pass http://127.0.0.1:${auth_port};
    }

    # noVNC - browser VNC client assets
    location /noVNC/ {
        auth_request /api/auth;
        error_page 401 = @login_redirect;

        proxy_pass http://127.0.0.1:6080/;
        proxy_http_version 1.1;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host \$host;
        proxy_read_timeout 86400s;
        proxy_send_timeout 86400s;
    }

    # Per-user noVNC websocket bridge returned by /api/desktop.
    location ~ ^/vnc-ws/(?<vnc_port>\d+)/(?<vnc_path>.*) {
        auth_request /api/auth;
        error_page 401 = @login_redirect;

        proxy_pass http://127.0.0.1:\$vnc_port/\$vnc_path\$is_args\$args;
        proxy_http_version 1.1;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host \$host;
        proxy_read_timeout 86400s;
        proxy_send_timeout 86400s;
    }

    location @login_redirect {
        return 302 /login;
    }
}
NGINXEOF

  if is_macos; then
    mv "$tmp_conf" "$conf_file"
  else
    sudo mv "$tmp_conf" "$conf_file"
    # Linux: symlink sites-available -> sites-enabled
    if [ -d "/etc/nginx/sites-enabled" ]; then
      sudo ln -sf "$conf_file" "/etc/nginx/sites-enabled/${hostname}.conf"
    fi
  fi

  say "Wrote nginx config: $conf_file"

  # Test and reload
  if is_macos; then
    nginx -t && nginx -s reload
  else
    if pidof systemd >/dev/null 2>&1; then
      sudo nginx -t && sudo systemctl reload nginx
    else
      sudo nginx -t && sudo service nginx reload
    fi
  fi
  say "nginx reloaded successfully."
}

deploy_auth_service() {
  local auth_port="$1"

  say ""
  say "=== Deploying auth service ==="

  local auth_dir="$AUTH_DIR"
  mkdir -p "$auth_dir"

  if ! python3 -c 'import faster_whisper' >/dev/null 2>&1; then
    say "Installing local voice transcription runtime..."
    # NOTE: 1.1.0 is the last release supporting Python 3.8 (Ubuntu 20.04
    # deploy targets). 1.1.1+ requires Python >=3.9.
    python3 -m pip install 'faster-whisper==1.1.0'
  fi

  # Resolve ttyd full path at install time
  local ttyd_path
  ttyd_path="$(command -v ttyd 2>/dev/null || true)"
  if [ -z "$ttyd_path" ]; then
    if is_macos; then
      ttyd_path="/usr/local/bin/ttyd"
    else
      ttyd_path="/usr/bin/ttyd"
    fi
    say "Warning: ttyd not in PATH, using fallback: $ttyd_path"
  fi

  cat > "${auth_dir}/auth.py" <<'AUTHEOF'
#!/usr/bin/env python3
"""Tiny auth service for ttyd web terminal."""

import base64
import concurrent.futures
import getpass
import hashlib
import hmac
import http.server
import json
import mimetypes
import os
import re
import secrets
import shlex
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import zlib
from pathlib import Path

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


def load_dotenv(path):
    """Load KEY=VALUE pairs from .env into os.environ if not already set."""
    try:
        with open(path, "r", encoding="utf-8") as f:
            for raw in f:
                line = raw.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, value = line.split("=", 1)
                key = key.strip()
                if not key:
                    continue
                value = value.strip().strip('"').strip("'")
                os.environ.setdefault(key, value)
    except FileNotFoundError:
        pass


def env_bool(name, default=False):
    val = os.environ.get(name)
    if val is None:
        return default
    return val.strip().lower() in ("1", "true", "yes", "on")


def load_or_create_session_secret():
    """Return a stable key for signing browser session cookies.

    An explicit TTYD_SECRET remains authoritative. Otherwise persist a
    generated key beside auth.py so routine service/deploy restarts do not
    invalidate every open browser session. O_EXCL makes first-start creation
    safe if two service processes briefly race.
    """
    configured = os.environ.get("TTYD_SECRET", "")
    if configured:
        return configured

    secret_path = os.environ.get(
        "TTYD_SECRET_FILE", os.path.join(BASE_DIR, ".ttyd_secret")
    )

    def read_secret():
        with open(secret_path, "r", encoding="ascii") as f:
            value = f.read().strip()
        if not value:
            raise ValueError("session secret file is empty")
        try:
            os.chmod(secret_path, 0o600)
        except OSError:
            pass
        return value

    try:
        return read_secret()
    except FileNotFoundError:
        pass
    except (OSError, ValueError) as exc:
        print(f"Warning: could not read session secret file {secret_path}: {exc}", flush=True)
        return secrets.token_hex(32)

    generated = secrets.token_hex(32)
    try:
        fd = os.open(secret_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        try:
            return read_secret()
        except (OSError, ValueError) as exc:
            print(f"Warning: could not read session secret file {secret_path}: {exc}", flush=True)
            return generated
    except OSError as exc:
        print(f"Warning: could not persist session secret file {secret_path}: {exc}", flush=True)
        return generated

    try:
        with os.fdopen(fd, "w", encoding="ascii") as f:
            f.write(generated + "\n")
    except OSError as exc:
        print(f"Warning: could not persist session secret file {secret_path}: {exc}", flush=True)
    return generated


load_dotenv(os.path.join(BASE_DIR, ".env"))

# --- Config ---
SECRET_KEY = load_or_create_session_secret()
SESSION_MAX_AGE = int(os.environ.get("SESSION_MAX_AGE", "86400"))  # 24h default
PORT = int(os.environ.get("AUTH_PORT", "7682"))
# Base tmux session name. Override per-deployment (TMUX_SESSION) so multiple
# co-located webterminals on the same host/user (e.g. a Dockerized one that
# SSHes into this host) don't share and clobber each other's windows.
TMUX_SESSION = os.environ.get("TMUX_SESSION", "main")
# bash PS0 hook for terminal windows. Just before each interactive command runs,
# it stores the command line (as typed, taken from history) on the tmux window
# as @webterminal_cmd. The SPA labels each tab with that command and the pane's
# folder. Commands that history skips (e.g. a leading space with
# HISTCONTROL=ignorespace) are never recorded. Rules for this string:
# - No backslashes and no "!": bash expands PS0 like a prompt first.
# - Cut at the first control character so the value stays on one
#   tab-separated list-windows line.
# - Drop trailing ";" and spaces: tmux reads an argument ending in ";" as a
#   command separator.
# Shells other than bash, or a PS0 set in the user's rc files, simply go
# without; the tab then falls back to the pane's running program.
TAB_CMD_HOOK = (
    '$(c=$(HISTTIMEFORMAT= builtin history 1 2>/dev/null);'
    ' c=${c#"${c%%[^[:space:]]*}"}; c=${c#"${c%%[^0-9]*}"}; c=${c:2};'
    ' c=${c%%[[:cntrl:]]*}; c=${c:0:200}; c=${c%"${c##*[^;[:space:]]}"};'
    ' [ -n "${TMUX_PANE:-}" ] && [ -n "$c" ] &&'
    ' command tmux set-window-option -q -t "$TMUX_PANE" @webterminal_cmd "$c" >/dev/null 2>&1)'
)
ACCESS_LOG_ENABLED = env_bool("ACCESS_LOG_ENABLED", False)
COOKIE_NAME = os.environ.get("SESSION_COOKIE_NAME", "__Host-ttyd_session")
COOKIE_SECURE = env_bool("COOKIE_SECURE", True)
FRAME_ORIGINS = " ".join(
    origin for origin in os.environ.get(
        "WEBTERMINAL_FRAME_ORIGINS",
        "https://*.micstec.com https://*.wetigu.com https://*.micsapp.com",
    ).split()
    if re.fullmatch(r"https://(?:\*\.)?[A-Za-z0-9.-]+(?::[0-9]{1,5})?", origin)
)

import platform as _platform
_IS_LINUX = _platform.system() == "Linux"

SSHPASS_BIN = (
    os.environ.get("SSHPASS_BIN")
    or shutil.which("sshpass")
    or ("/usr/bin/sshpass" if _IS_LINUX else "/usr/local/bin/sshpass")
)
SSH_BIN = os.environ.get("SSH_BIN") or shutil.which("ssh") or "/usr/bin/ssh"
TTYD_BIN = (
    os.environ.get("TTYD_BIN")
    or shutil.which("ttyd")
    or ("/usr/bin/ttyd" if _IS_LINUX else "/usr/local/bin/ttyd")
)
CLOUDFLARED_BIN = (
    os.environ.get("CLOUDFLARED_BIN")
    or shutil.which("cloudflared")
    or "cloudflared"
)

CURL_BIN = os.environ.get("CURL_BIN") or shutil.which("curl") or "curl"
DEFAULT_SERVER_REPO_URL = "https://tnas_d.micsapp.com/s/web-terminal-servers/serverlist.json"
SERVER_REPO_CONFIG = os.environ.get(
    "WEBTERMINAL_SERVER_REPO_CONFIG",
    os.path.expanduser("~/.config/micsapp-webterminal/server-repo.conf"),
)
SERVER_REPO_CACHE_TTL = max(10, int(os.environ.get("WEBTERMINAL_SERVER_REPO_CACHE_TTL", "60")))
SERVER_REPO_HELPER = os.path.join(BASE_DIR, "server-repo.py")
COMMANDS_REPO_HELPER = os.path.join(BASE_DIR, "commands-repo.py")
SSH_CONFIG_FILE = os.environ.get(
    "WEBTERMINAL_SSH_CONFIG", os.path.expanduser("~/.ssh/config")
)
REMOTE_SSH_USER = os.environ.get("WEBTERMINAL_REMOTE_SSH_USER") or getpass.getuser()
VOICE_TRANSCRIPTION_MODEL = os.environ.get("VOICE_TRANSCRIPTION_MODEL", "base")
VOICE_AUDIO_MAX_BYTES = 25 * 1024 * 1024
_voice_model = None
_voice_model_lock = threading.Lock()


def _load_voice_transcription_model():
    """Load the shared model. Caller must hold _voice_model_lock."""
    global _voice_model
    if _voice_model is None:
        try:
            from faster_whisper import WhisperModel
        except ImportError as exc:
            raise RuntimeError("local transcription runtime is not installed") from exc
        _voice_model = WhisperModel(
            VOICE_TRANSCRIPTION_MODEL,
            device="cpu",
            compute_type="int8",
            cpu_threads=min(8, os.cpu_count() or 1),
        )
    return _voice_model


def preload_voice_transcription_model():
    """Warm model weights in the background so first dictation is responsive."""
    try:
        with _voice_model_lock:
            _load_voice_transcription_model()
        print(f"Voice transcription model ready: {VOICE_TRANSCRIPTION_MODEL}", flush=True)
    except Exception as exc:
        print(f"Voice transcription preload failed: {exc}", file=sys.stderr, flush=True)


def transcribe_voice_audio(path, language=None):
    """Transcribe one complete recording locally with Faster-Whisper."""

    lang = (language or "").split("-", 1)[0].lower()
    if not re.fullmatch(r"[a-z]{2,3}", lang):
        lang = None
    with _voice_model_lock:
        model = _load_voice_transcription_model()
        segments, info = model.transcribe(
            path,
            language=lang,
            beam_size=1,
            vad_filter=True,
            vad_parameters={"min_silence_duration_ms": 500},
            # Independent windows avoid the repetition loops that can occur
            # when a previous Whisper window is fed back into the next one.
            condition_on_previous_text=False,
        )
        text = " ".join(segment.text.strip() for segment in segments if segment.text.strip()).strip()
    return text, getattr(info, "language", lang or "")

# --- App version / build info (shown in the SPA's About dialog) ---
APP_VERSION = "1.2.0"

def _git_build_info():
    """Return (short_sha, commit_date, dirty) for the running checkout, or
    ("", "", False) if we can't shell out to git. Computed once at startup."""
    try:
        repo = BASE_DIR
        sha = subprocess.run(
            ["git", "-C", repo, "rev-parse", "--short", "HEAD"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=2
        ).stdout.decode().strip()
        date = subprocess.run(
            ["git", "-C", repo, "log", "-1", "--format=%cd", "--date=short", "HEAD"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=2
        ).stdout.decode().strip()
        dirty = bool(subprocess.run(
            ["git", "-C", repo, "status", "--porcelain"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=2
        ).stdout.decode().strip())
        return sha, date, dirty
    except Exception:
        return "", "", False

def _src_fingerprint():
    """Short content hash + mtime (to the second) of the running source file.
    Lets you confirm, while testing uncommitted edits, that the page you opened
    is built from your latest save — the served SPA HTML and this stamp come
    from the same process, so a matching hash means matching code."""
    try:
        with open(os.path.abspath(__file__), "rb") as fh:
            h = hashlib.sha256(fh.read()).hexdigest()[:8]
        ts = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(os.path.getmtime(__file__)))
        return h, ts
    except Exception:
        return "", ""

_BUILD_SHA, _BUILD_DATE, _BUILD_DIRTY = _git_build_info()
if _BUILD_DIRTY:
    # Uncommitted/test build: the deployed code no longer matches HEAD, so show
    # a fine-grained stamp (content hash + edit timestamp) instead of the
    # misleading commit date. Compare the "src" hash against
    # `sha256sum auth.py | cut -c1-8` to be certain the page is your latest code.
    _SRC_HASH, _SRC_TS = _src_fingerprint()
    APP_BUILD = " · ".join(x for x in [
        (f"{_BUILD_SHA}-dirty" if _BUILD_SHA else "dirty"),
        (_SRC_TS or _BUILD_DATE),
        (f"src {_SRC_HASH}" if _SRC_HASH else ""),
    ] if x)
elif _BUILD_SHA and _BUILD_DATE:
    APP_BUILD = f"{_BUILD_SHA} · {_BUILD_DATE}"
else:
    APP_BUILD = _BUILD_SHA or "(dev)"

def _safe_ascii_filename(name):
    # Header values must be latin-1 encodable. Provide an ASCII fallback for
    # Content-Disposition and add a UTF-8 filename* parameter separately.
    if not isinstance(name, str):
        name = ""
    name = name.replace("\\", "_").replace('"', "_")
    # Strip control chars.
    name = "".join(ch for ch in name if 32 <= ord(ch) < 127)
    name = name.strip() or "download"
    return name


def content_disposition(disp, filename):
    # RFC 6266 + RFC 5987: ASCII filename fallback plus UTF-8 filename*.
    disp = "inline" if str(disp).lower() == "inline" else "attachment"
    fname_ascii = _safe_ascii_filename(filename)
    try:
        fname_utf8 = str(filename)
    except Exception:
        fname_utf8 = fname_ascii
    fname_star = urllib.parse.quote(fname_utf8.encode("utf-8"), safe=b"")
    return f"{disp}; filename=\"{fname_ascii}\"; filename*=UTF-8''{fname_star}"

DEFAULT_SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(self), geolocation=()",
    "Cache-Control": "no-store",
    "Pragma": "no-cache",
}

# Apply only to HTML responses. Trusted web-terminal origins may frame each
# other; arbitrary sites remain blocked by CSP frame-ancestors.
HTML_ONLY_SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline' https://static.cloudflareinsights.com; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data: blob:; "
        "media-src 'self' data: blob:; "
        "connect-src 'self'; "
        "frame-src 'self' " + FRAME_ORIGINS + "; "
        "object-src 'none'; "
        "base-uri 'none'; "
        "frame-ancestors 'self' " + FRAME_ORIGINS
    ),
}


def authenticate(username, password):
    """Authenticate a user by attempting SSH to localhost with sshpass."""
    try:
        result = subprocess.run(
            [SSHPASS_BIN, "-p", password, SSH_BIN,
             "-o", "StrictHostKeyChecking=no",
             "-o", "UserKnownHostsFile=/dev/null",
             "-o", "LogLevel=ERROR",
             "-o", "ConnectTimeout=5",
             "-o", "PreferredAuthentications=password",
             "-o", "PubkeyAuthentication=no",
             "-o", "PasswordAuthentication=yes",
             f"{username}@127.0.0.1", "echo", "ok"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            universal_newlines=True, timeout=10
        )
        return result.returncode == 0 and "ok" in result.stdout
    except Exception as e:
        print(f"authenticate error: {e}", flush=True)
        return False


# --- Shared remote-server catalog -------------------------------------------

SERVER_REPO_KIND = "micsapp-webterminal-server-list"
SERVER_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
SSH_HOST_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,251}[A-Za-z0-9])?$")
SERVER_REPO_LOCK = threading.RLock()
SERVER_REPO_CACHE = {"expires": 0.0, "servers": [], "error": ""}
SSH_CONFIG_SYNC_LOCK = threading.Lock()
SSH_CONFIG_SYNC_SIGNATURE = ""
SERVER_STATUS_LOCK = threading.RLock()
SERVER_STATUS_CACHE = {"expires": 0.0, "status": {}}
SERVER_STATUS_TTL = max(5, int(os.environ.get("WEBTERMINAL_SERVER_STATUS_TTL", "30")))
SERVER_STATUS_TIMEOUT = max(
    0.5, float(os.environ.get("WEBTERMINAL_SERVER_STATUS_TIMEOUT", "3"))
)
COMMANDS_REPO_MAX_BYTES = 8 * 1024 * 1024
COMMANDS_SYNC_LOCKS_GUARD = threading.Lock()
COMMANDS_SYNC_LOCKS = {}


def _normalize_server_repo_url(value):
    value = str(value or "").strip().rstrip("/")
    if not value.startswith(("https://", "http://")):
        return ""
    if not value.endswith(".json"):
        value += "/serverlist.json"
    return value


def _commands_repo_url(server_url):
    """Return commands.json beside the configured server repository."""
    override = os.environ.get("WEBTERMINAL_COMMANDS_REPO_URL", "").strip()
    value = override or server_url
    if not isinstance(value, str) or "\r" in value or "\n" in value:
        return ""
    try:
        parsed = urllib.parse.urlsplit(value.strip())
    except ValueError:
        return ""
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return ""
    path = parsed.path.rstrip("/")
    if override and not path.endswith(".json"):
        path += "/commands.json"
    else:
        parent = path.rsplit("/", 1)[0] if "/" in path else ""
        path = f"{parent}/commands.json"
    return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, path, parsed.query, ""))


def commands_repo_settings():
    server_url, passcode = server_repo_settings()
    return _commands_repo_url(server_url), passcode


def _commands_sync_lock(username):
    with COMMANDS_SYNC_LOCKS_GUARD:
        return COMMANDS_SYNC_LOCKS.setdefault(username, threading.Lock())


def server_repo_settings():
    """Return repository URL/passcode, preferring environment over the TUI file."""
    url = os.environ.get("WEBTERMINAL_SERVER_REPO_URL", "").strip()
    passcode = os.environ.get("WEBTERMINAL_SERVER_REPO_PASSCODE", "").strip()
    try:
        with open(SERVER_REPO_CONFIG, "r", encoding="utf-8") as fh:
            saved = fh.read().splitlines()
        if not url and saved:
            url = saved[0].strip()
        if not passcode and len(saved) > 1:
            passcode = saved[1].strip()
    except (FileNotFoundError, OSError):
        pass
    return _normalize_server_repo_url(url or DEFAULT_SERVER_REPO_URL), passcode


def validate_server_repository(document):
    """Return enabled, connectable SSH targets from a server-list document."""
    if not isinstance(document, dict) or document.get("kind") != SERVER_REPO_KIND:
        raise ValueError("unexpected server repository kind")
    raw_servers = document.get("servers")
    if not isinstance(raw_servers, list):
        raise ValueError("server repository 'servers' must be an array")

    servers = []
    seen = set()
    for raw in raw_servers:
        if not isinstance(raw, dict) or not raw.get("enabled", True):
            continue
        server_id = str(raw.get("id") or "").strip()
        if not SERVER_ID_RE.fullmatch(server_id) or server_id in seen:
            continue
        ssh_hostname = str(raw.get("ssh_hostname") or "").strip()
        ssh_mode = str(raw.get("ssh_mode") or "").strip().lower()
        if not ssh_mode:
            ssh_mode = "tunnel" if ssh_hostname else "none"
        if ssh_mode not in ("direct", "tunnel"):
            continue
        if not SSH_HOST_RE.fullmatch(ssh_hostname):
            continue
        name = str(raw.get("name") or server_id).strip()
        name = "".join(ch for ch in name if ch >= " " and ch != "\x7f")[:80]
        web_hostname = str(raw.get("web_hostname") or raw.get("hostname") or "").strip()
        if web_hostname and not SSH_HOST_RE.fullmatch(web_hostname):
            web_hostname = ""
        servers.append({
            "id": server_id,
            "name": name or server_id,
            "web_hostname": web_hostname,
            "ssh_mode": ssh_mode,
            "ssh_hostname": ssh_hostname,
            "gpu": raw.get("gpu") is True,
        })
        seen.add(server_id)
    return servers


def fetch_server_repository(url, passcode):
    """Fetch JSON with curl so wildcard TLS works for the TNAS underscore host."""
    if "\r" in passcode or "\n" in passcode:
        raise ValueError("invalid repository passcode")
    result = subprocess.run(
        [
            CURL_BIN,
            "--silent",
            "--show-error",
            "--fail",
            "--connect-timeout", "5",
            "--max-time", "8",
            "-H", "@-",
            url,
        ],
        input=f"X-Droppy-Share-Passcode: {passcode}\n".encode("utf-8"),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=10,
    )
    if result.returncode != 0:
        detail = result.stderr.decode(errors="replace").strip()[:500]
        raise OSError(detail or f"curl exited with status {result.returncode}")
    return result.stdout


class CommandsSyncError(Exception):
    def __init__(self, message, status=502):
        super().__init__(message)
        self.status = status


def _read_etag(headers_path):
    try:
        lines = Path(headers_path).read_text(encoding="iso-8859-1").splitlines()
    except OSError as exc:
        raise CommandsSyncError(f"cannot read repository response headers: {exc}")
    values = [line.split(":", 1)[1].strip() for line in lines if line.lower().startswith("etag:")]
    etag = values[-1] if values else ""
    if len(etag) > 512 or "\r" in etag or "\n" in etag:
        raise CommandsSyncError("commands repository returned an invalid ETag")
    return etag


def _curl_commands_get(url, passcode, body_path, headers_path):
    if not url:
        raise CommandsSyncError("commands repository URL is invalid", 503)
    if not passcode:
        raise CommandsSyncError("server repository passcode is not configured", 503)
    if "\r" in passcode or "\n" in passcode:
        raise CommandsSyncError("repository passcode is invalid", 503)
    try:
        result = subprocess.run(
            [
                CURL_BIN,
                "--silent",
                "--show-error",
                "--connect-timeout", "10",
                "--max-time", "30",
                "-D", str(headers_path),
                "-o", str(body_path),
                "-w", "%{http_code}",
                "-H", "@-",
                url,
            ],
            input=f"X-Droppy-Share-Passcode: {passcode}\n".encode("utf-8"),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=35,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise CommandsSyncError(f"commands repository download failed: {exc}")
    detail = result.stderr.decode(errors="replace").strip()[:500]
    try:
        status = int(result.stdout.decode().strip() or "0")
    except ValueError:
        status = 0
    if result.returncode != 0 or status != 200:
        if status == 404:
            raise CommandsSyncError("commands repository is not initialized", 404)
        raise CommandsSyncError(
            f"commands repository download failed (HTTP {status or 'unknown'}): "
            f"{detail or 'request rejected'}"
        )
    try:
        size = os.path.getsize(body_path)
    except OSError as exc:
        raise CommandsSyncError(f"cannot read commands repository: {exc}")
    if size > COMMANDS_REPO_MAX_BYTES:
        raise CommandsSyncError("commands repository is too large", 413)
    return _read_etag(headers_path)


def _curl_commands_put(url, passcode, etag, body_path):
    if not etag:
        raise CommandsSyncError("commands repository response had no ETag; refusing unsafe overwrite")
    try:
        result = subprocess.run(
            [
                CURL_BIN,
                "--silent",
                "--show-error",
                "--connect-timeout", "10",
                "--max-time", "30",
                "-o", "/dev/null",
                "-w", "%{http_code}",
                "-X", "PUT",
                "-H", "@-",
                "-H", f"If-Match: {etag}",
                "-H", "Content-Type: application/json",
                "--data-binary", f"@{body_path}",
                url,
            ],
            input=f"X-Droppy-Share-Passcode: {passcode}\n".encode("utf-8"),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=35,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise CommandsSyncError(f"commands repository upload failed: {exc}")
    detail = result.stderr.decode(errors="replace").strip()[:500]
    try:
        status = int(result.stdout.decode().strip() or "0")
    except ValueError:
        status = 0
    if result.returncode != 0:
        raise CommandsSyncError(
            f"commands repository upload failed: {detail or f'curl exited {result.returncode}'}"
        )
    return status


def _read_user_quick_commands(username):
    script = """
import json, os
p = os.path.expanduser("~/ttyd_quick_command.json")
try:
    if os.path.exists(p):
        with open(p, "r", encoding="utf-8") as fh:
            commands = json.load(fh)
        if not isinstance(commands, list):
            raise ValueError("local quick-command file must contain a JSON array")
    else:
        commands = []
    print(json.dumps({"ok": True, "commands": commands}))
except Exception as exc:
    print(json.dumps({"error": str(exc)}))
"""
    rc, out, err = run_as_user(username, script)
    if rc != 0:
        raise CommandsSyncError(
            f"cannot read local quick commands: {err.decode(errors='replace').strip()[:300]}",
            500,
        )
    try:
        result = json.loads(out)
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise CommandsSyncError("cannot read local quick commands: invalid helper response", 500)
    if result.get("error"):
        raise CommandsSyncError(f"cannot read local quick commands: {result['error']}", 400)
    return result.get("commands", [])


def _write_user_quick_commands(username, commands):
    payload = base64.b64encode(
        (json.dumps(commands, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    ).decode()
    script = f"""
import base64, os, tempfile
p = os.path.expanduser("~/ttyd_quick_command.json")
data = base64.b64decode({payload!r})
tmp = ""
try:
    fd, tmp = tempfile.mkstemp(prefix=".ttyd_quick_command.", dir=os.path.dirname(p))
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, p)
    tmp = ""
    try:
        dir_fd = os.open(os.path.dirname(p), os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except OSError:
        pass
    print("ok")
finally:
    if tmp:
        try:
            os.unlink(tmp)
        except OSError:
            pass
"""
    rc, out, err = run_as_user(username, script)
    if rc != 0 or out.strip() != b"ok":
        detail = err.decode(errors="replace").strip()[:300]
        raise CommandsSyncError(f"remote sync succeeded but local write failed: {detail or 'unknown error'}", 500)


def sync_quick_commands(username):
    if not os.path.isfile(COMMANDS_REPO_HELPER):
        raise CommandsSyncError("commands repository helper is unavailable", 503)
    url, passcode = commands_repo_settings()
    with _commands_sync_lock(username):
        local_commands = _read_user_quick_commands(username)
        local_payload = json.dumps(local_commands, ensure_ascii=False).encode("utf-8")
        if len(local_payload) > COMMANDS_REPO_MAX_BYTES:
            raise CommandsSyncError("local quick-command file is too large", 413)

        with tempfile.TemporaryDirectory(prefix="webterminal-command-sync-") as temp:
            temp_path = Path(temp)
            local_path = temp_path / "local.json"
            local_path.write_bytes(local_payload)
            for attempt in range(2):
                remote_path = temp_path / "commands.json"
                headers_path = temp_path / "headers"
                remote_output = temp_path / "commands.updated.json"
                local_output = temp_path / "local.updated.json"
                etag = _curl_commands_get(url, passcode, remote_path, headers_path)
                try:
                    result = subprocess.run(
                        [
                            sys.executable,
                            COMMANDS_REPO_HELPER,
                            "merge",
                            str(remote_path),
                            str(local_path),
                            str(remote_output),
                            str(local_output),
                        ],
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        timeout=10,
                    )
                except (OSError, subprocess.TimeoutExpired) as exc:
                    raise CommandsSyncError(f"commands merge failed: {exc}", 500)
                if result.returncode != 0:
                    detail = result.stderr.decode(errors="replace").strip()[:500]
                    raise CommandsSyncError(f"commands merge failed: {detail or 'invalid repository'}", 400)
                try:
                    metadata = json.loads(result.stdout)
                    merged_local = json.loads(local_output.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
                    raise CommandsSyncError(f"commands merge returned invalid output: {exc}", 500)

                if metadata.get("remote_changed"):
                    status = _curl_commands_put(url, passcode, etag, remote_output)
                    if status == 412:
                        if attempt == 0:
                            continue
                        raise CommandsSyncError(
                            "commands repository changed twice; retry sync", 409
                        )
                    if status not in (200, 201, 204):
                        raise CommandsSyncError(
                            f"commands repository rejected the upload (HTTP {status or 'unknown'})"
                        )
                if metadata.get("local_changed"):
                    _write_user_quick_commands(username, merged_local)
                return metadata
    raise CommandsSyncError("commands repository sync did not complete", 500)


def load_server_catalog(force=False):
    """Fetch/cache the protected list; return (servers, error, configured)."""
    if not os.path.isfile(SERVER_REPO_CONFIG):
        error = "remote setup has not been completed"
        with SERVER_REPO_LOCK:
            SERVER_REPO_CACHE.update({
                "expires": 0.0,
                "servers": [],
                "error": error,
            })
        return [], error, False

    now = time.monotonic()
    with SERVER_REPO_LOCK:
        if not force and now < SERVER_REPO_CACHE["expires"]:
            return (
                list(SERVER_REPO_CACHE["servers"]),
                SERVER_REPO_CACHE["error"],
                True,
            )

    url, passcode = server_repo_settings()
    if not passcode:
        return [], "server repository passcode is not configured", False

    try:
        payload = fetch_server_repository(url, passcode)
        if len(payload) > 2 * 1024 * 1024:
            raise ValueError("server repository is too large")
        document = json.loads(payload.decode("utf-8"))
        servers = validate_server_repository(document)
        with SERVER_REPO_LOCK:
            SERVER_REPO_CACHE.update({
                "expires": time.monotonic() + SERVER_REPO_CACHE_TTL,
                "servers": servers,
                "error": "",
            })
        return list(servers), "", True
    except (OSError, ValueError, json.JSONDecodeError, subprocess.TimeoutExpired) as exc:
        error = f"server repository unavailable: {exc}"
        with SERVER_REPO_LOCK:
            stale = list(SERVER_REPO_CACHE["servers"])
            SERVER_REPO_CACHE.update({
                "expires": time.monotonic() + 10,
                "error": error,
            })
        return stale, error, True


def public_server_catalog(servers):
    """Return picker metadata for authenticated clients.

    Hostnames are display-only: the browser never opens SSH itself. Sessions
    still go through /api/remote-tab, and saved tab state stores only serverId.
    """
    return [
        {
            "id": server["id"],
            "name": server["name"],
            "web_hostname": server["web_hostname"],
            "ssh_mode": server["ssh_mode"],
            "ssh_hostname": server["ssh_hostname"],
            "gpu": bool(server.get("gpu")),
        }
        for server in servers
    ]


def _probe_tcp(host, port, timeout):
    """True when the endpoint completes a TCP handshake. No data is sent."""
    if not host or not SSH_HOST_RE.fullmatch(host):
        return False
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def server_status_snapshot(servers, force=False):
    """Per-server reachability keyed by server id: {"id": {"web": "up", ...}}.

    Cloudflare-tunnelled SSH has no reachable port 22 -- the tunnel edge answers
    on 443 and `cloudflared access ssh` brokers the session, so 443 is the only
    honest signal there. Web terminals are always fronted by HTTPS.

    Probes are TCP-only: nothing is sent, nothing is authenticated, and the
    status payload is only up/down. Hostnames come from public_server_catalog.
    """
    now = time.monotonic()
    with SERVER_STATUS_LOCK:
        if not force and now < SERVER_STATUS_CACHE["expires"]:
            return {key: dict(value) for key, value in SERVER_STATUS_CACHE["status"].items()}

    targets = []
    for server in servers:
        server_id = server.get("id")
        if not server_id:
            continue
        targets.append((server_id, "web", server.get("web_hostname") or "", 443))
        mode = server.get("ssh_mode") or "none"
        if mode != "none":
            port = 443 if mode == "tunnel" else 22
            targets.append((server_id, "ssh", server.get("ssh_hostname") or "", port))

    def probe(target):
        server_id, kind, host, port = target
        if not host:
            return server_id, kind, "unknown"
        return server_id, kind, "up" if _probe_tcp(host, port, SERVER_STATUS_TIMEOUT) else "down"

    status = {}
    if targets:
        workers = min(12, len(targets))
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            for server_id, kind, state in pool.map(probe, targets):
                status.setdefault(server_id, {})[kind] = state

    with SERVER_STATUS_LOCK:
        SERVER_STATUS_CACHE.update({
            "expires": time.monotonic() + SERVER_STATUS_TTL,
            "status": status,
        })
    return {key: dict(value) for key, value in status.items()}


def append_new_tunnel_ssh_hosts(servers):
    """Append only missing tunnel-host stanzas to this machine's SSH config."""
    global SSH_CONFIG_SYNC_SIGNATURE
    if not os.path.isfile(SERVER_REPO_HELPER):
        return "server repository helper is unavailable"
    tunnel_servers = [server for server in servers if server["ssh_mode"] == "tunnel"]
    document = {
        "kind": SERVER_REPO_KIND,
        "schema_version": 2,
        "servers": tunnel_servers,
    }
    payload = json.dumps(document, sort_keys=True, separators=(",", ":")).encode()
    signature = hashlib.sha256(
        payload + b"\0" + SSH_CONFIG_FILE.encode() + b"\0" + REMOTE_SSH_USER.encode()
    ).hexdigest()
    with SSH_CONFIG_SYNC_LOCK:
        if signature == SSH_CONFIG_SYNC_SIGNATURE:
            return ""
        try:
            result = subprocess.run(
                [
                    sys.executable,
                    SERVER_REPO_HELPER,
                    "sync-ssh-config",
                    "/dev/stdin",
                    "--config", SSH_CONFIG_FILE,
                    "--user", REMOTE_SSH_USER,
                    "--cloudflared", CLOUDFLARED_BIN,
                ],
                input=payload,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=8,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return str(exc)
        if result.returncode != 0:
            return result.stderr.decode(errors="replace").strip()[:500]
        SSH_CONFIG_SYNC_SIGNATURE = signature
        detail = result.stdout.decode(errors="replace").strip()
        if detail.startswith("added"):
            print(f"remote SSH proxy config: {detail}", flush=True)
        return ""


def find_server_target(server_id, force=False):
    if not isinstance(server_id, str) or not SERVER_ID_RE.fullmatch(server_id):
        return None
    servers, _error, _configured = load_server_catalog(force=force)
    return next((server for server in servers if server["id"] == server_id), None)


# ---------------------------------------------------------------------------
# PWA assets — web manifest, service worker, icons. All generated/served
# inline (zero external files) so the app is installable to a home screen /
# desktop. Icons are rasterized with stdlib zlib (no Pillow dependency).
# ---------------------------------------------------------------------------

# Common <head> snippet injected into both the login and app shells.
PWA_HEAD = """\
<meta name="theme-color" content="#16213e">
<meta name="mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
<meta name="apple-mobile-web-app-title" content="Web Terminal">
<link rel="manifest" href="/manifest.webmanifest" crossorigin="use-credentials">
<link rel="icon" type="image/svg+xml" href="/icon.svg">
<link rel="apple-touch-icon" href="/apple-touch-icon.png">
<script>
if ('serviceWorker' in navigator) {
  window.addEventListener('load', function () {
    navigator.serviceWorker.register('/sw.js').catch(function () {});
  });
}
</script>"""

PWA_DEFAULT_NAME = "Web Terminal"


def build_pwa_manifest(name=None):
    """Build the web app manifest JSON. ``name`` is the per-user configurable
    app name (shown when installed to a home screen / desktop); it falls back to
    the default. ``short_name`` is capped for compact home-screen labels."""
    if not isinstance(name, str):
        name = ""
    name = name.strip() or PWA_DEFAULT_NAME
    short = name if len(name) <= 12 else name[:12].rstrip()
    return json.dumps({
        "name": name,
        "short_name": short,
        "description": "Browser-based multi-tenant terminal",
        "start_url": "/",
        "scope": "/",
        "display": "standalone",
        "orientation": "any",
        "background_color": "#1a1a2e",
        "theme_color": "#16213e",
        "icons": [
            {"src": "/icon.svg", "sizes": "any", "type": "image/svg+xml",
             "purpose": "any maskable"},
            {"src": "/icon-192.png", "sizes": "192x192", "type": "image/png",
             "purpose": "any"},
            {"src": "/icon-512.png", "sizes": "512x512", "type": "image/png",
             "purpose": "any"},
            {"src": "/icon-512.png", "sizes": "512x512", "type": "image/png",
             "purpose": "maskable"},
        ],
    })

# Terminal-prompt glyph (">_") on the brand background. Scales to any size.
ICON_SVG = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512" width="512" height="512">
<rect width="512" height="512" rx="96" fill="#16213e"/>
<g fill="none" stroke="#e94560" stroke-width="34" stroke-linecap="round" stroke-linejoin="round">
<path d="M168 160 L256 256 L168 352"/>
<path d="M300 360 L420 360"/>
</g>
</svg>"""

OFFLINE_HTML = """<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Offline</title>
<style>
  body { margin:0; height:100vh; display:flex; align-items:center; justify-content:center;
         background:#1a1a2e; color:#9a9abf; font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif; }
  .box { text-align:center; }
  .box h1 { color:#e94560; font-size:20px; margin-bottom:8px; }
  .box p { font-size:14px; }
</style></head>
<body><div class="box"><h1>You're offline</h1>
<p>The terminal needs a live connection. Reconnect and reload.</p></div></body></html>"""

# Service worker: safe pass-through for everything dynamic (auth, terminal,
# websockets), cache-first only for static PWA assets. Versioned cache name so
# a new app version invalidates the old shell. __APP_VERSION__ replaced at serve.
SW_JS = """\
const CACHE = 'webterm-__APP_VERSION__';
const PRECACHE = ['/icon.svg', '/offline.html'];

self.addEventListener('install', function (e) {
  e.waitUntil(caches.open(CACHE).then(function (c) { return c.addAll(PRECACHE); })
    .then(function () { return self.skipWaiting(); }));
});

self.addEventListener('activate', function (e) {
  e.waitUntil(caches.keys().then(function (keys) {
    return Promise.all(keys.filter(function (k) { return k !== CACHE; })
      .map(function (k) { return caches.delete(k); }));
  }).then(function () { return self.clients.claim(); }));
});

self.addEventListener('fetch', function (e) {
  var req = e.request;
  if (req.method !== 'GET') return;
  var url = new URL(req.url);
  if (url.origin !== self.location.origin) return;
  // Never intercept auth / terminal / dynamic endpoints. The manifest is
  // per-user (configurable app name) so it must always hit the network.
  if (url.pathname.startsWith('/api/') || url.pathname.startsWith('/ut/') ||
      url.pathname === '/app' || url.pathname === '/login' ||
      url.pathname === '/manifest.webmanifest') return;
  // App-shell navigations: network-first with an offline fallback.
  if (req.mode === 'navigate') {
    e.respondWith(fetch(req).catch(function () { return caches.match('/offline.html'); }));
    return;
  }
  // Static assets (icons, manifest): cache-first, then populate.
  e.respondWith(caches.match(req).then(function (r) {
    return r || fetch(req).then(function (resp) {
      var copy = resp.clone();
      caches.open(CACHE).then(function (c) { c.put(req, copy); });
      return resp;
    });
  }));
});"""


def _png_chunk(typ, data):
    return (struct.pack(">I", len(data)) + typ + data +
            struct.pack(">I", zlib.crc32(typ + data) & 0xffffffff))


def _encode_png(width, height, rgba):
    raw = bytearray()
    stride = width * 4
    for y in range(height):
        raw.append(0)  # filter type 0 (None) per scanline
        raw.extend(rgba[y * stride:(y + 1) * stride])
    comp = zlib.compress(bytes(raw), 9)
    return (b"\x89PNG\r\n\x1a\n"
            + _png_chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0))
            + _png_chunk(b"IDAT", comp)
            + _png_chunk(b"IEND", b""))


def _make_icon_png(size):
    """Rasterize the brand icon (">_" prompt) at the given square size."""
    w = h = size
    bg = (0x16, 0x21, 0x3e, 255)
    fg = (0xe9, 0x45, 0x60, 255)
    buf = bytearray(bytes(bg) * (w * h))

    def px(x, y, c):
        if 0 <= x < w and 0 <= y < h:
            i = (y * w + x) * 4
            buf[i:i + 4] = bytes(c)

    def stroke(x0, y0, x1, y1, t, c):
        x0, y0, x1, y1 = x0 * size, y0 * size, x1 * size, y1 * size
        steps = max(1, int(max(abs(x1 - x0), abs(y1 - y0))))
        for s in range(steps + 1):
            x = round(x0 + (x1 - x0) * s / steps)
            y = round(y0 + (y1 - y0) * s / steps)
            for dx in range(-t, t + 1):
                for dy in range(-t, t + 1):
                    if dx * dx + dy * dy <= t * t:
                        px(x + dx, y + dy, c)

    t = max(2, int(size * 0.066))
    stroke(0.33, 0.31, 0.50, 0.50, t, fg)   # ">" upper stroke
    stroke(0.50, 0.50, 0.33, 0.69, t, fg)   # ">" lower stroke
    stroke(0.59, 0.70, 0.82, 0.70, t, fg)   # "_" cursor bar
    return _encode_png(w, h, bytes(buf))


ICON_PNG_192 = _make_icon_png(192)
ICON_PNG_512 = _make_icon_png(512)
ICON_PNG_180 = _make_icon_png(180)  # apple-touch-icon


LOGIN_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
__PWA_HEAD__
<title>Terminal Login</title>
<style>
  * { margin: 0; padding: 0; box-sizing: border-box; }
  body {
    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
    background: #1a1a2e;
    display: flex; align-items: center; justify-content: center;
    min-height: 100vh;
  }
  .login-box {
    background: #16213e;
    border-radius: 12px;
    padding: 40px;
    width: 360px;
    box-shadow: 0 20px 60px rgba(0,0,0,0.5);
  }
  .login-box h1 {
    color: #e2e2e2;
    font-size: 22px;
    margin-bottom: 8px;
    display: flex;
    align-items: center;
    gap: 10px;
  }
  .login-box h1 span { font-size: 24px; }
  .login-box p {
    color: #7a7a9e;
    font-size: 14px;
    margin-bottom: 28px;
  }
  label {
    color: #9a9abf;
    font-size: 13px;
    font-weight: 500;
    display: block;
    margin-bottom: 6px;
  }
  input {
    width: 100%;
    padding: 12px 14px;
    background: #0f3460;
    border: 1px solid #1a4a7a;
    border-radius: 8px;
    color: #e2e2e2;
    font-size: 15px;
    margin-bottom: 18px;
    outline: none;
    transition: border-color 0.2s;
  }
  input:focus { border-color: #e94560; }
  button {
    width: 100%;
    padding: 13px;
    background: #e94560;
    color: #fff;
    border: none;
    border-radius: 8px;
    font-size: 15px;
    font-weight: 600;
    cursor: pointer;
    transition: background 0.2s;
  }
  button:hover { background: #c73652; }
  .error {
    background: rgba(233,69,96,0.15);
    color: #e94560;
    padding: 10px 14px;
    border-radius: 8px;
    font-size: 13px;
    margin-bottom: 18px;
    display: none;
  }
  @media (max-width: 400px) {
    .login-box { width: auto; margin: 16px; padding: 24px; }
  }
</style>
</head>
<body>
<div class="login-box">
  <h1><span>&#9611;</span> Terminal</h1>
  <p>Sign in to access the web terminal</p>
  <div class="error" id="error">Invalid username or password</div>
  <form id="form">
    <label for="username">Username</label>
    <input type="text" id="username" name="username" autocomplete="username" autofocus required>
    <label for="password">Password</label>
    <input type="password" id="password" name="password" autocomplete="current-password" required>
    <button type="submit">Sign In</button>
  </form>
</div>
<script>
document.getElementById('form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const err = document.getElementById('error');
  err.style.display = 'none';
  const res = await fetch('/api/login', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({
      username: document.getElementById('username').value,
      password: document.getElementById('password').value
    })
  });
  if (res.ok) {
    // A stale outer SPA can outlive an auth-service restart while a newly
    // opened terminal iframe is redirected here. Refresh that same-origin
    // parent so it receives the new cookie and ttyd port. Cross-origin peers
    // intentionally remain framed and navigate only their own login page.
    try {
      if (window.parent !== window && window.parent.location.origin === window.location.origin) {
        window.parent.location.replace('/');
        return;
      }
    } catch (e2) {}
    window.location.replace('/');
  } else {
    try {
      const data = await res.json();
      if (data && data.error) err.textContent = data.error;
    } catch (e2) {}
    err.style.display = 'block';
  }
});
</script>
</body>
</html>"""

TERM_HOOK_JS = r"""// ttyd term hook (injected by nginx into /ut/... HTML)
(function () {
  function looksLikeTerminal(obj) {
    return !!obj && (
      typeof obj.scrollLines === 'function' ||
      typeof obj.write === 'function' ||
      typeof obj.paste === 'function' ||
      typeof obj.open === 'function'
    ) && (
      typeof obj.loadAddon === 'function' ||
      typeof obj.onData === 'function' ||
      typeof obj.scrollLines === 'function' ||
      !!obj._core
    );
  }

  function findTerminalObject(win) {
    try {
      const direct = [
        win.term, win.terminal, win.xterm,
        win.app && win.app.term,
        win.app && win.app.terminal,
        win.ttyd && win.ttyd.term,
      ];
      for (const c of direct) {
        if (looksLikeTerminal(c)) return c;
      }

      const keys = Object.getOwnPropertyNames(win);
      for (const key of keys) {
        let v;
        try { v = win[key]; } catch (e) { continue; }
        if (looksLikeTerminal(v)) return v;
        if (v && typeof v === 'object') {
          try {
            if (looksLikeTerminal(v.term)) return v.term;
            if (looksLikeTerminal(v.terminal)) return v.terminal;
          } catch (e2) {}
        }
      }
    } catch (e3) {}
    return null;
  }

  function expose() {
    const t = findTerminalObject(window);
    if (!t) return false;
    window.term = t;
    window.terminal = t;
    window.xterm = t;
    return true;
  }

  if (!expose()) {
    let n = 0;
    const iv = setInterval(() => {
      n++;
      if (expose() || n > 60) clearInterval(iv);
    }, 200);
  }

  // Force xterm.js to bypass mouse reporting for click/drag events so that
  // native text selection works, while leaving wheel events untouched so
  // tmux mouse scroll keeps working.  xterm.js skips mouse reporting when
  // it sees shiftKey === true on the event.
  //
  // Since tmux "mouse on" activates DECSET mouse tracking, we always fake
  // shiftKey for click/drag events to ensure text selection works in tmux.
  // Hold Alt (Option on Mac) to temporarily bypass and send mouse events
  // to TUI apps (htop, vim, etc.) that need mouse interaction.

  // ------------------------------------------------------------------
  // Mobile touch scrollback. On phones/tablets tmux's "mouse on" turns
  // single-finger drags into mouse-selection events, so the browser
  // never gets to scroll the xterm viewport. Translate single-touch
  // vertical drags into synthetic WheelEvent dispatches on the xterm
  // element so touches go through the same pipeline as a desktop mouse
  // wheel: xterm forwards as an SGR mouse escape to tmux when mouse
  // reporting is on, or scrolls local scrollback when it's off. Capture
  // phase + preventDefault on every single-touch touchmove suppresses
  // synthetic mouse events that would otherwise activate selection.
  // Multi-touch and plain taps are left alone (synthetic click still
  // fires for tap-to-focus).
  // ------------------------------------------------------------------
  function _termElement(term) {
    try {
      if (term && term.element) return term.element;
      if (term && term._core && term._core.element) return term._core.element;
    } catch (e) {}
    return document.querySelector('.xterm') || document.body;
  }
  function _sendWheel(dyPx) {
    var el = _termElement(window.term);
    if (!el || typeof WheelEvent === 'undefined') return false;
    try {
      el.dispatchEvent(new WheelEvent('wheel', {
        bubbles: true, cancelable: true,
        clientX: 0, clientY: 0,
        deltaX: 0, deltaY: dyPx, deltaMode: 0
      }));
      return true;
    } catch (e) { return false; }
  }
  var _touchY = null;
  var _wheelAccum = 0;
  var _touchActive = false;
  document.addEventListener('touchstart', function (e) {
    if (e.touches && e.touches.length === 1) {
      _touchY = e.touches[0].clientY;
      _wheelAccum = 0;
      _touchActive = true;
    } else {
      _touchY = null;
      _touchActive = false;
    }
  }, { passive: true, capture: true });
  document.addEventListener('touchmove', function (e) {
    if (_touchY === null || !e.touches || e.touches.length !== 1) return;
    var y = e.touches[0].clientY;
    _wheelAccum += (_touchY - y);
    _touchY = y;
    // Batch tiny touch samples until we have a meaningful pixel delta;
    // xterm internally converts deltaY → lines and forwards to tmux.
    if (Math.abs(_wheelAccum) >= 12) {
      _sendWheel(_wheelAccum);
      _wheelAccum = 0;
    }
    // Always preventDefault for single-finger drags so synthetic mouse
    // events don't fire and trigger xterm selection / tmux mouse drag.
    try { e.preventDefault(); } catch (err) {}
  }, { passive: false, capture: true });
  function _endTouch() {
    _touchY = null;
    _wheelAccum = 0;
    // Hold the active flag briefly so the synthetic mouseup/click from
    // a tap doesn't get its shiftKey faked by the mouse handler below.
    setTimeout(function () { _touchActive = false; }, 500);
  }
  document.addEventListener('touchend', _endTouch, { passive: true, capture: true });
  document.addEventListener('touchcancel', _endTouch, { passive: true, capture: true });

  // Force xterm.js to bypass mouse reporting for click/drag events so that
  // native text selection works, while leaving wheel events untouched so
  // tmux mouse scroll keeps working. xterm.js skips mouse reporting when
  // it sees shiftKey === true on the event. Hold Alt to bypass (lets TUI
  // apps see real mouse). While a touch sequence is active we skip the
  // fake so synthetic mouse events from touch don't start selection.
  ['mousedown', 'mousemove', 'mouseup', 'click', 'dblclick'].forEach(function (t) {
    document.addEventListener(t, function (e) {
      if (_touchActive) return;
      if (!e.shiftKey && !e.altKey) {
        Object.defineProperty(e, 'shiftKey', { get: function () { return true; } });
      }
    }, true);
  });

  // --- WebSocket Keepalive & Auto-Reconnect ---
  function _reloadTerm() {
    try {
      window.onbeforeunload = null;
      if (window.document) window.document.onbeforeunload = null;
      window.addEventListener('beforeunload', function (e) {
        try { e.stopImmediatePropagation(); e.stopPropagation(); } catch (err) {}
      }, true);
    } catch (e) {}
    try {
      var u = new URL(window.location.href);
      u.searchParams.set('_t', String(Date.now()));
      window.location.replace(u.toString());
    } catch (e) {
      window.location.reload();
    }
  }

  // Hook WebSocket to send periodic heartbeat and track status
  try {
    var OrigWebSocket = window.WebSocket;
    if (OrigWebSocket) {
      window.WebSocket = function (url, protocols) {
        var ws = (protocols !== undefined) ? new OrigWebSocket(url, protocols) : new OrigWebSocket(url);
        window._activeTermWs = ws;
        var hbInterval = null;

        function startHb() {
          stopHb();
          // Heartbeat every 25s to keep Cloudflare 100s idle timeout alive
          hbInterval = setInterval(function () {
            if (ws.readyState === 1 /* OPEN */) {
              try {
                // Opcode '3' (RESUME) is flow control in ttyd — harmless no-op that keeps socket active
                ws.send('3');
              } catch (err) {}
            } else if (ws.readyState > 1) {
              stopHb();
            }
          }, 25000);
        }

        function stopHb() {
          if (hbInterval) { clearInterval(hbInterval); hbInterval = null; }
        }

        ws.addEventListener('open', startHb);
        ws.addEventListener('close', function () {
          stopHb();
          _attachOverlayClickHandler();
        });
        ws.addEventListener('error', function () {
          stopHb();
          _attachOverlayClickHandler();
        });

        return ws;
      };
      window.WebSocket.prototype = OrigWebSocket.prototype;
      window.WebSocket.CONNECTING = OrigWebSocket.CONNECTING;
      window.WebSocket.OPEN = OrigWebSocket.OPEN;
      window.WebSocket.CLOSING = OrigWebSocket.CLOSING;
      window.WebSocket.CLOSED = OrigWebSocket.CLOSED;
    }
  } catch (e) {}

  // Make "Press ⏎ to Reconnect" or "Connection Closed" overlay clickable
  function _attachOverlayClickHandler() {
    var checkCount = 0;
    var timer = setInterval(function () {
      checkCount++;
      var el = document.querySelector('.xterm');
      if (el) {
        var divs = el.querySelectorAll('div');
        for (var i = 0; i < divs.length; i++) {
          var d = divs[i];
          if (d.textContent && (d.textContent.indexOf('Reconnect') !== -1 || d.textContent.indexOf('Closed') !== -1)) {
            d.style.cursor = 'pointer';
            d.title = 'Click to reconnect';
            if (!d._hasClickHook) {
              d._hasClickHook = true;
              d.addEventListener('click', function (e) {
                e.stopPropagation();
                e.preventDefault();
                _reloadTerm();
              });
            }
          }
        }
      }
      if (checkCount > 30) clearInterval(timer);
    }, 200);
  }

  // Also listen for parent window reconnect message
  window.addEventListener('message', function (e) {
    if (e.data && e.data.action === 'reconnect') {
      _reloadTerm();
    }
  });

  // Auto-reconnect when tab/device becomes visible again if WebSocket dropped
  document.addEventListener('visibilitychange', function () {
    if (document.visibilityState === 'visible') {
      if (window._activeTermWs && (window._activeTermWs.readyState === 2 || window._activeTermWs.readyState === 3)) {
        _reloadTerm();
      }
    }
  });
})();
"""

APP_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover, interactive-widget=resizes-content">
__PWA_HEAD__
<title>Web Terminal</title>
<style>
  * { margin: 0; padding: 0; box-sizing: border-box; }
  html { height: 100%; }
  body {
    background: #1a1a2e;
    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
    position: fixed;
    inset: 0;
    overflow: hidden;
    display: flex;
    flex-direction: column;
  }

  /* Navbar */
  .navbar {
    height: 42px;
    flex-shrink: 0;
    background: #16213e;
    border-bottom: 1px solid #0f3460;
    display: flex;
    align-items: center;
    padding: 0 12px;
    gap: 8px;
    position: relative;
    z-index: 100;
  }
  .navbar .title {
    color: #e2e2e2;
    font-size: 14px;
    font-weight: 600;
    margin-right: 8px;
    display: flex;
    align-items: center;
    gap: 6px;
    flex-shrink: 0;
  }
  .navbar .title span { color: #e94560; }
  .nav-sep {
    width: 1px;
    height: 20px;
    background: #1a4a7a;
    margin: 0 4px;
    flex-shrink: 0;
  }
  .nav-btn {
    background: none;
    border: 1px solid transparent;
    color: #9a9abf;
    font-size: 12px;
    padding: 4px 10px;
    border-radius: 6px;
    cursor: pointer;
    transition: all 0.15s;
    display: flex;
    align-items: center;
    gap: 5px;
    white-space: nowrap;
    flex-shrink: 0;
  }
  .nav-btn:hover { background: #0f3460; color: #e2e2e2; }
  .quick-font-readout {
    cursor: default;
    min-width: 42px;
    justify-content: center;
    pointer-events: none;
  }
  .nav-btn.active { background: #0f3460; border-color: #1a4a7a; color: #e2e2e2; }
  .new-tab-launcher {
    position: relative;
    display: flex;
    align-items: center;
    flex-shrink: 0;
  }
  .new-tab-launcher > .nav-btn:first-child {
    border-radius: 6px 0 0 6px;
    padding-right: 8px;
  }
  .new-tab-caret {
    border-radius: 0 6px 6px 0;
    border-left-color: #1a4a7a;
    padding: 4px 6px;
  }
  .remote-tab-menu {
    display: none;
    position: absolute;
    top: calc(100% + 8px);
    left: 0;
    min-width: 250px;
    max-width: min(360px, 90vw);
    max-height: min(70vh, 560px);
    overflow-y: auto;
    padding: 6px;
    background: #16213e;
    border: 1px solid #0f3460;
    border-radius: 8px;
    box-shadow: 0 10px 28px rgba(0,0,0,0.5);
    z-index: 130;
  }
  .remote-tab-menu.open { display: block; }
  .remote-tab-filter {
    position: sticky; top: -6px; z-index: 1;
    margin: -6px -6px 4px; padding: 6px;
    background: #16213e; border-bottom: 1px solid #0f3460;
  }
  .remote-tab-filter input {
    width: 100%; box-sizing: border-box;
    padding: 6px 8px; font-size: 13px;
    color: #d4d4ea; background: #0f172f;
    border: 1px solid #0f3460; border-radius: 5px;
    outline: none;
  }
  .remote-tab-filter input:focus { border-color: #2d5fa8; }
  .remote-tab-filter input::placeholder { color: #6a6a8e; }
  .remote-tab-item {
    display: block;
    width: 100%;
    border: 0;
    background: transparent;
    color: #d4d4ea;
    padding: 8px 10px;
    border-radius: 5px;
    cursor: pointer;
    text-align: left;
    font-size: 13px;
    text-decoration: none;
  }
  .remote-tab-item:hover { background: #0f3460; }
  .remote-tab-item small { display: block; color: #7a7a9e; margin-top: 2px; overflow-wrap: anywhere; }
  .remote-tab-item:disabled { cursor: default; opacity: 0.45; }
  .remote-tab-item:disabled:hover { background: transparent; }
  .remote-server-group { padding: 4px 0; }
  .remote-server-group + .remote-server-group { border-top: 1px solid #0f3460; }
  .remote-server-title { display: block; padding: 6px 10px 3px; color: #f0f0fa; font-size: 13px; font-weight: 600; }
  .remote-server-title small { display: block; color: #7a7a9e; margin-top: 2px; font-weight: 400; }
  .remote-server-action { padding-left: 18px; }
  .server-dot {
    display: inline-block; width: 8px; height: 8px; border-radius: 50%;
    margin-right: 7px; vertical-align: middle; flex-shrink: 0;
    background: #4a4a6a; transition: background 0.2s;
  }
  .server-dot.up { background: #3fb950; box-shadow: 0 0 5px rgba(63,185,80,0.65); }
  .server-dot.down { background: #f85149; }
  .server-dot.unknown { background: #4a4a6a; }
  .server-dot.pending { background: #d29922; animation: dot-pulse 1.1s ease-in-out infinite; }
  @keyframes dot-pulse { 50% { opacity: 0.35; } }
  .remote-tab-empty { color: #7a7a9e; font-size: 12px; padding: 10px; }
  .nav-right { margin-left: auto; display: flex; align-items: center; gap: 6px; flex-shrink: 0; }

  /* Tab bar */
  .tab-bar {
    height: 32px;
    flex-shrink: 0;
    background: #111a30;
    display: flex;
    align-items: stretch;
    padding: 0 4px;
    gap: 2px;
    overflow-x: auto;
    overflow-y: hidden;
  }
  .tab-bar::-webkit-scrollbar { height: 0; }
  .tab {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 0 12px;
    font-size: 12px;
    color: #7a7a9e;
    background: transparent;
    border: none;
    border-bottom: 2px solid transparent;
    cursor: pointer;
    transition: all 0.15s;
    white-space: nowrap;
    flex-shrink: 0;
  }
  .tab:hover { color: #b0b0d0; background: rgba(255,255,255,0.03); }
  @media (min-width: 1024px) and (any-pointer: fine) {
    .tab { cursor: grab; -webkit-user-select: none; user-select: none; }
    .tab .tab-close { cursor: pointer; }
  }
  body.tab-splitting, body.tab-splitting * { cursor: grabbing !important; user-select: none; }
  body.tab-splitting iframe { pointer-events: none; }
  .tab.dragging { color: #fff; background: #234469; }
  .tab-split-preview {
    position: absolute;
    z-index: 6;
    pointer-events: none;
    display: grid;
    place-items: center;
    background: rgba(64, 144, 255, 0.19);
    box-shadow: inset 0 0 0 2px #74b8ff;
    border-radius: 6px;
  }
  .tab-split-preview[hidden] { display: none; }
  .tab-split-preview span {
    padding: 8px 14px;
    border: 1px solid #609de0;
    border-radius: 7px;
    background: #132a49;
    color: #eff7ff;
    box-shadow: 0 3px 12px rgba(0,0,0,0.3);
    font-size: 13px;
    font-weight: 600;
  }
  .tab.active {
    color: #e2e2e2;
    border-bottom-color: #e94560;
    background: rgba(233,69,96,0.08);
  }
  .tab .tab-close {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 16px;
    height: 16px;
    border-radius: 3px;
    font-size: 14px;
    line-height: 1;
    color: #555;
    transition: all 0.15s;
  }
  .tab .tab-close:hover { background: rgba(233,69,96,0.3); color: #e94560; }
  /* Inactive tabs cut long labels with "..."; their tooltip has the full
     text. The active tab shows its whole label, capped only so one huge
     command cannot push every other tab out of reach. */
  .tab .tab-label {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    max-width: 160px;
  }
  .tab.active .tab-label { max-width: 70vw; }
  @media (max-width: 600px) {
    .tab .tab-label { max-width: 110px; }
    .tab.active .tab-label { max-width: 70vw; }
  }
  .tab-add {
    display: flex;
    align-items: center;
    justify-content: center;
    width: 28px;
    flex-shrink: 0;
    font-size: 16px;
    color: #555;
    background: none;
    border: none;
    cursor: pointer;
    transition: color 0.15s;
  }
  .tab-add:hover { color: #e94560; }

  /* Settings Panel */
  .settings-panel {
    display: none;
    position: absolute;
    top: 42px;
    left: 0;
    right: 0;
    background: #16213e;
    border-bottom: 1px solid #0f3460;
    padding: 14px 16px;
    z-index: 99;
    box-shadow: 0 8px 24px rgba(0,0,0,0.4);
  }
  .settings-panel.open { display: flex; flex-wrap: wrap; gap: 16px; }
  .setting-group {
    display: flex;
    flex-direction: column;
    gap: 4px;
    min-width: 140px;
  }
  .setting-group label {
    color: #7a7a9e;
    font-size: 11px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.5px;
  }
  .setting-group select,
  .setting-group input[type="number"],
  .setting-group input[type="text"],
  .setting-group input[type="color"] {
    background: #0f3460;
    border: 1px solid #1a4a7a;
    color: #e2e2e2;
    font-size: 13px;
    padding: 5px 8px;
    border-radius: 6px;
    outline: none;
  }
  .setting-group input[type="color"] {
    width: 60px;
    height: 30px;
    padding: 2px;
    cursor: pointer;
  }
  .setting-group select { cursor: pointer; }
  .setting-group select:focus,
  .setting-group input:focus { border-color: #e94560; }
  .setting-row {
    display: flex;
    align-items: center;
    gap: 6px;
  }
  .toggle { position: relative; width: 36px; height: 20px; flex-shrink: 0; }
  .toggle input { opacity: 0; width: 0; height: 0; }
  .toggle .slider {
    position: absolute; inset: 0;
    background: #0f3460; border-radius: 10px; cursor: pointer; transition: 0.2s;
  }
  .toggle .slider:before {
    content: ""; position: absolute; height: 14px; width: 14px;
    left: 3px; bottom: 3px; background: #7a7a9e; border-radius: 50%; transition: 0.2s;
  }
  .toggle input:checked + .slider { background: #e94560; }
  .toggle input:checked + .slider:before { transform: translateX(16px); background: #fff; }
  .theme-chips { display: flex; gap: 4px; flex-wrap: wrap; }
  .theme-chip {
    padding: 3px 8px;
    font-size: 11px;
    border-radius: 4px;
    border: 1px solid #1a4a7a;
    background: #0f3460;
    color: #9a9abf;
    cursor: pointer;
    transition: 0.15s;
  }
  .theme-chip:hover, .theme-chip.active { border-color: #e94560; color: #e2e2e2; }
  .apply-btn {
    background: #e94560;
    color: #fff;
    border: none;
    padding: 6px 16px;
    border-radius: 6px;
    font-size: 13px;
    font-weight: 600;
    cursor: pointer;
    align-self: flex-end;
    margin-left: auto;
  }
  .apply-btn:hover { background: #c73652; }

  /* Hamburger menu (mobile) */
  .hamburger {
    display: none;
    background: none;
    border: none;
    color: #9a9abf;
    font-size: 20px;
    cursor: pointer;
    padding: 4px 8px;
    margin-left: auto;
    line-height: 1;
  }
  .hamburger:hover { color: #e2e2e2; }
  .nav-dropdown {
    display: none;
    position: absolute;
    top: 42px;
    right: 0;
    background: #16213e;
    border: 1px solid #0f3460;
    border-radius: 0 0 8px 8px;
    padding: 8px;
    z-index: 101;
    box-shadow: 0 8px 24px rgba(0,0,0,0.4);
    flex-direction: column;
    gap: 4px;
    min-width: 160px;
  }
  .nav-dropdown.open { display: flex; }
  .nav-dropdown .nav-btn { width: 100%; justify-content: flex-start; padding: 8px 12px; font-size: 13px; }

  /* Special keys toolbar (mobile/touch) */
  .special-keys {
    display: none;
    height: 36px;
    flex-shrink: 0;
    background: #111a30;
    border-bottom: 1px solid #0f3460;
    overflow-x: auto;
    overflow-y: hidden;
    white-space: nowrap;
    padding: 2px 4px;
    gap: 3px;
    align-items: center;
    -webkit-overflow-scrolling: touch;
  }
  .special-keys::-webkit-scrollbar { height: 0; }
  .skey {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    min-width: 36px;
    height: 28px;
    padding: 0 8px;
    background: #1a2744;
    border: 1px solid #1a4a7a;
    border-radius: 5px;
    color: #9a9abf;
    font-size: 12px;
    font-family: monospace;
    cursor: pointer;
    flex-shrink: 0;
    user-select: none;
    -webkit-user-select: none;
    touch-action: manipulation;
    transition: all 0.1s;
  }
  .skey:active { background: #0f3460; transform: scale(0.95); }
  .skey.active { background: #e94560; color: #fff; border-color: #e94560; }
  .skey-sep { width: 1px; height: 20px; background: #1a4a7a; flex-shrink: 0; }

  /* Main area (flex row: file panel + terminal) */
  .main-area {
    flex: 1;
    display: flex;
    flex-direction: row;
    min-height: 0;
  }

  /* File panel */
  .file-panel {
    display: none;
    width: 300px;
    flex-shrink: 0;
    background: #16213e;
    border-right: 1px solid #0f3460;
    flex-direction: column;
    overflow: hidden;
    z-index: 10;
    position: relative;
    min-width: 200px;
    max-width: 80vw;
  }
  .file-panel.open { display: flex; }
  .file-panel.fp-fullscreen {
    position: fixed;
    inset: 0;
    top: 0;
    width: 100% !important;
    max-width: 100vw !important;
    z-index: 150;
    border-right: none;
  }
  .fp-resize-handle {
    position: absolute;
    top: 0;
    right: -3px;
    width: 6px;
    height: 100%;
    cursor: col-resize;
    z-index: 20;
    background: transparent;
  }
  .fp-resize-handle:hover,
  .fp-resize-handle.active {
    background: #1a4a7a;
  }
  .fp-header {
    display: flex;
    align-items: center;
    padding: 8px 10px;
    gap: 6px;
    border-bottom: 1px solid #0f3460;
    flex-shrink: 0;
  }
  .fp-header .fp-title {
    color: #e2e2e2;
    font-size: 13px;
    font-weight: 600;
    flex: 1;
  }
  .fp-btn {
    background: none;
    border: 1px solid #1a4a7a;
    color: #9a9abf;
    font-size: 12px;
    padding: 3px 8px;
    border-radius: 5px;
    cursor: pointer;
    transition: all 0.15s;
    white-space: nowrap;
  }
  .fp-btn:hover { background: #0f3460; color: #e2e2e2; }
  .fp-recent-wrap { position: relative; display: inline-block; }
  .fp-recent-drop {
    display: none;
    position: absolute;
    top: 100%;
    right: 0;
    margin-top: 4px;
    min-width: 220px;
    max-width: 350px;
    background: #16213e;
    border: 1px solid #1a4a7a;
    border-radius: 6px;
    box-shadow: 0 4px 16px rgba(0,0,0,0.5);
    z-index: 200;
    max-height: 300px;
    overflow-y: auto;
  }
  .fp-recent-drop.open { display: block; }
  .fp-recent-item {
    display: block;
    width: 100%;
    padding: 7px 10px;
    background: none;
    border: none;
    color: #c0c0e0;
    font-size: 12px;
    text-align: left;
    cursor: pointer;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .fp-recent-item:hover { background: #0f3460; color: #fff; }
  .fp-recent-empty {
    padding: 10px;
    color: #666;
    font-size: 12px;
    text-align: center;
  }
  .fp-breadcrumbs {
    display: flex;
    align-items: center;
    padding: 6px 10px;
    gap: 2px;
    font-size: 12px;
    color: #7a7a9e;
    border-bottom: 1px solid #0f3460;
    flex-shrink: 0;
    overflow-x: auto;
    white-space: nowrap;
  }
  .fp-breadcrumbs::-webkit-scrollbar { height: 0; }
  .fp-breadcrumbs { cursor: text; }
  .fp-path-input {
    display: none;
    width: 100%;
    box-sizing: border-box;
    padding: 5px 10px;
    font-size: 12px;
    font-family: inherit;
    color: #e2e2e2;
    background: #0a1929;
    border: none;
    border-bottom: 1px solid #1a6aff;
    outline: none;
    flex-shrink: 0;
  }
  .fp-path-input::placeholder { color: #3a3a5a; }
  .fp-crumb {
    color: #9a9abf;
    cursor: pointer;
    padding: 1px 3px;
    border-radius: 3px;
    transition: 0.15s;
    flex-shrink: 0;
  }
  .fp-crumb:hover { color: #e2e2e2; background: #0f3460; }
  .fp-list {
    flex: 1;
    overflow-y: auto;
    overflow-x: hidden;
  }
  .fp-list::-webkit-scrollbar { width: 6px; }
  .fp-list::-webkit-scrollbar-thumb { background: #1a4a7a; border-radius: 3px; }
  .fp-item {
    display: flex;
    align-items: center;
    padding: 5px 10px;
    gap: 8px;
    cursor: pointer;
    transition: background 0.1s;
    position: relative;
    font-size: 13px;
    color: #c0c0e0;
  }
  .fp-item:hover { background: rgba(255,255,255,0.04); }
  .fp-item-icon { flex-shrink: 0; font-size: 15px; width: 20px; text-align: center; }
  .fp-item-name { flex: 1; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .fp-item-size { color: #5a5a7a; font-size: 11px; flex-shrink: 0; }
  .fp-item-actions {
    display: none;
    gap: 2px;
    flex-shrink: 0;
  }
  .fp-item:hover .fp-item-actions { display: flex; }
  .fp-act {
    background: none;
    border: none;
    color: #7a7a9e;
    font-size: 14px;
    cursor: pointer;
    padding: 2px 4px;
    border-radius: 3px;
    line-height: 1;
    transition: 0.15s;
  }
  .fp-act:hover { color: #e2e2e2; background: #0f3460; }

  /* Sort bar */
  .fp-sort-bar {
    display: flex;
    align-items: center;
    padding: 4px 10px;
    gap: 2px;
    border-bottom: 1px solid #0f3460;
    flex-shrink: 0;
  }
  .fp-sort-btn {
    background: none;
    border: none;
    color: #5a5a7a;
    font-size: 11px;
    padding: 2px 6px;
    border-radius: 3px;
    cursor: pointer;
    transition: 0.15s;
    white-space: nowrap;
  }
  .fp-sort-btn:hover { color: #9a9abf; }
  .fp-sort-btn.active { color: #e2e2e2; background: #0f3460; }
  .fp-item-date { color: #5a5a7a; font-size: 11px; flex-shrink: 0; }

  /* File preview modal */
  .fp-modal-overlay {
    display: none;
    position: fixed;
    z-index: 200;
    pointer-events: none;
    inset: 0;
  }
  .fp-modal-overlay.open { display: flex; align-items: center; justify-content: center; }
  .fp-modal {
    pointer-events: auto;
    background: #16213e;
    border: 1px solid #0f3460;
    border-radius: 10px;
    width: 700px;
    max-width: 95vw;
    max-height: 95vh;
    min-width: 320px;
    min-height: 200px;
    display: flex;
    flex-direction: column;
    box-shadow: 0 20px 60px rgba(0,0,0,0.5);
    resize: both;
    overflow: hidden;
    position: relative;
  }
  .fp-modal-overlay.fp-fullscreen .fp-modal {
    width: 100vw !important;
    height: 100vh !important;
    max-width: 100vw;
    max-height: 100vh;
    border-radius: 0;
    resize: none;
  }
  .fp-modal-overlay.fp-dragging .fp-modal,
  .fp-modal-overlay.fp-dragged .fp-modal {
    position: fixed;
  }
  .fp-modal-header {
    display: flex;
    align-items: center;
    padding: 10px 14px;
    border-bottom: 1px solid #0f3460;
    gap: 8px;
    cursor: grab;
    user-select: none;
  }
  .fp-modal-header:active { cursor: grabbing; }
  .fp-modal-header .fp-modal-title {
    flex: 1;
    color: #e2e2e2;
    font-size: 14px;
    font-weight: 600;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .fp-modal-body {
    flex: 1;
    overflow: auto;
    padding: 12px 14px;
  }
  .fp-modal-body pre {
    color: #c0c0e0;
    font-size: 13px;
    font-family: 'Menlo', 'Monaco', 'Consolas', monospace;
    white-space: pre-wrap;
    word-break: break-all;
    margin: 0;
  }
  .fp-modal-body .fp-modal-note {
    color: #9a9abf;
    font-size: 13px;
    margin-bottom: 10px;
    display: none;
  }
  .fp-modal-body textarea {
    display: none;
    width: 100%;
    min-height: 380px;
    background: #0f3460;
    border: 1px solid #1a4a7a;
    border-radius: 8px;
    color: #e2e2e2;
    font-size: 13px;
    font-family: 'Menlo', 'Monaco', 'Consolas', monospace;
    line-height: 1.45;
    padding: 10px 12px;
    outline: none;
    resize: vertical;
  }
  .fp-modal-body textarea:focus { border-color: #e94560; }
  .fp-modal-md-render {
    display: none;
    color: #c9d1d9;
    font-size: 14px;
    line-height: 1.7;
    word-wrap: break-word;
    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Helvetica, Arial, sans-serif;
  }
  .fp-modal-md-render h1, .fp-modal-md-render h2, .fp-modal-md-render h3,
  .fp-modal-md-render h4, .fp-modal-md-render h5, .fp-modal-md-render h6 {
    color: #e6edf3; margin: 24px 0 16px 0; font-weight: 600; line-height: 1.25;
  }
  .fp-modal-md-render h1 { font-size: 2em; border-bottom: 1px solid #30363d; padding-bottom: 0.3em; }
  .fp-modal-md-render h2 { font-size: 1.5em; border-bottom: 1px solid #30363d; padding-bottom: 0.3em; }
  .fp-modal-md-render h3 { font-size: 1.25em; }
  .fp-modal-md-render h4 { font-size: 1em; }
  .fp-modal-md-render p { margin: 0 0 16px 0; }
  .fp-modal-md-render ul, .fp-modal-md-render ol { padding-left: 2em; margin: 0 0 16px 0; }
  .fp-modal-md-render li { margin: 4px 0; }
  .fp-modal-md-render li > p { margin: 0; }
  .fp-modal-md-render code {
    background: rgba(110,118,129,0.4); padding: 0.2em 0.4em; border-radius: 6px;
    font-family: 'SFMono-Regular','Menlo','Monaco','Consolas','Liberation Mono',monospace;
    font-size: 85%;
  }
  .fp-modal-md-render pre {
    background: #161b22; border: 1px solid #30363d; border-radius: 6px;
    padding: 16px; overflow-x: auto; margin: 0 0 16px 0; line-height: 1.45;
  }
  .fp-modal-md-render pre code {
    background: none; padding: 0; font-size: 85%; border-radius: 0;
  }
  .fp-modal-md-render blockquote {
    border-left: 4px solid #3b82f6; padding: 0 16px; margin: 0 0 16px 0;
    color: #8b949e;
  }
  .fp-modal-md-render blockquote p { margin: 0; }
  .fp-modal-md-render a { color: #58a6ff; text-decoration: none; }
  .fp-modal-md-render a:hover { text-decoration: underline; }
  .fp-modal-md-render table { border-collapse: collapse; margin: 0 0 16px 0; width: auto; display: block; overflow-x: auto; }
  .fp-modal-md-render th, .fp-modal-md-render td {
    border: 1px solid #30363d; padding: 6px 13px;
  }
  .fp-modal-md-render th { background: #161b22; font-weight: 600; }
  .fp-modal-md-render tr:nth-child(even) td { background: rgba(110,118,129,0.1); }
  .fp-modal-md-render hr { border: none; border-top: 2px solid #30363d; margin: 24px 0; }
  .fp-modal-md-render img { max-width: 100%; border-radius: 6px; }
  .fp-modal-md-render svg { max-width: 100%; height: auto; margin: 8px 0; display: block; }
  .fp-modal-md-render pre.mermaid { background: none; border: none; padding: 0; text-align: center; }
  .fp-modal-md-render pre.mermaid svg { display: inline-block; }
  .fp-modal-md-render strong { color: #e6edf3; font-weight: 600; }
  .fp-modal-md-render em { font-style: italic; }
  .fp-modal-body .fp-modal-image,
  .fp-modal-body .fp-modal-video,
  .fp-modal-body .fp-modal-audio,
  .fp-modal-body .fp-modal-pdf {
    display: none;
    width: 100%;
    max-height: 60vh;
    border-radius: 8px;
    background: #0f3460;
    border: 1px solid #1a4a7a;
  }
  .fp-modal-body .fp-modal-image {
    object-fit: contain;
  }
  .fp-modal-body .fp-modal-pdf {
    height: 70vh;
  }
  .fp-modal-body .fp-modal-html {
    display: none;
    width: 100%;
    height: 70vh;
    border-radius: 8px;
    background: #fff;
    border: 1px solid #1a4a7a;
  }
  .toast {
    position: fixed;
    left: 50%;
    bottom: calc(70px + env(safe-area-inset-bottom, 0px));
    transform: translateX(-50%) translateY(16px);
    background: rgba(15,52,96,0.96);
    border: 1px solid #1a4a7a;
    color: #e2e2e2;
    font-size: 12px;
    padding: 7px 12px;
    border-radius: 999px;
    opacity: 0;
    pointer-events: none;
    transition: opacity 0.18s ease, transform 0.18s ease;
    z-index: 260;
    max-width: calc(100vw - 24px);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .toast.show {
    opacity: 1;
    transform: translateX(-50%) translateY(0);
  }
  .toast.error {
    background: rgba(128,25,46,0.96);
    border-color: #b53250;
  }

  /* Copy/select modal (mobile-friendly selection) */
  .copy-modal-overlay {
    display: none;
    position: fixed;
    inset: 0;
    background: rgba(0,0,0,0.6);
    z-index: 240;
    align-items: center;
    justify-content: center;
  }
  .copy-modal-overlay.open { display: flex; }
  .copy-modal {
    background: #16213e;
    border: 1px solid #0f3460;
    border-radius: 10px;
    width: 92%;
    max-width: 760px;
    max-height: 90vh;
    display: flex;
    flex-direction: column;
    box-shadow: 0 20px 60px rgba(0,0,0,0.5);
  }
  .copy-modal-header {
    display: flex;
    align-items: center;
    padding: 10px 14px;
    border-bottom: 1px solid #0f3460;
    gap: 8px;
  }
  .copy-modal-title {
    flex: 1;
    color: #e2e2e2;
    font-size: 14px;
    font-weight: 600;
  }
  .copy-modal-body {
    flex: 1;
    padding: 12px 14px;
    overflow: hidden;
    display: flex;
    flex-direction: column;
    gap: 10px;
  }
  .copy-modal-hint {
    color: #9a9abf;
    font-size: 12px;
    line-height: 1.35;
  }
  .copy-modal-body textarea {
    flex: 1;
    width: 100%;
    background: #0f3460;
    border: 1px solid #1a4a7a;
    border-radius: 8px;
    color: #e2e2e2;
    font-size: 12px;
    font-family: 'Menlo', 'Monaco', 'Consolas', monospace;
    line-height: 1.45;
    padding: 10px 12px;
    outline: none;
    resize: none;
    white-space: pre;
    user-select: text;
    -webkit-user-select: text;
  }
  .copy-modal-body textarea:focus { border-color: #e94560; }

  /* Dialog modal (replaces alert/confirm/prompt) */
  .dlg-overlay {
    display: none;
    position: fixed;
    inset: 0;
    background: rgba(0,0,0,0.6);
    z-index: 270;
    align-items: center;
    justify-content: center;
  }
  .dlg-overlay.open { display: flex; }
  .dlg {
    background: #16213e;
    border: 1px solid #0f3460;
    border-radius: 10px;
    width: 92%;
    max-width: 520px;
    max-height: 80vh;
    display: flex;
    flex-direction: column;
    box-shadow: 0 20px 60px rgba(0,0,0,0.5);
  }
  .dlg-header {
    display: flex;
    align-items: center;
    padding: 10px 14px;
    border-bottom: 1px solid #0f3460;
    gap: 8px;
  }
  .dlg-title {
    flex: 1;
    color: #e2e2e2;
    font-size: 14px;
    font-weight: 700;
  }
  .dlg-body {
    padding: 12px 14px;
    overflow: auto;
    color: #c0c0e0;
    font-size: 13px;
    line-height: 1.35;
    white-space: pre-wrap;
    word-break: break-word;
  }
  .dlg-input {
    margin: 0 14px 12px 14px;
    padding: 10px 12px;
    background: #0f3460;
    border: 1px solid #1a4a7a;
    border-radius: 8px;
    color: #e2e2e2;
    font-size: 13px;
    outline: none;
  }
  .dlg-input:focus { border-color: #e94560; }
  .dlg-actions {
    display: flex;
    justify-content: flex-end;
    gap: 8px;
    padding: 10px 14px 14px 14px;
    border-top: 1px solid #0f3460;
  }
  .dlg-btn {
    background: none;
    border: 1px solid #1a4a7a;
    color: #9a9abf;
    font-size: 12px;
    padding: 6px 10px;
    border-radius: 6px;
    cursor: pointer;
    transition: 0.15s;
    white-space: nowrap;
  }
  .dlg-btn:hover { background: #0f3460; color: #e2e2e2; }
  .dlg-btn.primary {
    background: #e94560;
    border-color: #e94560;
    color: #fff;
  }
  .dlg-btn.primary:hover { background: #c73652; border-color: #c73652; }
  .dlg-btn.danger {
    background: rgba(233,69,96,0.15);
    border-color: #e94560;
    color: #e94560;
  }
  .dlg-btn.danger:hover { background: rgba(233,69,96,0.25); }

  /* Drag-and-drop overlay */
  .fp-drop-overlay {
    display: none;
    position: absolute;
    inset: 0;
    background: rgba(233,69,96,0.15);
    border: 2px dashed #e94560;
    border-radius: 8px;
    z-index: 20;
    align-items: center;
    justify-content: center;
    color: #e94560;
    font-size: 16px;
    font-weight: 600;
    pointer-events: none;
  }
  .file-panel.dragover .fp-drop-overlay { display: flex; }

  /* Quick Commands panel */
  .qc-overlay {
    display: none;
    position: fixed;
    inset: 0;
    background: rgba(0,0,0,0.6);
    z-index: 200;
    align-items: center;
    justify-content: center;
  }
  .qc-overlay.open { display: flex; }
  .qc-modal {
    background: #16213e;
    border: 1px solid #0f3460;
    border-radius: 10px;
    width: 92%;
    max-width: 720px;
    max-height: 85vh;
    display: flex;
    flex-direction: column;
    box-shadow: 0 20px 60px rgba(0,0,0,0.5);
  }
  .qc-header {
    display: flex;
    align-items: center;
    padding: 10px 14px;
    border-bottom: 1px solid #0f3460;
    gap: 8px;
    flex-shrink: 0;
  }
  .qc-header-title {
    color: #e2e2e2;
    font-size: 14px;
    font-weight: 600;
    flex: 1;
  }
  .qc-toolbar {
    display: flex;
    align-items: center;
    padding: 8px 14px;
    gap: 6px;
    border-bottom: 1px solid #0f3460;
    flex-shrink: 0;
    flex-wrap: wrap;
  }
  .qc-search {
    flex: 1;
    min-width: 140px;
    background: #0f3460;
    border: 1px solid #1a4a7a;
    color: #e2e2e2;
    font-size: 13px;
    padding: 6px 10px;
    border-radius: 6px;
    outline: none;
  }
  .qc-search:focus { border-color: #e94560; }
  .qc-search::placeholder { color: #5a5a7a; }
  .qc-tags-bar {
    display: flex;
    align-items: center;
    padding: 4px 14px 6px;
    gap: 4px;
    flex-wrap: wrap;
    border-bottom: 1px solid #0f3460;
    flex-shrink: 0;
  }
  .qc-tags-bar:empty { display: none; padding: 0; border: none; }
  .qc-tag-chip {
    display: inline-flex;
    align-items: center;
    padding: 2px 8px;
    font-size: 11px;
    border-radius: 10px;
    border: 1px solid #1a4a7a;
    background: #0f3460;
    color: #9a9abf;
    cursor: pointer;
    transition: 0.15s;
    white-space: nowrap;
  }
  .qc-tag-chip:hover, .qc-tag-chip.active {
    border-color: #e94560;
    color: #e2e2e2;
    background: rgba(233,69,96,0.15);
  }
  .qc-list {
    flex: 1;
    overflow-y: auto;
    overflow-x: hidden;
    min-height: 0;
  }
  .qc-list::-webkit-scrollbar { width: 6px; }
  .qc-list::-webkit-scrollbar-thumb { background: #1a4a7a; border-radius: 3px; }
  .qc-empty {
    padding: 30px 20px;
    text-align: center;
    color: #5a5a7a;
    font-size: 13px;
  }
  .qc-item {
    display: flex;
    align-items: flex-start;
    padding: 8px 14px;
    gap: 10px;
    cursor: pointer;
    transition: background 0.1s;
    border-bottom: 1px solid rgba(15,52,96,0.5);
  }
  .qc-item:hover { background: rgba(255,255,255,0.04); }
  .qc-item-body { flex: 1; min-width: 0; }
  .qc-item-name {
    color: #e2e2e2;
    font-size: 13px;
    font-weight: 600;
    margin-bottom: 2px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .qc-item-cmd {
    color: #9a9abf;
    font-size: 12px;
    font-family: 'Menlo','Monaco','Consolas',monospace;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .qc-item-tags {
    display: flex;
    gap: 3px;
    margin-top: 3px;
    flex-wrap: wrap;
  }
  .qc-item-tag {
    font-size: 10px;
    padding: 1px 5px;
    border-radius: 8px;
    background: rgba(15,52,96,0.8);
    color: #7a7a9e;
    border: 1px solid #1a4a7a;
  }
  .qc-item-actions {
    display: flex;
    gap: 2px;
    flex-shrink: 0;
    align-items: center;
    padding-top: 2px;
  }
  .qc-item-actions .fp-act { font-size: 13px; }
  .qc-form {
    padding: 12px 14px;
    border-bottom: 1px solid #0f3460;
    flex-shrink: 0;
  }
  .qc-form-row {
    display: flex;
    gap: 8px;
    margin-bottom: 8px;
    align-items: flex-start;
  }
  .qc-form-row:last-child { margin-bottom: 0; }
  .qc-form label {
    color: #7a7a9e;
    font-size: 11px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.5px;
    min-width: 70px;
    padding-top: 7px;
    flex-shrink: 0;
  }
  .qc-form input[type="text"],
  .qc-form textarea {
    flex: 1;
    background: #0f3460;
    border: 1px solid #1a4a7a;
    color: #e2e2e2;
    font-size: 13px;
    padding: 6px 10px;
    border-radius: 6px;
    outline: none;
  }
  .qc-form textarea {
    font-family: 'Menlo','Monaco','Consolas',monospace;
    resize: vertical;
    min-height: 56px;
    line-height: 1.4;
  }
  .qc-form input:focus,
  .qc-form textarea:focus { border-color: #e94560; }
  .qc-form-actions {
    display: flex;
    gap: 6px;
    justify-content: flex-end;
  }

  /* Terminal container */
  .term-container {
    --pane-status-height: 24px;
    flex: 1;
    min-height: 0;
    min-width: 0;
    position: relative;
  }
  .term-container iframe {
    position: absolute;
    top: 0; left: 0;
    width: 100%;
    height: 100%;
    border: none;
    display: none;
  }
  .term-container iframe.active { display: block; }

  /* Split pane layout */
  .split-container {
    display: flex;
    width: 100%;
    height: 100%;
    min-height: 0;
    min-width: 0;
  }
  .split-container.split-h { flex-direction: row; }
  .split-container.split-v { flex-direction: column; }
  .split-pane {
    position: relative;
    min-height: 0;
    min-width: 0;
    overflow: hidden;
  }
  .split-pane > iframe {
    position: absolute;
    top: 0; left: 0;
    width: 100%;
    height: 100%;
    border: none;
  }
  .split-pane.split-focused { outline: 2px solid #e94560; outline-offset: -2px; z-index: 1; }
  .split-divider {
    flex-shrink: 0;
    background: #0f3460;
    position: relative;
    z-index: 5;
    transition: background 0.15s;
  }
  .split-divider:hover, .split-divider.dragging { background: #e94560; }
  .split-container.split-h > .split-divider {
    width: 4px;
    cursor: col-resize;
  }
  .split-container.split-v > .split-divider {
    height: 4px;
    cursor: row-resize;
  }
  .split-divider::after {
    content: '';
    position: absolute;
    top: 50%; left: 50%;
    transform: translate(-50%, -50%);
    border-radius: 2px;
    background: #7a7a9e;
  }
  .split-container.split-h > .split-divider::after { width: 2px; height: 32px; }
  .split-container.split-v > .split-divider::after { width: 32px; height: 2px; }
  /* The same position number appears in the tab strip and its pane footer. */
  .tab-number {
    display: inline-grid;
    place-items: center;
    min-width: 17px;
    height: 16px;
    padding: 0 4px;
    border-radius: 4px;
    background: #293957;
    color: #ced9ed;
    font: 600 11px/1 ui-monospace, monospace;
    flex: none;
  }
  .tab-bar:not(.split-mode) .tab-number { display: none; }
  .tab.active .tab-number, .split-pane-label.active .tab-number {
    color: #fff;
    background: #ba304e;
  }
  .split-pane-label {
    position: absolute;
    z-index: 3;
    height: var(--pane-status-height);
    display: flex;
    align-items: center;
    gap: 7px;
    padding: 0 10px;
    border: none;
    background: #111a30;
    color: #bac8df;
    font-family: inherit;
    font-size: 12px;
    font-weight: 500;
    overflow: hidden;
    white-space: nowrap;
    cursor: pointer;
  }
  .split-pane-label.active {
    background: #202a46;
    box-shadow: inset 3px 0 #e94560;
    color: #fff;
  }
  .split-pane-label:hover { background: #263859; }
  .split-pane-label:focus-visible { outline: 2px solid #74b8ff; outline-offset: -2px; }
  .split-pane-name { overflow: hidden; text-overflow: ellipsis; }
  .split-pane-slot {
    margin-left: auto;
    color: #9dadc9;
    font: 11px/1 ui-monospace, monospace;
  }

  /* Mobile responsive */
  @media (max-width: 600px) {
    .hamburger { display: block; }
    .nav-sep, .nav-hide-mobile { display: none !important; }
    .nav-right { display: none !important; }
    .navbar { padding: 0 8px; gap: 4px; }
    .special-keys { display: flex; }
    .file-panel {
      position: fixed;
      inset: 0;
      width: 100% !important;
      max-width: 100vw !important;
      z-index: 150;
      border-right: none;
    }
    .file-panel .fp-header {
      flex-wrap: wrap;
    }
    .fp-item-actions { display: flex; }

    /* Fullscreen copy modal on mobile for easier selection */
    .copy-modal {
      width: 100%;
      height: 100%;
      max-height: none;
      border-radius: 0;
    }
    .copy-modal-body textarea {
      font-size: 13px;
    }
  }
  /* Touch devices (tablets etc) */
  @media (pointer: coarse) {
    .special-keys { display: flex; }
    .fp-item-actions { display: flex; }
  }
</style>
</head>
<body>

<div class="navbar">
  <div class="title"><span>&#9611;</span> __USERNAME__</div>
  <div class="nav-sep"></div>
  <div class="new-tab-launcher">
    <button class="nav-btn" onclick="addTab()">&#43; New Tab</button>
    <button class="nav-btn new-tab-caret" id="remoteTabBtn" onclick="toggleRemoteTabMenu(event)"
      title="Connect to a remote server" aria-label="Remote server menu">&#9662;</button>
    <div class="remote-tab-menu" id="remoteTabMenu">
      <div class="remote-tab-filter" id="remoteTabFilterRow">
        <input type="text" id="remoteTabFilter" placeholder="Filter servers…" autocomplete="off"
          spellcheck="false" aria-label="Filter remote servers"
          oninput="renderRemoteTabMenu()" onkeydown="onRemoteFilterKey(event)">
      </div>
      <div id="remoteTabMenuBody">
        <div class="remote-tab-empty">Loading remote servers…</div>
      </div>
    </div>
  </div>
  <button class="nav-btn" id="sessionsBtn" onclick="openSessions()" title="Session list — bring a session to this device">&#9776; Sessions</button>
  <button class="nav-btn nav-hide-mobile" id="splitRightBtn" onclick="splitRight()" title="Split Right (Ctrl+Shift+\\)">&#9707; Split Right</button>
  <button class="nav-btn nav-hide-mobile" id="splitDownBtn" onclick="splitDown()" title="Split Down (Ctrl+Shift+-)">&#9707; Split Down</button>
  <button class="nav-btn nav-hide-mobile" id="unsplitBtn" onclick="unsplit()" title="Close Split Pane" style="display:none">&#9746; Unsplit</button>
  <button class="nav-btn" onclick="quickAdjustFontSize(-1)" title="Decrease Font Size">A-</button>
  <span class="nav-btn nav-hide-mobile quick-font-readout" id="quickFontSizeDisplay">15px</span>
  <button class="nav-btn" onclick="quickAdjustFontSize(1)" title="Increase Font Size">A+</button>
  <div class="nav-sep nav-hide-mobile"></div>
  <button class="nav-btn nav-hide-mobile" id="cmdsBtn" onclick="toggleQuickCommands()">&#9889; Commands</button>
  <button class="nav-btn nav-hide-mobile" id="filesBtn" onclick="toggleFilePanel()">&#128193; Files</button>
  <button class="nav-btn nav-hide-mobile" id="settingsBtn" onclick="toggleSettings()">&#9881; Settings</button>
  <button class="nav-btn nav-hide-mobile" id="themeBtn" onclick="toggleThemePanel()">&#9673; Themes</button>
  <button class="nav-btn nav-hide-mobile" onclick="fullscreen()">&#9974; Fullscreen</button>
  <button class="nav-btn nav-hide-mobile" onclick="addDesktopTab()">&#128421; Desktop</button>
  <button class="nav-btn nav-hide-mobile" onclick="reconnect()">&#8635; Reconnect</button>
  <button class="nav-btn nav-hide-mobile" onclick="showHelp()">&#10068; Help</button>
  <button class="nav-btn nav-hide-mobile" onclick="showAbout()" title="About this app">&#9432; About</button>
  <button class="hamburger" onclick="toggleHamburger()" aria-label="Menu">&#9776;</button>
  <div class="nav-dropdown" id="navDropdown">
    <button class="nav-btn nav-split-mobile" onclick="splitRight();toggleHamburger()" style="display:none">&#9707; Split Right</button>
    <button class="nav-btn nav-split-mobile" onclick="splitDown();toggleHamburger()" style="display:none">&#9707; Split Down</button>
    <button class="nav-btn nav-unsplit-mobile" onclick="unsplit();toggleHamburger()" style="display:none">&#9746; Unsplit</button>
    <button class="nav-btn" onclick="toggleQuickCommands();toggleHamburger()">&#9889; Commands</button>
    <button class="nav-btn" onclick="toggleFilePanel();toggleHamburger()">&#128193; Files</button>
    <button class="nav-btn" onclick="toggleSettings();toggleHamburger()">&#9881; Settings</button>
    <button class="nav-btn" onclick="toggleThemePanel();toggleHamburger()">&#9673; Themes</button>
    <button class="nav-btn" onclick="fullscreen();toggleHamburger()">&#9974; Fullscreen</button>
    <button class="nav-btn" onclick="addDesktopTab();toggleHamburger()">&#128421; Desktop</button>
    <button class="nav-btn" onclick="reconnect();toggleHamburger()">&#8635; Reconnect</button>
    <button class="nav-btn" onclick="showHelp();toggleHamburger()">&#10068; Help</button>
    <button class="nav-btn" onclick="showAbout();toggleHamburger()">&#9432; About</button>
    <button class="nav-btn" onclick="logout()" style="color:#e94560;">&#9211; Logout</button>
  </div>
  <div class="nav-right">
    <button class="nav-btn" onclick="logout()" style="color:#e94560;">&#9211; Logout</button>
  </div>
</div>

<div class="tab-bar" id="tabBar"></div>

<div class="special-keys" id="specialKeys">
  <button class="skey" data-action="copy">&#128203;</button>
  <button class="skey" data-key="Escape">Esc</button>
  <button class="skey" data-key="Tab">Tab</button>
  <div class="skey-sep"></div>
  <button class="skey" data-mod="ctrl" id="modCtrl">Ctrl</button>
  <button class="skey" data-mod="alt" id="modAlt">Alt</button>
  <div class="skey-sep"></div>
  <button class="skey" data-key="ArrowUp">&uarr;</button>
  <button class="skey" data-key="ArrowDown">&darr;</button>
  <button class="skey" data-key="ArrowLeft">&larr;</button>
  <button class="skey" data-key="ArrowRight">&rarr;</button>
  <div class="skey-sep"></div>
  <button class="skey" data-combo="ctrl+c">^C</button>
  <button class="skey" data-combo="ctrl+d">^D</button>
  <button class="skey" data-combo="ctrl+z">^Z</button>
  <button class="skey" data-combo="ctrl+l">^L</button>
  <div class="skey-sep"></div>
  <button class="skey" data-char="|">|</button>
  <button class="skey" data-char="~">~</button>
  <button class="skey" data-char="`">`</button>
  <button class="skey" data-char="-">-</button>
  <button class="skey" data-char="_">_</button>
  <button class="skey" data-char="/">/</button>
  <button class="skey" data-char="&#92;">&#92;</button>
</div>

<div class="settings-panel" id="settingsPanel">
  <div class="setting-group">
    <label>Font Size</label>
    <input type="number" id="fontSize" value="15" min="8" max="36" step="1">
  </div>
  <div class="setting-group">
    <label>Font Family</label>
    <select id="fontFamily">
      <option value="">Default (Courier)</option>
      <option value="Menlo">Menlo</option>
      <option value="Monaco">Monaco</option>
      <option value="Consolas">Consolas</option>
      <option value="Source Code Pro">Source Code Pro</option>
      <option value="Fira Code">Fira Code</option>
      <option value="JetBrains Mono">JetBrains Mono</option>
      <option value="IBM Plex Mono">IBM Plex Mono</option>
    </select>
  </div>
  <div class="setting-group">
    <label>Cursor Style</label>
    <select id="cursorStyle">
      <option value="block">Block</option>
      <option value="underline">Underline</option>
      <option value="bar">Bar</option>
    </select>
  </div>
  <div class="setting-group">
    <label>Cursor Blink</label>
    <div class="setting-row">
      <label class="toggle">
        <input type="checkbox" id="cursorBlink" checked>
        <span class="slider"></span>
      </label>
    </div>
  </div>
  <div class="setting-group">
    <label>Scrollback Lines</label>
    <input type="number" id="scrollback" value="10000" min="100" max="100000" step="1000">
  </div>
  <div class="setting-group">
    <label>Disable Leave Alert</label>
    <div class="setting-row">
      <label class="toggle">
        <input type="checkbox" id="disableLeaveAlert">
        <span class="slider"></span>
      </label>
    </div>
  </div>
  <div class="setting-group">
    <label>Browser Tab Title</label>
    <input type="text" id="titleTemplate" value="{tab} &mdash; Web Terminal" placeholder="{tab} &mdash; Web Terminal" spellcheck="false">
    <div style="color:#7a7a9e;font-size:11px;margin-top:4px;">Placeholders: <code>{tab}</code> active tab, <code>{user}</code>, <code>{host}</code>, <code>{count}</code> tab count.</div>
  </div>
  <div class="setting-group">
    <label>App Name (PWA)</label>
    <input type="text" id="pwaName" value="Web Terminal" placeholder="Web Terminal" spellcheck="false" maxlength="100">
    <div style="color:#7a7a9e;font-size:11px;margin-top:4px;">Name shown when installed to a home screen / desktop. Takes effect on next install or app refresh.</div>
  </div>
  <button class="apply-btn" onclick="applySettings()">Apply to All Tabs</button>
  <div style="flex-basis:100%;border-top:1px solid #0f3460;padding-top:14px;margin-top:4px;">
    <div style="display:flex;align-items:center;gap:10px;margin-bottom:10px;">
      <span style="color:#7a7a9e;font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:.5px;">API Tokens</span>
      <button class="fp-btn" onclick="apiTokenCreate()" style="font-size:12px;padding:3px 8px;">+ New Token</button>
    </div>
    <div id="apiTokenList" style="display:flex;flex-direction:column;gap:6px;max-height:200px;overflow-y:auto;"></div>
  </div>
</div>

<div class="settings-panel" id="themePanel">
  <div class="setting-group">
    <label>Preset Themes</label>
    <div class="theme-chips">
      <span class="theme-chip active" onclick="selectTheme('default')">Default Dark</span>
      <span class="theme-chip" onclick="selectTheme('light')">Light</span>
      <span class="theme-chip" onclick="selectTheme('monokai')">Monokai</span>
      <span class="theme-chip" onclick="selectTheme('solarized')">Solarized Dark</span>
      <span class="theme-chip" onclick="selectTheme('dracula')">Dracula</span>
      <span class="theme-chip" onclick="selectTheme('nord')">Nord</span>
      <span class="theme-chip" onclick="selectTheme('gruvbox')">Gruvbox</span>
      <span class="theme-chip" onclick="selectTheme('tokyonight')">Tokyo Night</span>
    </div>
  </div>
  <div class="setting-group">
    <label>Background</label>
    <input type="color" id="colorBg" value="#000000">
  </div>
  <div class="setting-group">
    <label>Foreground</label>
    <input type="color" id="colorFg" value="#ffffff">
  </div>
  <div class="setting-group">
    <label>Cursor</label>
    <input type="color" id="colorCursor" value="#ffffff">
  </div>
  <div class="setting-group">
    <label>Selection</label>
    <input type="color" id="colorSelection" value="#4444aa">
  </div>
  <button class="apply-btn" onclick="applySettings()">Apply to All Tabs</button>
</div>

<div class="main-area">
  <div class="file-panel" id="filePanel">
    <div class="fp-header">
      <span class="fp-title">Files</span>
      <button class="fp-btn" onclick="document.getElementById('fpUploadInput').click()">&#8593; Upload</button>
      <button class="fp-btn" onclick="pasteImageFromClipboard()">&#128203; Paste Img</button>
      <button class="fp-btn" onclick="createFolder()">+ Folder</button>
      <button class="fp-btn" onclick="fetchFiles(fpCurrentPathToken)" title="Refresh">&#8635;</button>
      <button class="fp-btn" id="fpFullscreenBtn" onclick="toggleFilePanelFullscreen()" title="Fullscreen">&#x26F6;</button>
      <button class="fp-btn" onclick="toggleFilePanel()">&#10005;</button>
    </div>
    <div style="display:flex;align-items:center;gap:0;">
      <div class="fp-breadcrumbs" id="fpBreadcrumbs" ondblclick="startPathEdit()" style="flex:1;min-width:0;"></div>
      <div class="fp-recent-wrap" style="flex-shrink:0;padding-right:6px;">
        <button class="fp-btn" id="fpRecentBtn" onclick="toggleRecentFolders()" title="Recent folders" style="font-size:11px;padding:2px 6px;">&#128338;</button>
        <div class="fp-recent-drop" id="fpRecentDrop"></div>
      </div>
    </div>
    <input type="text" class="fp-path-input" id="fpPathInput" style="display:none"
      onkeydown="if(event.key==='Enter'){commitPathEdit();}else if(event.key==='Escape'){cancelPathEdit();}"
      onblur="cancelPathEdit()"
      spellcheck="false" autocomplete="off" placeholder="Type path and press Enter">
    <div class="fp-sort-bar" id="fpSortBar"></div>
    <div class="fp-list" id="fpList"></div>
    <input type="file" id="fpUploadInput" multiple style="display:none" onchange="handleUpload(this.files);this.value='';">
    <div class="fp-drop-overlay">Drop files to upload</div>
    <div class="fp-resize-handle" id="fpResizeHandle"></div>
  </div>
  <div class="term-container" id="termContainer"></div>
</div>

<!-- file preview modals are created dynamically by JS -->
<div class="qc-overlay" id="qcOverlay">
  <div class="qc-modal">
    <div class="qc-header">
      <span class="qc-header-title">&#9889; Quick Commands</span>
      <button class="fp-btn" id="qcAddBtn" onclick="qcShowForm()">+ Add</button>
      <button class="fp-btn" id="qcSyncBtn" onclick="qcSync()" title="Merge local commands with the shared repository">&#8635; Sync</button>
      <button class="fp-btn" id="qcImportBtn" onclick="document.getElementById('qcImportInput').click()">&#8593; Import</button>
      <button class="fp-btn" id="qcExportBtn" onclick="qcExport()">&#8595; Export</button>
      <button class="fp-btn" onclick="closeQuickCommands()">&#10005;</button>
    </div>
    <div class="qc-form" id="qcForm" style="display:none">
      <div class="qc-form-row">
        <label>Name</label>
        <input type="text" id="qcFormName" placeholder="Command name">
      </div>
      <div class="qc-form-row">
        <label>Command</label>
        <textarea id="qcFormCmd" placeholder="Command string (e.g. ls -la)" rows="2"></textarea>
      </div>
      <div class="qc-form-row">
        <label>Tags</label>
        <input type="text" id="qcFormTags" placeholder="Comma-separated tags (e.g. system,network)">
      </div>
      <div class="qc-form-actions">
        <button class="dlg-btn" onclick="qcHideForm()">Cancel</button>
        <button class="dlg-btn primary" id="qcFormSave" onclick="qcSaveForm()">Save</button>
      </div>
    </div>
    <div class="qc-toolbar">
      <input type="text" class="qc-search" id="qcSearch" placeholder="Search commands by name, command, or tag..." oninput="qcApplyFilter()">
    </div>
    <div class="qc-tags-bar" id="qcTagsBar"></div>
    <div class="qc-list" id="qcList"></div>
  </div>
</div>
<input type="file" id="qcImportInput" accept=".json,application/json" style="display:none" onchange="qcImport(this.files);this.value='';">

<div class="fp-modal-overlay" id="helpModal">
  <div class="fp-modal" style="max-width:860px;height:90vh;max-height:90vh">
    <div class="fp-modal-header">
      <span class="fp-modal-title">&#10068; Help &mdash; User Manual</span>
      <button class="fp-btn" onclick="closeHelp()">&#10005;</button>
    </div>
    <div class="fp-modal-body" style="overflow-y:auto">
      <div id="helpContent" class="fp-modal-md-render" style="display:block"></div>
    </div>
  </div>
</div>

<div class="fp-modal-overlay" id="aboutModal">
  <div class="fp-modal" style="max-width:520px;height:auto;max-height:80vh">
    <div class="fp-modal-header">
      <span class="fp-modal-title">&#9432; About</span>
      <button class="fp-btn" onclick="closeAbout()">&#10005;</button>
    </div>
    <div class="fp-modal-body" style="overflow-y:auto;padding:24px 28px;line-height:1.6">
      <div style="font-size:18px;font-weight:600;margin-bottom:6px">&#9611; Web Terminal</div>
      <div style="color:#9a9abf;margin-bottom:18px">
        Browser-based multi-tenant terminal with file management,
        split panes, themes, and remote desktop access. Each user gets
        an isolated shell session under their own system account.
      </div>
      <table style="width:100%;border-collapse:collapse;font-size:14px">
        <tr><td style="color:#9a9abf;padding:4px 0;width:110px">Version</td><td id="aboutVersion" style="font-family:monospace"></td></tr>
        <tr><td style="color:#9a9abf;padding:4px 0">Build</td><td id="aboutBuild" style="font-family:monospace"></td></tr>
        <tr><td style="color:#9a9abf;padding:4px 0">User</td><td id="aboutUser" style="font-family:monospace"></td></tr>
        <tr><td style="color:#9a9abf;padding:4px 0">Source</td><td><a href="https://github.com/micsapp/micsapp-webterminal" target="_blank" rel="noopener" style="color:#e94560">github.com/micsapp/micsapp-webterminal</a></td></tr>
      </table>
      <div style="margin-top:20px;display:flex;gap:8px;justify-content:flex-end">
        <button class="fp-btn" onclick="showHelp();closeAbout()">View Manual</button>
        <button class="fp-btn" onclick="closeAbout()">Close</button>
      </div>
    </div>
  </div>
</div>

<div class="fp-modal-overlay" id="sessionsModal">
  <div class="fp-modal" style="max-width:560px;height:auto;max-height:80vh">
    <div class="fp-modal-header">
      <span class="fp-modal-title">&#9776; Sessions</span>
      <button class="fp-btn sess-head-action" id="tileSelectedBtn" onclick="tileSelectedSessions()" title="Tile checked sessions evenly into a grid" disabled>&#9707; Tile selected</button>
      <button class="fp-btn sess-head-action" onclick="tileAllSessions()" title="Tile all sessions evenly into a grid">&#9707; Tile all</button>
      <button class="fp-btn sess-head-action" id="clearEndedTabsBtn" onclick="clearEndedTabs()" title="Close tabs here whose session is no longer in the list">Clear ended tabs</button>
      <button class="fp-btn" onclick="openSessions()" title="Refresh">&#8635;</button>
      <button class="fp-btn" onclick="closeSessions()">&#10005;</button>
    </div>
    <div class="fp-modal-body" style="overflow-y:auto;padding:12px 16px">
      <div style="color:#9a9abf;font-size:12px;margin-bottom:10px">Live terminal sessions for your account. Open one to attach it on this device — it stays in sync (live-mirrored) across devices. Double-click a tab to rename; the name syncs everywhere.</div>
      <div id="sessionsList"></div>
    </div>
    <div class="session-send-bar">
      <div class="session-send-row">
        <div class="session-send-input-wrap">
          <input type="text" id="sessSendInput" class="session-send-input" placeholder="Command to send…"
                 autocomplete="off" autocorrect="off" autocapitalize="off" spellcheck="false"
                 onkeydown="sessSendKeydown(event)">
          <button class="fp-btn" id="sessQcBtn" onclick="toggleSessQuickPicker(event)"
                  title="Pick a quick command" aria-label="Pick a quick command">&#9889;</button>
          <button class="fp-btn" id="sessNoteBtn" onclick="toggleSessNotes(event)"
                  title="Open saved notes" aria-label="Open saved notes">&#128221;</button>
        </div>
        <button class="fp-btn" id="sessSendDefaultBtn" onclick="sendToSessions()"
                title="Send to the active terminal tab">Send to active</button>
        <button class="fp-btn" onclick="sendToSessions('all')" title="Send to every local session">Send to all</button>
      </div>
      <div class="session-send-hint">Default target: active tab. Checked sessions override it. Text is sent with Enter; remote tabs are skipped.</div>
      <div class="sess-qc-popover" id="sessQcPopover">
        <input type="text" id="sessQcSearch" class="session-send-input" placeholder="Search quick commands…"
               autocomplete="off" oninput="sessQcRender()">
        <div class="sess-qc-list" id="sessQcList"></div>
      </div>
      <div class="sess-notes-popover" id="sessNotesPopover">
        <div class="sess-notes-header">
          <strong>&#128221; Notes</strong>
          <button class="fp-btn sess-note-voice" id="sessNoteVoiceBtn" onclick="sessNoteVoiceToggle()"
                  title="Dictate into this note" aria-label="Start voice input" aria-pressed="false">&#127908; Voice</button>
          <button class="fp-btn" onclick="sessNoteNew()">New</button>
          <button class="fp-btn" onclick="closeSessNotes()" aria-label="Close notes">&#10005;</button>
        </div>
        <div class="sess-notes-editor">
          <input type="text" id="sessNoteTitle" class="session-send-input" maxlength="200"
                 placeholder="Note title (optional)" autocomplete="off" autocorrect="off">
          <textarea id="sessNoteContent" maxlength="32768" placeholder="Type or paste text here. Nothing is sent until you tap Send."
                    autocomplete="off" autocorrect="off" autocapitalize="off" spellcheck="false"></textarea>
          <div class="sess-notes-actions">
            <button class="fp-btn" id="sessNoteSaveBtn" onclick="sessNoteSave()">Save note</button>
            <button class="fp-btn sess-note-delete" id="sessNoteDeleteBtn" onclick="sessNoteDelete()" disabled>Delete</button>
            <span class="sess-notes-action-spacer"></span>
            <button class="fp-btn" id="sessNoteSendDefaultBtn" onclick="sessNoteSend()">Send to active</button>
            <button class="fp-btn" onclick="sessNoteSend('all')">Send to all</button>
          </div>
          <div class="session-send-hint">Send saves your latest edits first. Default target: active tab; checked sessions override it.</div>
        </div>
        <div class="sess-notes-list-label">Saved notes</div>
        <div class="sess-notes-list" id="sessNotesList"></div>
      </div>
    </div>
  </div>
</div>
<style>
  .session-row { display:flex; align-items:center; justify-content:space-between; gap:10px; padding:10px 12px; border:1px solid #2a2a4a; border-radius:6px; margin-bottom:8px; background:#16213e; }
  .session-info { min-width:0; flex:1; }
  .session-name { font-size:14px; font-weight:600; color:#e2e2e2; white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }
  .session-sub { font-size:12px; color:#9a9abf; margin-top:2px; }
  .session-badge { font-size:10px; font-weight:600; color:#1fae6b; border:1px solid #1fae6b; border-radius:3px; padding:0 4px; margin-left:6px; }
  .session-actions { display:flex; gap:6px; flex-shrink:0; }
  .session-check { width:16px; height:16px; flex-shrink:0; cursor:pointer; accent-color:#e94560; }
  .session-check:disabled { cursor:not-allowed; opacity:0.35; }
  .session-badge.remote { color:#e0a44a; border-color:#e0a44a; }
  .session-send-bar { position:relative; border-top:1px solid #2a2a4a; padding:10px 16px 12px; background:#101828; flex-shrink:0; }
  .session-send-row { display:flex; gap:6px; align-items:center; }
  .session-send-input-wrap { display:flex; gap:6px; flex:1; min-width:0; }
  .session-send-input { flex:1; min-width:0; background:#16213e; border:1px solid #2a2a4a; border-radius:6px;
    color:#e2e2e2; padding:7px 9px; font-size:13px; font-family:inherit; outline:none; }
  .session-send-input:focus { border-color:#e94560; }
  .session-send-hint { color:#7a7a9e; font-size:11px; margin-top:6px; }
  .sess-qc-popover { display:none; position:absolute; left:16px; right:16px; bottom:100%; margin-bottom:6px;
    background:#16213e; border:1px solid #2a2a4a; border-radius:8px; padding:8px; z-index:30;
    box-shadow:0 8px 24px rgba(0,0,0,0.45); }
  .sess-qc-popover.open { display:block; }
  .sess-qc-list { max-height:220px; overflow-y:auto; margin-top:8px; }
  .sess-qc-item { padding:7px 8px; border-radius:5px; cursor:pointer; }
  .sess-qc-item:hover { background:#0f3460; }
  .sess-qc-name { font-size:13px; color:#e2e2e2; }
  .sess-qc-cmd { font-size:11px; color:#9a9abf; font-family:ui-monospace,Menlo,Consolas,monospace;
    white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }
  .sess-qc-empty { color:#7a7a9e; font-size:12px; padding:8px; }
  .sess-notes-popover { display:none; position:absolute; left:16px; right:16px; bottom:100%; margin-bottom:6px;
    max-height:min(560px,70vh); overflow-y:auto; background:#16213e; border:1px solid #2a2a4a; border-radius:8px;
    padding:10px; z-index:31; box-shadow:0 8px 24px rgba(0,0,0,0.45); }
  .sess-notes-popover.open { display:block; }
  .sess-notes-header { display:flex; align-items:center; gap:6px; margin-bottom:8px; }
  .sess-notes-header strong { flex:1; color:#e2e2e2; font-size:14px; }
  .sess-notes-editor { display:flex; flex-direction:column; gap:7px; }
  .sess-notes-editor textarea { width:100%; min-height:130px; resize:vertical; background:#101828;
    border:1px solid #2a2a4a; border-radius:6px; color:#e2e2e2; padding:9px; outline:none;
    font:13px/1.4 ui-monospace,Menlo,Consolas,monospace; }
  .sess-notes-editor textarea:focus { border-color:#e94560; }
  .sess-notes-actions { display:flex; align-items:center; gap:6px; flex-wrap:wrap; }
  .sess-notes-action-spacer { flex:1; }
  .sess-note-voice.listening { color:#fff; background:#b3263f; border-color:#e94560; }
  .sess-note-delete { color:#e94560; border-color:#6b2b42; }
  .sess-notes-list-label { color:#7a7a9e; font-size:11px; margin:11px 2px 4px; text-transform:uppercase; }
  .sess-notes-list { max-height:150px; overflow-y:auto; border-top:1px solid #2a2a4a; }
  .sess-note-item { padding:7px 8px; border-bottom:1px solid #202b45; cursor:pointer; border-radius:4px; }
  .sess-note-item:hover, .sess-note-item.active { background:#0f3460; }
  .sess-note-item-title { color:#e2e2e2; font-size:13px; white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }
  .sess-note-item-preview { color:#7a7a9e; font-size:11px; white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }
  @media (min-width:601px) {
    #sessionsModal.sess-notes-mode > .fp-modal {
      width:min(700px,95vw); max-width:95vw !important;
      height:min(680px,90vh) !important; max-height:90vh !important;
      resize:none;
    }
    #sessionsModal.sess-notes-mode > .fp-modal > .fp-modal-header,
    #sessionsModal.sess-notes-mode > .fp-modal > .fp-modal-body,
    #sessionsModal.sess-notes-mode .session-send-bar > .session-send-row,
    #sessionsModal.sess-notes-mode .session-send-bar > .session-send-hint {
      display:none;
    }
    #sessionsModal.sess-notes-mode .session-send-bar {
      flex:1; min-height:0; padding:0; border-top:0; display:flex;
    }
    #sessionsModal.sess-notes-mode .sess-notes-popover {
      position:static; inset:auto; flex:1; min-height:0; width:100%; max-height:none; margin:0;
      padding:14px; border:0; border-radius:0; box-shadow:none;
      overflow-y:auto;
    }
  }
  @media (max-width:600px) {
    /* Title, refresh and close on the first row; the actions below them. */
    #sessionsModal .fp-modal-header { flex-wrap:wrap; }
    #sessionsModal .fp-modal-title { flex:1 0 calc(100% - 90px); }
    .sess-head-action { order:1; flex:1 0 auto; }
    .session-send-row { flex-wrap:wrap; }
    .session-send-input-wrap { flex-basis:100%; }
    .session-send-row > .fp-btn { flex:1; }
    .sess-notes-popover {
      position:fixed; left:0; right:0; top:var(--sess-notes-viewport-top, 0);
      bottom:auto; width:auto; height:var(--sess-notes-viewport-height, 100dvh); max-height:none;
      margin:0; border-radius:0; overflow-y:auto; overscroll-behavior:contain;
      -webkit-overflow-scrolling:touch;
      padding:max(10px, env(safe-area-inset-top, 0px))
              max(10px, env(safe-area-inset-right, 0px))
              max(10px, env(safe-area-inset-bottom, 0px))
              max(10px, env(safe-area-inset-left, 0px));
    }
    .sess-notes-editor textarea { min-height:clamp(140px, 34dvh, 260px); font-size:16px; resize:none; }
    .sess-notes-actions .fp-btn { flex:1 1 auto; }
    .sess-notes-action-spacer { display:none; }
  }
</style>

<div id="toast" class="toast"></div>

<div class="copy-modal-overlay" id="copyModal">
  <div class="copy-modal">
    <div class="copy-modal-header">
      <span class="copy-modal-title">&#128203; Copy and Select</span>
      <button class="fp-btn" id="copyModalCopy">Copy</button>
      <button class="fp-btn" id="copyModalClose">&#10005;</button>
    </div>
    <div class="copy-modal-body">
      <div class="copy-modal-hint">Long-press to select text on mobile. Tap Copy to copy selection (or all if nothing selected).</div>
      <textarea id="copyModalText" spellcheck="false" autocomplete="off" autocapitalize="off" autocorrect="off"></textarea>
    </div>
  </div>
</div>

<div class="dlg-overlay" id="dlgOverlay" role="dialog" aria-modal="true">
  <div class="dlg">
    <div class="dlg-header">
      <span class="dlg-title" id="dlgTitle">Dialog</span>
      <button class="fp-btn" id="dlgClose">&#10005;</button>
    </div>
    <div class="dlg-body" id="dlgBody"></div>
    <input class="dlg-input" id="dlgInput" style="display:none" />
    <div class="dlg-actions">
      <button class="dlg-btn" id="dlgCancel">Cancel</button>
      <button class="dlg-btn primary" id="dlgOk">OK</button>
    </div>
  </div>
</div>

<script>
const THEMES = {
  'default':    { bg:'#000000', fg:'#ffffff', cursor:'#ffffff', selection:'#4444aa' },
  'light':      { bg:'#ffffff', fg:'#333333', cursor:'#333333', selection:'#b5d5ff' },
  'monokai':    { bg:'#272822', fg:'#f8f8f2', cursor:'#f8f8f0', selection:'#49483e' },
  'solarized':  { bg:'#002b36', fg:'#839496', cursor:'#93a1a1', selection:'#073642' },
  'dracula':    { bg:'#282a36', fg:'#f8f8f2', cursor:'#f8f8f2', selection:'#44475a' },
  'nord':       { bg:'#2e3440', fg:'#d8dee9', cursor:'#d8dee9', selection:'#434c5e' },
  'gruvbox':    { bg:'#282828', fg:'#ebdbb2', cursor:'#ebdbb2', selection:'#3c3836' },
  'tokyonight': { bg:'#1a1b26', fg:'#c0caf5', cursor:'#c0caf5', selection:'#283457' },
};

let currentTheme = 'default';
let tabs = [];
let activeTabId = null;
let tabCounter = 0;
let nextWindowSlot = 0;
let remoteServers = [];
let remoteCatalogError = '';
let remoteStatus = {};
let remoteStatusLoaded = false;
let remoteStatusError = '';
let remoteStatusInFlight = false;

function isTerminalTab(tab) {
  return !!tab && tab.type !== 'desktop' && tab.type !== 'web';
}

// --- Split Screen System ---
// splitRoot: null (no split, single pane) or a tree node:
//   { type:'pane', tabId:'tab-1' }
//   { type:'split', direction:'h'|'v', ratio:0.5, children:[node, node] }
let splitRoot = null;
let focusedPaneTabId = null; // which pane has focus in split mode

const SPLIT_MIN_WIDTH = 768;   // tablet+ only
const SPLIT_NEST_MIN = 1024;   // nesting allowed on desktop only

function isSplitActive() { return splitRoot !== null && splitRoot.type === 'split'; }

function canSplit() { return window.innerWidth >= SPLIT_MIN_WIDTH; }
function canNest() { return window.innerWidth >= SPLIT_NEST_MIN; }

function getSplitPaneCount(node) {
  if (!node) return 0;
  if (node.type === 'pane') return 1;
  return getSplitPaneCount(node.children[0]) + getSplitPaneCount(node.children[1]);
}

function findPaneNode(node, tabId) {
  if (!node) return null;
  if (node.type === 'pane') return node.tabId === tabId ? node : null;
  return findPaneNode(node.children[0], tabId) || findPaneNode(node.children[1], tabId);
}

// Build a proposed layout without changing the live one. Removing a leaf
// promotes its sibling so a moved tab never occupies two panes.
function replaceSplitPane(node, tabId, replacement) {
  if (node.type === 'pane') return node.tabId === tabId ? replacement : node;
  const [a, b] = node.children.map(child => replaceSplitPane(child, tabId, replacement));
  return a && b ? { ...node, children: [a, b] } : a || b;
}

function splitDirection(dir) {
  if (!canSplit()) return;
  if (!activeTabId || tabs.length < 2) { addTab(); if (tabs.length < 2) return; }

  // If not in split mode, enter split with active tab + next adjacent tab
  if (!isSplitActive()) {
    const activeIdx = tabs.findIndex(t => t.id === activeTabId);
    let secondId = null;
    // Pick next tab, or previous if active is last
    if (activeIdx < tabs.length - 1) secondId = tabs[activeIdx + 1].id;
    else if (activeIdx > 0) secondId = tabs[activeIdx - 1].id;
    if (!secondId) { addTab(); secondId = tabs[tabs.length - 1].id; }
    if (!secondId) return;
    splitRoot = {
      type: 'split', direction: dir, ratio: 0.5,
      children: [
        { type: 'pane', tabId: activeTabId },
        { type: 'pane', tabId: secondId },
      ]
    };
    focusedPaneTabId = activeTabId;
    renderSplitLayout();
    updateSplitButtons();
    saveSplitState();
    return;
  }

  // Already split: split the focused pane further
  const focusId = focusedPaneTabId || activeTabId;
  const paneCount = getSplitPaneCount(splitRoot);
  if (!canNest() && paneCount >= 2) return; // tablet: max 2 panes

  // Need a tab not already in a pane
  const panesInUse = new Set();
  (function collectPanes(n) {
    if (!n) return;
    if (n.type === 'pane') { panesInUse.add(n.tabId); return; }
    collectPanes(n.children[0]); collectPanes(n.children[1]);
  })(splitRoot);
  let freeTab = tabs.find(t => !panesInUse.has(t.id));
  if (!freeTab) { addTab(); freeTab = tabs[tabs.length - 1]; }

  splitRoot = replaceSplitPane(splitRoot, focusId, {
    type: 'split', direction: dir, ratio: 0.5,
    children: [{ type: 'pane', tabId: focusId }, { type: 'pane', tabId: freeTab.id }]
  });

  focusedPaneTabId = focusId;
  renderSplitLayout();
  updateSplitButtons();
  saveSplitState();
}

function splitRight() { splitDirection('h'); }
function splitDown() { splitDirection('v'); }

// Hit-test the current layout, then preview the actual result, including
// any space reclaimed by moving a tab that's already in the split.
function tabSplitPlan(tabId, clientX, clientY) {
  const box = document.getElementById('termContainer').getBoundingClientRect();
  if (!canNest() || !box.width || !box.height || !tabs.some(t => t.id === tabId)) return null;
  const x = (clientX - box.left) / box.width;
  const y = (clientY - box.top) / box.height;
  if (x < 0 || x >= 1 || y < 0 || y >= 1) return null;
  const full = { left: 0, top: 0, width: 1, height: 1 };
  let base, targetId, rect;
  if (isSplitActive()) {
    const hit = computeSplitRects(splitRoot, full).panes.find(({ rect: r }) =>
      x >= r.left && x < r.left + r.width && y >= r.top && y < r.top + r.height);
    if (!hit || hit.tabId === tabId) return null;
    targetId = hit.tabId;
    rect = hit.rect;
    base = replaceSplitPane(splitRoot, tabId, null);
  } else {
    // Dragging the active tab leaves its neighbor behind. With only one
    // tab, defer opening a companion shell until the drop is confirmed.
    const i = tabs.findIndex(t => t.id === tabId);
    const neighbor = tabs[i + 1] || tabs[i - 1];
    targetId = tabId === activeTabId ? (neighbor ? neighbor.id : null) : activeTabId;
    rect = full;
    base = { type: 'pane', tabId: targetId };
  }

  const dx = (x - rect.left) / rect.width - 0.5;
  const dy = (y - rect.top) / rect.height - 0.5;
  const available = computeSplitRects(base, full).panes.find(p => p.tabId === targetId).rect;
  const width = available.width * box.width, height = available.height * box.height;
  // Prefer the nearest edge. Near the center favor the longer dimension.
  // Fall back to the other axis if halving would leave a tiny terminal.
  const minWidth = 240, minHeight = 120;
  const canH = width >= 2 * minWidth && height >= minHeight;
  const canV = height >= 2 * minHeight && width >= minWidth;
  if (!canH && !canV) return null;
  const center = Math.max(Math.abs(dx), Math.abs(dy)) < 0.18;
  const horizontal = canH && (!canV || (center ? width >= height : Math.abs(dx) >= Math.abs(dy)));
  const first = horizontal ? dx < 0 : dy < 0;
  const side = horizontal ? (first ? 'left' : 'right') : (first ? 'above' : 'below');
  const moved = { type: 'pane', tabId };
  const partner = { type: 'pane', tabId: targetId };
  const tree = replaceSplitPane(base, targetId, {
    type: 'split', direction: horizontal ? 'h' : 'v', ratio: 0.5,
    children: first ? [moved, partner] : [partner, moved]
  });
  const preview = computeSplitRects(tree, full).panes.find(p => p.tabId === tabId).rect;
  return { tree, partner, preview, side };
}

function startTabDrag(event) {
  const tab = event.currentTarget;
  delete tab.dataset.dragged;
  if (!canNest() || event.pointerType !== 'mouse' || event.button !== 0 ||
      event.ctrlKey || event.target.closest('.tab-close, input')) return;
  const { pointerId, clientX, clientY } = event;
  const tabId = tab.dataset.tabId;
  const controller = new AbortController();
  const { signal } = controller;
  let preview = null;
  // Capture before crossing a terminal iframe, even on a fast first move.
  if (event.isTrusted) tab.setPointerCapture(pointerId);

  function cancel() {
    controller.abort();
    if (tab.hasPointerCapture(pointerId)) tab.releasePointerCapture(pointerId);
    if (preview) preview.remove();
    tab.classList.remove('dragging');
    document.body.classList.remove('tab-splitting');
  }
  document.addEventListener('pointermove', e => {
    if (e.pointerId !== pointerId) return;
    if (!(e.buttons & 1) || !tab.isConnected) { cancel(); return; }
    if (!preview) {
      if (Math.hypot(e.clientX - clientX, e.clientY - clientY) < 6) return;
      // Captured pointerup can also dispatch a click back to the source tab.
      tab.dataset.dragged = '1';
      tab.classList.add('dragging');
      document.body.classList.add('tab-splitting');
      preview = document.createElement('div');
      preview.className = 'tab-split-preview';
      preview.appendChild(document.createElement('span'));
      document.getElementById('termContainer').appendChild(preview);
    }
    const plan = tabSplitPlan(tabId, e.clientX, e.clientY);
    preview.hidden = !plan;
    if (!plan) return;
    for (const [key, value] of Object.entries(plan.preview)) preview.style[key] = value * 100 + '%';
    const hint = 'Split ' + plan.side + (plan.partner.tabId ? '' : ' · New shell');
    if (preview.firstChild.textContent !== hint) preview.firstChild.textContent = hint;
  }, { signal });
  document.addEventListener('pointerup', e => {
    if (e.pointerId !== pointerId) return;
    const plan = preview && tabSplitPlan(tabId, e.clientX, e.clientY);
    cancel();
    if (!plan) return;
    if (!plan.partner.tabId) {
      addTab();
      plan.partner.tabId = tabs[tabs.length - 1].id;
    }
    splitRoot = plan.tree;
    focusSplitPane(tabId);
    renderSplitLayout();
    updateSplitButtons();
    saveSplitState();
    focusActiveTerminal();
  }, { signal });
  document.addEventListener('keydown', e => {
    if (e.key !== 'Escape') return;
    e.preventDefault();
    e.stopPropagation();
    cancel();
  }, { capture: true, signal });
  for (const name of ['pointercancel', 'lostpointercapture']) {
    document.addEventListener(name, e => { if (e.pointerId === pointerId) cancel(); }, { signal });
  }
  window.addEventListener('blur', cancel, { signal });
  window.addEventListener('resize', cancel, { signal });
}

// Build a balanced binary split whose leaves all end up the same size along `dir`.
// Ratio is weighted by leaf count so each pane gets equal share.
function buildEvenSplit(items, dir) {
  if (items.length === 1) return items[0];
  const mid = Math.ceil(items.length / 2);
  const left = items.slice(0, mid);
  const right = items.slice(mid);
  return {
    type: 'split', direction: dir, ratio: left.length / items.length,
    children: [ buildEvenSplit(left, dir), buildEvenSplit(right, dir) ]
  };
}

// Arrange leaf panes into an even grid (cols = ceil(sqrt(n)) columns per row,
// rows stacked vertically). Columns within a row are equal width; rows equal height.
function buildGridSplit(leaves) {
  const n = leaves.length;
  const cols = Math.ceil(Math.sqrt(n));
  const rows = Math.ceil(n / cols);
  const rowNodes = [];
  for (let r = 0; r < rows; r++) {
    rowNodes.push(buildEvenSplit(leaves.slice(r * cols, (r + 1) * cols), 'h'));
  }
  return buildEvenSplit(rowNodes, 'v');
}

// Tile every live session evenly across the screen. Opens any session not yet
// attached on this device, then lays them all out in a grid of split panes.
// `slotFilter` (a Set of slots) limits tiling to those sessions; null = all.
async function tileSessions(slotFilter) {
  if (!canSplit()) { showToast('Tiling needs a wider screen', true); return; }
  let sessions;
  try { sessions = await fetchSessions(); }
  catch (e) { showToast('Failed to load sessions', true); return; }
  if (slotFilter) sessions = sessions.filter(s => slotFilter.has(s.slot));
  if (!sessions.length) { showToast('No sessions to tile', true); return; }
  // Attach any session that isn't already open as a tab on this device.
  sessions.forEach(s => {
    if (!tabs.find(t => isTerminalTab(t) && t.windowSlot === s.slot)) addTab(s.slot, s.name);
  });
  // Order the tabs to match the session list (slot order).
  const bySlot = {};
  tabs.filter(t => isTerminalTab(t) && Number.isInteger(t.windowSlot)).forEach(t => { bySlot[t.windowSlot] = t; });
  let ordered = sessions.map(s => bySlot[s.slot]).filter(Boolean);
  // Nesting (>2 panes) is desktop-only; cap panes so they stay usable.
  const maxPanes = canNest() ? 9 : 2;
  if (ordered.length > maxPanes) {
    showToast('Tiling first ' + maxPanes + ' of ' + ordered.length + ' sessions');
    ordered = ordered.slice(0, maxPanes);
  }
  closeSessions();
  if (ordered.length <= 1) { if (ordered[0]) switchTab(ordered[0].id); unsplit(); return; }
  splitRoot = buildGridSplit(ordered.map(t => ({ type: 'pane', tabId: t.id })));
  focusSplitPane(ordered[0].id);
  renderSplitLayout();
  updateSplitButtons();
  saveSplitState();
}

function tileAllSessions() { return tileSessions(null); }

function tileSelectedSessions() {
  if (!sessSelected.size) { showToast('Check the sessions you want to tile first', true); return; }
  return tileSessions(new Set(sessSelected));
}

function unsplit() {
  if (!isSplitActive()) return;
  // Collapse to single pane mode with focused/active tab
  splitRoot = null;
  focusedPaneTabId = null;
  renderSingleLayout();
  updateSplitButtons();
  saveSplitState();
}

function closeSplitPane(tabId) {
  if (!isSplitActive()) return;
  splitRoot = replaceSplitPane(splitRoot, tabId, null);

  // If collapsed to single pane
  if (splitRoot && splitRoot.type === 'pane') {
    focusedPaneTabId = null;
    activeTabId = splitRoot.tabId;
    splitRoot = null;
    renderSingleLayout();
  } else {
    // Focus first available pane
    (function firstPane(n) {
      if (!n) return;
      if (n.type === 'pane') { focusedPaneTabId = n.tabId; activeTabId = n.tabId; return; }
      firstPane(n.children[0]);
    })(splitRoot);
    renderSplitLayout();
  }
  updateSplitButtons();
  saveSplitState();
}

function renderSingleLayout() {
  const container = document.getElementById('termContainer');
  document.getElementById('tabBar').classList.remove('split-mode');
  // Remove overlay elements (dividers, labels)
  container.querySelectorAll('.split-divider-overlay, .split-pane-label').forEach(el => el.remove());
  // Clear ALL split-related inline styles and let CSS classes handle visibility
  // CSS: .term-container iframe { display:none } / iframe.active { display:block }
  tabs.forEach(t => {
    let f = document.getElementById('frame-' + t.id);
    if (!f) return;
    f.style.cssText = 'position:absolute;top:0;left:0;width:100%;height:100%;border:none;';
    f.classList.toggle('active', t.id === activeTabId);
  });
}

// Compute pane rectangles in the coordinate system of the supplied rectangle.
function computeSplitRects(node, rect) {
  if (!node) return { panes: [], dividers: [] };
  if (node.type === 'pane') {
    return { panes: [{ tabId: node.tabId, rect: rect }], dividers: [] };
  }
  const isH = node.direction === 'h';
  // Split into two sub-rects
  const r1 = { ...rect }, r2 = { ...rect };
  if (isH) {
    r1.width = rect.width * node.ratio;
    r2.left = rect.left + r1.width;
    r2.width = rect.width - r1.width;
  } else {
    r1.height = rect.height * node.ratio;
    r2.top = rect.top + r1.height;
    r2.height = rect.height - r1.height;
  }
  const left = computeSplitRects(node.children[0], r1);
  const right = computeSplitRects(node.children[1], r2);
  const divider = {
    bounds: rect,
    rect: isH
      ? { left: r2.left, top: rect.top, width: 0, height: rect.height }
      : { left: rect.left, top: r2.top, width: rect.width, height: 0 },
    direction: node.direction,
    splitNode: node
  };
  return {
    panes: left.panes.concat(right.panes),
    dividers: [divider].concat(left.dividers).concat(right.dividers)
  };
}

function renderSplitLayout() {
  const container = document.getElementById('termContainer');
  document.getElementById('tabBar').classList.add('split-mode');
  // Remove old overlay dividers and labels
  container.querySelectorAll('.split-divider-overlay, .split-pane-label').forEach(el => el.remove());
  // Compute layout as percentages
  const layout = computeSplitRects(splitRoot, { top: 0, left: 0, width: 100, height: 100 });
  // Position iframes — never move them in DOM, just set position/size
  tabs.forEach(t => {
    const f = document.getElementById('frame-' + t.id);
    if (!f) return;
    const pane = layout.panes.find(p => p.tabId === t.id);
    if (pane) {
      // Trigger lazy-load if this pane's iframe was never visited.
      if (f.dataset.lazySrc && (!f.src || f.src === 'about:blank' || f.src.endsWith('/blank'))) {
        f.src = f.dataset.lazySrc;
        delete f.dataset.lazySrc;
      }
      f.style.position = 'absolute';
      f.style.display = 'block';
      f.style.left = pane.rect.left + '%';
      f.style.top = pane.rect.top + '%';
      f.style.width = pane.rect.width + '%';
      // Reserve space below the iframe so the shell prompt and tmux line stay visible.
      f.style.height = 'calc(' + pane.rect.height + '% - var(--pane-status-height))';
      f.style.outline = t.id === focusedPaneTabId ? '2px solid #e94560' : '1px solid #0f3460';
      f.style.outlineOffset = t.id === focusedPaneTabId ? '-2px' : '-1px';
      f.style.zIndex = t.id === focusedPaneTabId ? '1' : '0';
      f.classList.remove('active');
    } else {
      f.style.display = 'none';
      f.style.outline = '';
    }
  });
  // Create divider overlays (absolute positioned, on top of iframes)
  layout.dividers.forEach(d => {
    const div = document.createElement('div');
    div.className = 'split-divider-overlay';
    const isH = d.direction === 'h';
    div.style.position = 'absolute';
    div.style.zIndex = '5';
    if (isH) {
      div.style.left = 'calc(' + d.rect.left + '% - 2px)';
      div.style.top = d.rect.top + '%';
      div.style.width = '4px';
      div.style.height = d.rect.height + '%';
      div.style.cursor = 'col-resize';
    } else {
      div.style.left = d.rect.left + '%';
      div.style.top = 'calc(' + d.rect.top + '% - 2px)';
      div.style.width = d.rect.width + '%';
      div.style.height = '4px';
      div.style.cursor = 'row-resize';
    }
    div.style.background = '#0f3460';
    div.style.transition = 'background 0.15s';
    div.addEventListener('mouseenter', () => { div.style.background = '#e94560'; });
    div.addEventListener('mouseleave', () => { if (!div._dragging) div.style.background = '#0f3460'; });
    div.addEventListener('mousedown', (e) => startDividerDrag(e, d, div, container));
    div.addEventListener('touchstart', (e) => {
      e.preventDefault();
      startDividerDragTouch(e, d, div, container);
    }, { passive: false });
    container.appendChild(div);
  });
  // Keep browser-local tab numbers out of tmux, which can be shared by devices
  // with different tabs, different ordering, and different split layouts.
  layout.panes.forEach(p => {
    const label = document.createElement('button');
    label.type = 'button';
    label.className = 'split-pane-label';
    label.dataset.tabId = p.tabId;
    label.innerHTML = '<span class="tab-number"></span><span class="split-pane-name"></span><span class="split-pane-slot"></span>';
    label.style.left = p.rect.left + '%';
    label.style.width = p.rect.width + '%';
    label.style.bottom = (100 - p.rect.top - p.rect.height) + '%';
    label.addEventListener('click', () => {
      focusSplitPane(p.tabId);
      focusActiveTerminal();
    });
    container.appendChild(label);
  });
  updatePaneStatusBars();
}

function updatePaneStatusBars() {
  document.querySelectorAll('#termContainer .split-pane-label').forEach(bar => {
    const index = tabs.findIndex(t => t.id === bar.dataset.tabId);
    if (index < 0) return;
    const t = tabs[index];
    const name = tabDisplayName(t);
    const slot = isTerminalTab(t) && Number.isInteger(t.windowSlot) ? 'tmux ' + t.windowSlot : '';
    bar.querySelector('.tab-number').textContent = index + 1;
    bar.querySelector('.split-pane-name').textContent = name;
    bar.querySelector('.split-pane-slot').textContent = slot;
    bar.title = 'Tab ' + (index + 1) + ' · ' + name + (slot ? ' · ' + slot : '');
    bar.setAttribute('aria-label', 'Focus ' + bar.title);
    bar.classList.toggle('active', t.id === focusedPaneTabId);
  });
}

function focusSplitPane(tabId) {
  focusedPaneTabId = tabId;
  activeTabId = tabId;
  // Update iframe outlines
  tabs.forEach(t => {
    const f = document.getElementById('frame-' + t.id);
    if (!f || f.style.display === 'none') return;
    f.style.outline = t.id === tabId ? '2px solid #e94560' : '1px solid #0f3460';
    f.style.outlineOffset = t.id === tabId ? '-2px' : '-1px';
    f.style.zIndex = t.id === tabId ? '1' : '0';
  });
  // Update tab bar highlight
  document.querySelectorAll('#tabBar .tab').forEach(el => {
    el.classList.toggle('active', el.dataset.tabId === tabId);
  });
  updatePaneStatusBars();
  updateDocumentTitle();
  revealActiveTab();
}

// The ratio belongs to this pair of panes, which can be nested in a smaller area.
function dividerSpan(container, divider) {
  const box = container.getBoundingClientRect();
  return divider.direction === 'h'
    ? box.width * divider.bounds.width / 100
    : box.height * divider.bounds.height / 100;
}

function startDividerDrag(e, divider, dividerEl, container) {
  e.preventDefault();
  const { splitNode } = divider;
  const isH = splitNode.direction === 'h';
  const startPos = isH ? e.clientX : e.clientY;
  const totalSize = dividerSpan(container, divider);
  const startRatio = splitNode.ratio;
  dividerEl._dragging = true;
  dividerEl.style.background = '#e94560';
  // Overlay to capture mouse over iframes
  const overlay = document.createElement('div');
  overlay.style.cssText = 'position:fixed;inset:0;z-index:9999;cursor:' + (isH ? 'col-resize' : 'row-resize') + ';';
  document.body.appendChild(overlay);
  function onMove(ev) {
    const pos = isH ? ev.clientX : ev.clientY;
    const delta = (pos - startPos) / totalSize;
    splitNode.ratio = Math.max(0.15, Math.min(0.85, startRatio + delta));
    renderSplitLayout();
  }
  function onUp() {
    dividerEl._dragging = false;
    overlay.remove();
    document.removeEventListener('mousemove', onMove);
    document.removeEventListener('mouseup', onUp);
    saveSplitState();
  }
  document.addEventListener('mousemove', onMove);
  document.addEventListener('mouseup', onUp);
}

function startDividerDragTouch(e, divider, dividerEl, container) {
  const { splitNode } = divider;
  const isH = splitNode.direction === 'h';
  const touch = e.touches[0];
  const startPos = isH ? touch.clientX : touch.clientY;
  const totalSize = dividerSpan(container, divider);
  const startRatio = splitNode.ratio;
  dividerEl._dragging = true;
  dividerEl.style.background = '#e94560';
  function onMove(ev) {
    ev.preventDefault();
    const t = ev.touches[0];
    const pos = isH ? t.clientX : t.clientY;
    const delta = (pos - startPos) / totalSize;
    splitNode.ratio = Math.max(0.15, Math.min(0.85, startRatio + delta));
    renderSplitLayout();
  }
  function onEnd() {
    dividerEl._dragging = false;
    document.removeEventListener('touchmove', onMove);
    document.removeEventListener('touchend', onEnd);
    saveSplitState();
  }
  document.addEventListener('touchmove', onMove, { passive: false });
  document.addEventListener('touchend', onEnd);
}

function updateSplitButtons() {
  const active = isSplitActive();
  if (active) revealActiveTab();
  const btn = document.getElementById('unsplitBtn');
  if (btn) btn.style.display = active ? '' : 'none';
  // Mobile hamburger split items
  document.querySelectorAll('.nav-split-mobile').forEach(el => {
    el.style.display = canSplit() ? '' : 'none';
  });
  document.querySelectorAll('.nav-unsplit-mobile').forEach(el => {
    el.style.display = active ? '' : 'none';
  });
}

function saveSplitState() {
  try {
    if (splitRoot) {
      localStorage.setItem('ttyd_split', JSON.stringify(splitRoot));
    } else {
      localStorage.removeItem('ttyd_split');
    }
  } catch(e) {}
}

function restoreSplitState() {
  try {
    const saved = localStorage.getItem('ttyd_split');
    if (!saved || !canSplit()) return false;
    const tree = JSON.parse(saved);
    // Validate all panes reference existing tabs
    const valid = (function validateTree(n) {
      if (!n) return false;
      if (n.type === 'pane') return tabs.some(t => t.id === n.tabId);
      if (n.type === 'split') return validateTree(n.children[0]) && validateTree(n.children[1]);
      return false;
    })(tree);
    if (!valid) { localStorage.removeItem('ttyd_split'); return false; }
    splitRoot = tree;
    // Set focus to first pane
    (function firstPane(n) {
      if (!n) return;
      if (n.type === 'pane') { focusedPaneTabId = n.tabId; activeTabId = n.tabId; return; }
      firstPane(n.children[0]);
    })(splitRoot);
    return true;
  } catch(e) { return false; }
}

// Collapse splits on window resize below threshold
window.addEventListener('resize', () => {
  if (isSplitActive() && !canSplit()) {
    unsplit();
  }
  updateSplitButtons();
});

function focusFramePane(frame) {
  if (!isSplitActive() || !frame || frame.tagName !== 'IFRAME' || !frame.id.startsWith('frame-')) return;
  const tabId = frame.id.slice(6);
  if (tabId !== focusedPaneTabId && findPaneNode(splitRoot, tabId)) focusSplitPane(tabId);
}

// Moving directly between two terminals need not blur the parent window.
// Listen inside same-origin frames after each load, including reconnects.
document.getElementById('termContainer').addEventListener('load', e => {
  const frame = e.target;
  if (frame.tagName !== 'IFRAME' || !frame.contentDocument) return;
  const focus = () => focusFramePane(frame);
  frame.contentWindow.addEventListener('focus', focus);
  frame.contentWindow.addEventListener('pointerdown', focus, true);
}, true);

// Cross-origin web tabs can only be observed from the parent.
window.addEventListener('blur', () => {
  if (isSplitActive()) setTimeout(() => focusFramePane(document.activeElement), 0);
});

// Helper: get all iframes including those in split panes
function getAllIframes() {
  return document.querySelectorAll('#termContainer iframe');
}

// Every token of the query must appear somewhere in the server's searchable
// text, so "prod db" matches a "db-01 (production)" host in either order.
function remoteServerLabel(server) {
  const name = (server && (server.name || server.id)) || 'server';
  return server && server.gpu ? name + ' (gpu)' : name;
}

function remoteServerMatches(server, tokens) {
  if (!tokens.length) return true;
  const haystack = [remoteServerLabel(server), server.name, server.id, server.web_hostname, server.ssh_hostname, server.ssh_mode, server.gpu ? 'gpu' : '']
    .filter(Boolean).join(' ').toLowerCase();
  return tokens.every(token => haystack.includes(token));
}

function filteredRemoteServers() {
  const input = document.getElementById('remoteTabFilter');
  const tokens = ((input && input.value) || '').trim().toLowerCase().split(/\\s+/).filter(Boolean);
  return remoteServers.filter(server => remoteServerMatches(server, tokens));
}

function onRemoteFilterKey(event) {
  const input = event.currentTarget;
  if (event.key === 'Escape') {
    event.stopPropagation();
    if (input.value) {
      input.value = '';
      renderRemoteTabMenu();
    } else {
      closeRemoteTabMenu();
    }
  } else if (event.key === 'Enter') {
    // One match left: Enter launches it — web terminal if it has one, else SSH.
    const matches = filteredRemoteServers();
    if (matches.length !== 1) return;
    event.preventDefault();
    const server = matches[0];
    if (server.web_hostname) addRemoteWebTab(server.id);
    else addRemoteTab(server.id);
  }
}

function renderRemoteTabMenu() {
  const menu = document.getElementById('remoteTabMenu');
  const body = document.getElementById('remoteTabMenuBody');
  if (!menu || !body) return;
  body.innerHTML = '';
  const filterRow = document.getElementById('remoteTabFilterRow');
  if (filterRow) filterRow.style.display = remoteServers.length > 1 ? '' : 'none';
  const visible = filteredRemoteServers();
  if (!remoteServers.length) {
    const empty = document.createElement('div');
    empty.className = 'remote-tab-empty';
    empty.textContent = remoteCatalogError || 'No remote SSH servers are configured.';
    body.appendChild(empty);
  } else if (!visible.length) {
    const empty = document.createElement('div');
    empty.className = 'remote-tab-empty';
    empty.textContent = 'No servers match this filter.';
    body.appendChild(empty);
  } else {
    visible.forEach(server => {
      const group = document.createElement('div');
      group.className = 'remote-server-group';
      const health = remoteStatus[server.id] || {};
      const title = document.createElement('span');
      title.className = 'remote-server-title';
      title.appendChild(statusDot(
        (health.web === 'up' || health.ssh === 'up') ? 'up'
          : (health.web === 'down' || health.ssh === 'down') ? 'down'
          : undefined
      ));
      title.appendChild(document.createTextNode(remoteServerLabel(server)));
      const detail = document.createElement('small');
      detail.textContent = server.web_hostname || server.id;
      title.appendChild(detail);
      group.appendChild(title);

      if (server.web_hostname) {
        const webItem = document.createElement('button');
        webItem.type = 'button';
        webItem.className = 'remote-tab-item remote-server-action';
        webItem.appendChild(statusDot(health.web));
        webItem.appendChild(document.createTextNode('Web Terminal'));
        const webDetail = document.createElement('small');
        webDetail.textContent = health.web === 'down'
          ? 'Unreachable — ' + server.web_hostname
          : server.web_hostname;
        webItem.appendChild(webDetail);
        webItem.addEventListener('click', () => addRemoteWebTab(server.id));
        group.appendChild(webItem);
      } else {
        const webItem = document.createElement('button');
        webItem.type = 'button';
        webItem.className = 'remote-tab-item remote-server-action';
        webItem.disabled = true;
        webItem.textContent = 'Web Terminal';
        const webDetail = document.createElement('small');
        webDetail.textContent = 'Web hostname unavailable';
        webItem.appendChild(webDetail);
        group.appendChild(webItem);
      }

      const sshItem = document.createElement('button');
      sshItem.type = 'button';
      sshItem.className = 'remote-tab-item remote-server-action';
      sshItem.appendChild(statusDot(health.ssh));
      sshItem.appendChild(document.createTextNode('SSH Session'));
      const sshDetail = document.createElement('small');
      const sshWhere = server.ssh_mode === 'tunnel' ? 'Cloudflare tunnel' : 'Direct SSH';
      const sshHost = server.ssh_hostname || '';
      if (sshHost) {
        sshDetail.textContent = (health.ssh === 'down' ? 'Unreachable — ' : '') + sshHost + ' · ' + sshWhere;
      } else {
        sshDetail.textContent = health.ssh === 'down' ? sshWhere + ' — unreachable' : sshWhere;
      }
      sshItem.appendChild(sshDetail);
      sshItem.addEventListener('click', () => addRemoteTab(server.id));
      group.appendChild(sshItem);
      body.appendChild(group);
    });
  }
  const refresh = document.createElement('button');
  refresh.type = 'button';
  refresh.className = 'remote-tab-item';
  refresh.style.borderTop = '1px solid #0f3460';
  refresh.style.marginTop = '4px';
  refresh.textContent = '↻ Refresh server list & status';
  refresh.addEventListener('click', async () => {
    remoteCatalogError = 'Refreshing…';
    remoteStatus = {};
    remoteStatusLoaded = false;
    remoteStatusError = '';
    renderRemoteTabMenu();
    await loadRemoteServers(true);
    await loadServerStatus(true);
  });
  body.appendChild(refresh);
}

function statusDot(state) {
  // Before the first response every dot is 'pending'; afterwards a missing
  // state means unknown, so a failure degrades to grey instead of pulsing.
  const resolved = state || (remoteStatusLoaded ? 'unknown' : 'pending');
  const dot = document.createElement('span');
  dot.className = 'server-dot ' + resolved;
  dot.title = resolved === 'unknown' && remoteStatusError
    ? 'Status unavailable: ' + remoteStatusError
    : 'Status: ' + (resolved === 'pending' ? 'checking…' : resolved);
  return dot;
}

async function loadServerStatus(force) {
  if (remoteStatusInFlight) return remoteStatus;
  remoteStatusInFlight = true;
  try {
    const response = await fetch('/api/server-status' + (force ? '?refresh=1' : ''), {
      cache: 'no-store'
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(data.error || ('HTTP ' + response.status));
    remoteStatus = data.status || {};
    remoteStatusError = data.error || '';
  } catch (error) {
    // Never leave the dots pulsing: a failed probe is reported as unknown, with
    // the reason on the tooltip, so the panel can't look like it is still working.
    remoteStatus = {};
    remoteStatusError = String((error && error.message) || error);
  }
  remoteStatusLoaded = true;
  remoteStatusInFlight = false;
  renderRemoteTabMenu();
  return remoteStatus;
}

async function loadRemoteServers(force) {
  try {
    const response = await fetch('/api/servers' + (force ? '?refresh=1' : ''), {
      cache: 'no-store'
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(data.error || ('HTTP ' + response.status));
    remoteServers = Array.isArray(data.servers) ? data.servers : [];
    remoteCatalogError = data.error || '';
  } catch (error) {
    remoteServers = [];
    remoteCatalogError = 'Remote servers unavailable: ' + (error.message || error);
  }
  renderRemoteTabMenu();
  return remoteServers;
}

function toggleRemoteTabMenu(event) {
  if (event) event.stopPropagation();
  const menu = document.getElementById('remoteTabMenu');
  if (!menu) return;
  menu.classList.toggle('open');
  // Probe lazily: opening the panel is the only time status is worth spending
  // a round of TCP connects on. The backend caches for WEBTERMINAL_SERVER_STATUS_TTL.
  if (menu.classList.contains('open')) {
    const input = document.getElementById('remoteTabFilter');
    if (input) {
      input.value = '';
      renderRemoteTabMenu();
      // Skip the autofocus on touch devices so the on-screen keyboard doesn't
      // cover the list the user just asked to see.
      if (!window.matchMedia('(pointer: coarse)').matches) input.focus();
    }
    loadServerStatus(false);
  }
}

function closeRemoteTabMenu() {
  const menu = document.getElementById('remoteTabMenu');
  if (menu) menu.classList.remove('open');
}

function buildRemoteWebUrl(server) {
  return server && server.web_hostname ? 'https://' + server.web_hostname + '/' : 'about:blank';
}

function addRemoteWebTab(serverId) {
  closeRemoteTabMenu();
  const server = remoteServers.find(item => item.id === serverId);
  if (!server || !server.web_hostname) {
    showToast('Remote Web Terminal is unavailable', true);
    return;
  }
  tabCounter++;
  const remoteNumber = tabs.filter(tab => tab.type === 'web' && tab.serverId === server.id).length + 1;
  const tab = {
    id: 'tab-' + tabCounter,
    name: server.name + ' · Web ' + remoteNumber,
    type: 'web',
    serverId: server.id
  };
  tabs.push(tab);
  const iframe = document.createElement('iframe');
  iframe.id = 'frame-' + tab.id;
  iframe.allow = 'clipboard-read; clipboard-write';
  iframe.src = buildRemoteWebUrl(server);
  document.getElementById('termContainer').appendChild(iframe);
  if (!isSplitActive()) switchTab(tab.id);
  renderTabs();
  saveTabs();
}

async function ensureRemoteWindow(tab) {
  if (!tab || tab.type !== 'ssh' || !tab.serverId) return true;
  const response = await fetch('/api/remote-tab', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ server_id: tab.serverId, slot: tab.windowSlot, name: tab.name })
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || ('HTTP ' + response.status));
  // An already-live remote window keeps its server-side name. This can differ
  // from stale localStorage on another device, so adopt it before rendering.
  if (typeof data.name === 'string' && data.name && tab.name !== data.name) {
    tab.name = data.name;
    if (tabs.includes(tab)) { renderTabs(); saveTabs(); }
  }
  return true;
}

async function addRemoteTab(serverId) {
  closeRemoteTabMenu();
  const server = remoteServers.find(item => item.id === serverId);
  if (!server) {
    showToast('Remote server is no longer available', true);
    return;
  }
  const slot = nextTabWindowSlot();
  const remoteNumber = tabs.filter(tab => tab.type === 'ssh' && tab.serverId === server.id).length + 1;
  const candidate = {
    name: server.name + ' · Shell ' + remoteNumber,
    type: 'ssh',
    serverId: server.id,
    sshMode: server.ssh_mode,
    windowSlot: slot
  };
  try {
    showToast('Starting SSH session for ' + server.name + '…');
    await ensureRemoteWindow(candidate);
  } catch (error) {
    showToast('Remote tab failed: ' + (error.message || error), true);
    return;
  }

  tabCounter++;
  const tab = {
    id: 'tab-' + tabCounter,
    name: candidate.name,
    type: 'ssh',
    serverId: server.id,
    sshMode: server.ssh_mode,
    windowSlot: slot
  };
  tabs.push(tab);
  const iframe = document.createElement('iframe');
  iframe.id = 'frame-' + tab.id;
  iframe.allow = 'clipboard-read; clipboard-write';
  iframe.src = buildTermUrl(tab);
  document.getElementById('termContainer').appendChild(iframe);
  if (!isSplitActive()) switchTab(tab.id);
  renderTabs();
  saveTabs();
  showToast('Connected tab ready: ' + server.name);
}

// --- End Split Screen System ---

function buildTermUrl(tab, overrides) {
  const s = getSettings();
  if (overrides && typeof overrides === 'object') {
    Object.assign(s, overrides);
  }
  const params = new URLSearchParams();
  const slot = tab && Number.isInteger(tab.windowSlot) ? tab.windowSlot : 0;
  // Include active slots list only when explicitly provided (page restore / reconnect).
  // Single-tab additions skip cleanup to avoid races.
  const arg = s._activeSlots ? slot + ':' + s._activeSlots : String(slot);
  params.append('arg', arg);
  if (s.fontSize && s.fontSize !== '15') params.set('fontSize', s.fontSize);
  if (s.fontFamily) params.set('fontFamily', s.fontFamily);
  if (s.cursorStyle && s.cursorStyle !== 'block') params.set('cursorStyle', s.cursorStyle);
  if (!s.cursorBlink) params.set('cursorBlink', 'false');
  if (s.scrollback && s.scrollback !== '10000') params.set('scrollback', s.scrollback);
  if (s.disableLeaveAlert) params.set('disableLeaveAlert', 'true');
  if (s._t) params.set('_t', String(s._t));
  // Mobile/touch: use DOM renderer so terminal text exists in the DOM (enables selection/copy readback).
  if (isCoarsePointer && isCoarsePointer()) params.set('rendererType', 'dom');
  params.set('theme', JSON.stringify({
    background: s.colorBg,
    foreground: s.colorFg,
    cursor: s.colorCursor,
    selectionBackground: s.colorSelection,
  }));
  const qs = params.toString();
  return '/ut/__TTYD_PORT__/' + (qs ? '?' + qs : '');
}

function saveTabs() {
  try {
    localStorage.setItem('ttyd_tabs', JSON.stringify(tabs.map(t => ({
      name: t.name,
      windowSlot: t.windowSlot,
      type: t.type || 'shell',
      wsPort: t.wsPort,
      serverId: t.serverId,
      sshMode: t.sshMode
    }))));
  } catch(e) {}
}

function nextTabWindowSlot() {
  const slot = nextWindowSlot;
  nextWindowSlot += 1;
  return slot;
}

function addTab(slot, name) {
  tabCounter++;
  const id = 'tab-' + tabCounter;
  // When opened from the session picker, attach to a specific existing tmux
  // window slot; otherwise grab the next free slot. (Guard against being called
  // as an event handler where the first arg would be an Event.)
  const useSlot = Number.isInteger(slot) ? slot : nextTabWindowSlot();
  if (Number.isInteger(slot) && slot >= nextWindowSlot) nextWindowSlot = slot + 1;
  const tab = { id, name: (typeof name === 'string' && name) ? name : ('Shell ' + tabCounter), windowSlot: useSlot, openedAt: Date.now() };
  tabs.push(tab);
  const iframe = document.createElement('iframe');
  iframe.id = 'frame-' + id;
  iframe.allow = 'clipboard-read; clipboard-write';
  iframe.src = buildTermUrl(tab);
  document.getElementById('termContainer').appendChild(iframe);
  if (!isSplitActive()) {
    switchTab(id);
  }
  renderTabs();
  saveTabs();
  // The tmux window appears once the iframe attaches; label it then.
  scheduleTabMetaRefresh(1500);
}

function buildDesktopUrl(wsPort) {
  return '/noVNC/vnc.html?autoconnect=true&resize=scale&reconnect=true&reconnect_delay=1000&path=vnc-ws/' +
    encodeURIComponent(String(wsPort)) + '/websockify';
}

async function loadDesktopIframe(iframe, tab) {
  try {
    const resp = await fetch('/api/desktop', { cache: 'no-store' });
    if (!resp.ok) {
      const msg = await resp.text().catch(() => '');
      throw new Error(msg || ('desktop start failed: HTTP ' + resp.status));
    }
    const data = await resp.json();
    if (!data || !data.ok || !data.ws_port) throw new Error('desktop start failed');
    tab.wsPort = data.ws_port;
    iframe.src = buildDesktopUrl(data.ws_port);
    saveTabs();
    showToast('Desktop ready');
  } catch (err) {
    console.error(err);
    showToast('Desktop failed: ' + (err && err.message ? err.message : err), 'error');
  }
}

function addDesktopTab() {
  // If a desktop tab already exists, just switch to it
  const existing = tabs.find(t => t.type === 'desktop');
  if (existing) {
    switchTab(existing.id);
    const iframe = document.getElementById('frame-' + existing.id);
    if (iframe) loadDesktopIframe(iframe, existing);
    return;
  }
  tabCounter++;
  const id = 'tab-' + tabCounter;
  const tab = { id, name: 'Desktop', type: 'desktop' };
  tabs.push(tab);
  const iframe = document.createElement('iframe');
  iframe.id = 'frame-' + id;
  iframe.allow = 'clipboard-read; clipboard-write';
  iframe.src = 'about:blank';
  document.getElementById('termContainer').appendChild(iframe);
  switchTab(id);
  renderTabs();
  saveTabs();
  loadDesktopIframe(iframe, tab);
}

// Shell code that sets $W to the id of the window at exactly this slot, or to
// nothing when it is gone. Target "$W", never "main:<slot>": without a window
// 5, tmux takes "main:5" as a name and picks one called "5foo".
function tmuxFindWindow(slot) {
  return 'W=$(tmux list-windows -t ' + TMUX_SESSION + " -F '#{window_index} #{window_id}' 2>/dev/null | sed -n 's/^" + slot + " //p')";
}

// Explicitly tear down a single tab's tmux window. The server no longer infers
// deletions from a client's tab list (that wiped other devices' sessions), so a
// closed tab must close its own window directly. Shell tabs only — desktop tabs
// are VNC and have no tmux window.
function killTabWindow(slot) {
  if (!Number.isInteger(slot)) return;
  const cmd = tmuxFindWindow(slot) + '; [ -z "$W" ] || tmux kill-window -t "$W" 2>/dev/null || true';
  fetch('/api/exec', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ command: cmd })
  }).catch(() => {});
}

function closeTab(id, e) {
  if (e) e.stopPropagation();
  const closing = removeTab(id);
  if (closing && isTerminalTab(closing) && Number.isInteger(closing.windowSlot)) {
    killTabWindow(closing.windowSlot);
  }
}

// Take a tab off this device only; its tmux window, if any, is left alone.
// Returns the removed tab, or null when it is the last one (always kept).
function removeTab(id) {
  if (tabs.length <= 1) return null;
  // If this tab is in a split pane, remove that pane first
  if (isSplitActive() && findPaneNode(splitRoot, id)) {
    closeSplitPane(id);
  }
  const idx = tabs.findIndex(t => t.id === id);
  const closing = tabs[idx];
  const iframe = document.getElementById('frame-' + id);
  if (iframe) iframe.remove();
  tabs.splice(idx, 1);
  if (activeTabId === id) {
    const newIdx = Math.min(idx, tabs.length - 1);
    switchTab(tabs[newIdx].id);
  }
  renderTabs();
  saveTabs();
  return closing;
}

function switchTab(id) {
  activeTabId = id;
  updateDocumentTitle();
  if (isSplitActive()) {
    const focusId = focusedPaneTabId;
    const focusedPane = focusId ? findPaneNode(splitRoot, focusId) : null;
    if (focusedPane && focusedPane.tabId === id) {
      // Already showing in focused pane — no-op
    } else {
      const targetPane = findPaneNode(splitRoot, id);
      if (targetPane && focusedPane) {
        // Tab is in another pane — swap the two panes' content
        const oldTabId = focusedPane.tabId;
        focusedPane.tabId = id;
        targetPane.tabId = oldTabId;
        renderSplitLayout();
        focusSplitPane(id);
        saveSplitState();
      } else if (focusedPane) {
        // Tab not in any pane — put it in the focused pane
        focusedPane.tabId = id;
        renderSplitLayout();
        focusSplitPane(id);
        saveSplitState();
      }
    }
    // Update tab bar highlight
    document.querySelectorAll('#tabBar .tab').forEach(el => {
      el.classList.toggle('active', el.dataset.tabId === id);
    });
    revealActiveTab();
    return;
  }
  getAllIframes().forEach(f => f.classList.remove('active'));
  const frame = document.getElementById('frame-' + id);
  if (frame) {
    // Lazy-load: if iframe hasn't loaded its real URL yet, load it now
    if (frame.dataset.lazySrc && (!frame.src || frame.src === 'about:blank' || frame.src.endsWith('/blank'))) {
      frame.src = frame.dataset.lazySrc;
      delete frame.dataset.lazySrc;
    }
    frame.classList.add('active');
  }
  // Update tab classes without rebuilding DOM
  document.querySelectorAll('#tabBar .tab').forEach(el => {
    el.classList.toggle('active', el.dataset.tabId === id);
  });
  revealActiveTab();
}

// The active tab widens to show its whole label, which can push it past the
// edge of the tab bar: scroll the bar (only the bar) to bring it back.
function revealActiveTab() {
  const bar = document.getElementById('tabBar');
  const el = bar && bar.querySelector('.tab.active');
  if (!el) return;
  const b = bar.getBoundingClientRect();
  const r = el.getBoundingClientRect();
  if (r.left < b.left) bar.scrollLeft -= b.left - r.left;
  else if (r.right > b.right) bar.scrollLeft += Math.min(r.right - b.right, r.left - b.left);
}

function renderTabs() {
  updateDocumentTitle();
  const bar = document.getElementById('tabBar');
  bar.innerHTML = '';
  tabs.forEach((t, index) => {
    const tab = document.createElement('div');
    tab.className = 'tab' + (t.id === activeTabId ? ' active' : '');
    tab.dataset.tabId = t.id;
    tab.addEventListener('pointerdown', startTabDrag);
    tab.addEventListener('click', e => { if (!e.detail || !tab.dataset.dragged) switchTab(t.id); });
    tab.addEventListener('dblclick', (e) => {
      e.preventDefault();
      e.stopPropagation();
      if (tab.dataset.dragged) return;
      const label = tab.querySelector('.tab-label');
      if (label) startRename(t.id, label);
    });

    const number = document.createElement('span');
    number.className = 'tab-number';
    number.textContent = index + 1;
    tab.appendChild(number);
    const label = document.createElement('span');
    label.className = 'tab-label';
    label.textContent = tabDisplayName(t);
    tab.title = tabTooltip(t);
    tab.appendChild(label);

    if (tabs.length > 1) {
      const close = document.createElement('span');
      close.className = 'tab-close';
      close.innerHTML = '&times;';
      close.addEventListener('click', (e) => { e.stopPropagation(); closeTab(t.id); });
      tab.appendChild(close);
    }
    bar.appendChild(tab);
  });
  updatePaneStatusBars();
  revealActiveTab();
}

function startRename(id, labelEl) {
  const t = tabs.find(t => t.id === id);
  if (!t) return;
  const oldName = t.name;
  const autoLabel = tabHasAutoLabel(t);
  const input = document.createElement('input');
  input.type = 'text';
  // A tab labelled from its folder and command starts empty: typing a name
  // replaces the label, leaving it empty keeps it.
  input.value = autoLabel ? '' : t.name;
  input.placeholder = tabDisplayName(t);
  input.style.cssText = 'background:#0f3460;border:1px solid #e94560;color:#e2e2e2;font-size:12px;padding:1px 4px;border-radius:3px;width:80px;outline:none;';
  let done = false;
  const finish = () => {
    if (done) return;
    done = true;
    let val = input.value.trim();
    // Clearing a typed name brings back the folder + command label.
    if (!val && isTerminalTab(t) && !t.serverId) val = autoLabel ? oldName : defaultTabName(t);
    if (val) {
      t.name = val;
      if (isTerminalTab(t) && val !== oldName) {
        syncWindowName(t.windowSlot, val).catch(async (error) => {
          showToast('Could not sync tab name: ' + (error.message || error), true);
          // tmux is authoritative. If the rename failed, restore whatever name
          // the server currently has; only fall back to the old local value if
          // even that read is unavailable.
          try {
            const sessions = await fetchSessions();
            reconcileSessionNames(sessions);
            const overlay = document.getElementById('sessionsModal');
            if (overlay && overlay.classList.contains('open')) renderSessionList(sessions);
          } catch (e) {
            t.name = oldName;
            renderTabs();
            saveTabs();
          }
        });
      }
    }
    renderTabs();
    saveTabs();
  };
  input.addEventListener('blur', finish);
  input.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') { e.preventDefault(); finish(); }
    if (e.key === 'Escape') { done = true; renderTabs(); }
  });
  input.addEventListener('click', (e) => e.stopPropagation());
  input.addEventListener('dblclick', (e) => e.stopPropagation());
  labelEl.replaceWith(input);
  input.focus();
  input.select();
}

function renameTab(id, name) {
  const t = tabs.find(t => t.id === id);
  if (t) { t.name = name; renderTabs(); }
}

// --- Tab labels: current folder + latest command ---------------------------
// A local terminal tab that still has its default "Shell N" name is labelled
// "<folder>: <latest command>". Both come from tmux: the folder of the
// window's active pane, and the command line the bash PS0 hook (TAB_CMD_HOOK
// in auth.py) stored when that command started. Without the hook (zsh, or a
// window opened before the hook existed), a running program other than the
// idle shell stands in for the command. A name the user typed always wins.
// Remote SSH tabs keep their server name: the local tmux pane only sees ssh.
const DEFAULT_TAB_NAME_RE = /^Shell \\d+$/;
const IDLE_SHELL_RE = /^-?(?:bash|zsh|sh|dash|fish|ksh|tcsh|csh)$/;
// Each poll is an /api/exec (one sudo per call), so the background poll is
// slow. Pressing Enter in a terminal refreshes within half a second, and
// that hook is attached by a cheap local scan that makes no request.
const TAB_META_POLL_MS = 15000;
const TAB_HOOK_SCAN_MS = 2000;
let tabMetaHome = '';
let tabMetaInFlight = false;
let tabMetaPending = false;
let tabMetaSoonTimer = null;

function defaultTabName(t) {
  return 'Shell ' + (parseInt(String(t.id).replace(/^tab-/, ''), 10) || 1);
}

function tabHasAutoLabel(t) {
  return isTerminalTab(t) && !t.serverId && DEFAULT_TAB_NAME_RE.test(t.name || '');
}

function tabFolderName(path) {
  if (!path) return '';
  if (tabMetaHome && path === tabMetaHome) return '~';
  const parts = path.split('/').filter(Boolean);
  return parts.length ? parts[parts.length - 1] : '/';
}

// "<folder>: <command>" from a tmux window's folder, the command the PS0
// hook stored, and the program running in it. Tabs and the session list both
// use it, so they always agree.
function metaAutoLabel(path, lastCmd, curCmd) {
  const dir = tabFolderName(path);
  let cmd = lastCmd || '';
  if (!cmd && curCmd && !IDLE_SHELL_RE.test(curCmd)) cmd = curCmd;
  if (dir && cmd) return dir + ': ' + cmd;
  return dir || cmd;
}

function tabAutoLabel(t) {
  return metaAutoLabel(t.cwd, t.lastCmd, t.curCmd);
}

// Session list rows: same rule as tabs. A window with a typed name, or a
// remote SSH window, keeps its name.
function sessionAutoLabel(s) {
  if (s.serverId || !DEFAULT_TAB_NAME_RE.test(s.name || '')) return '';
  return metaAutoLabel(s.path, s.lastCmd, s.cmd);
}

function sessionDisplayName(s) {
  return sessionAutoLabel(s) || s.name;
}

function tabDisplayName(t) {
  if (!t) return '';
  return (tabHasAutoLabel(t) && tabAutoLabel(t)) || t.name;
}

// Tooltip: the full label, the folder + command label when a typed name
// hides it, and the full path of the folder.
function tabTooltip(t) {
  const lines = [tabDisplayName(t)];
  if (isTerminalTab(t) && !t.serverId) {
    const auto = tabAutoLabel(t);
    if (auto && lines.indexOf(auto) === -1) lines.push(auto);
    if (t.cwd && tabFolderName(t.cwd) !== t.cwd) lines.push(t.cwd);
  }
  if (canNest()) lines.push('Drag into a pane to split · Double-click to rename');
  return lines.join('\\n');
}

// Refresh labels in place: rebuilding the tab bar would throw away a rename
// that is being typed.
function updateTabLabels() {
  let activeResized = false;
  document.querySelectorAll('#tabBar .tab').forEach(el => {
    const t = tabs.find(x => x.id === el.dataset.tabId);
    const label = el.querySelector('.tab-label');
    if (!t || !label) return;
    const text = tabDisplayName(t);
    if (label.textContent !== text) {
      label.textContent = text;
      if (t.id === activeTabId) activeResized = true;
    }
    const tip = tabTooltip(t);
    if (el.title !== tip) el.title = tip;
  });
  updatePaneStatusBars();
  if (activeResized) revealActiveTab();
  updateDocumentTitle();
}

function applyTabMeta(sessions) {
  const bySlot = new Map(sessions.map(s => [s.slot, s]));
  let changed = false;
  tabs.forEach(t => {
    if (!isTerminalTab(t) || t.serverId || !Number.isInteger(t.windowSlot)) return;
    const s = bySlot.get(t.windowSlot);
    if (!s || s.serverId) return;
    if (t.cwd !== s.path || t.lastCmd !== s.lastCmd || t.curCmd !== s.cmd) {
      t.cwd = s.path;
      t.lastCmd = s.lastCmd;
      t.curCmd = s.cmd;
      changed = true;
    }
  });
  if (changed) updateTabLabels();
  return changed;
}

async function refreshTabMeta() {
  if (document.hidden) return;
  if (!tabs.some(t => isTerminalTab(t) && !t.serverId)) return;
  if (tabMetaInFlight) { tabMetaPending = true; return; }
  tabMetaInFlight = true;
  try {
    applyTabMeta(await fetchSessions());
  } catch (e) {
  } finally {
    tabMetaInFlight = false;
    if (tabMetaPending) { tabMetaPending = false; scheduleTabMetaRefresh(200); }
  }
}

function scheduleTabMetaRefresh(delay) {
  clearTimeout(tabMetaSoonTimer);
  tabMetaSoonTimer = setTimeout(refreshTabMeta, delay);
}

// Refresh soon after Enter in a terminal, so a new command or a `cd` shows
// in the tab without waiting for the next poll.
function hookTermFramesForTabMeta() {
  if (document.hidden) return;
  tabs.forEach(t => {
    if (!isTerminalTab(t) || t.serverId) return;
    const f = document.getElementById('frame-' + t.id);
    // A lazy frame has not loaded ttyd yet: nothing to hook.
    if (!f || f.dataset.lazySrc) return;
    let term = null;
    try { term = f.contentWindow ? findTerminalObject(f.contentWindow) : null; } catch (e) { return; }
    if (!term || term.__wtTabMetaHooked || typeof term.onData !== 'function') return;
    term.__wtTabMetaHooked = true;
    try {
      term.onData(d => { if (typeof d === 'string' && d.indexOf('\\r') !== -1) scheduleTabMetaRefresh(400); });
    } catch (e) {}
  });
}

setInterval(refreshTabMeta, TAB_META_POLL_MS);
setInterval(hookTermFramesForTabMeta, TAB_HOOK_SCAN_MS);
document.addEventListener('visibilitychange', () => {
  if (!document.hidden) scheduleTabMetaRefresh(150);
});

// --- Session picker: list/open/rename/kill tmux windows across devices ---
// Every terminal "session" is a tmux window under the shared `main` session for
// this user, so it already persists server-side and across devices. The picker
// just enumerates those windows (via /api/exec) and lets the user attach any of
// them on the current device. Opening = attach (live-mirrored, not a copy).

// Slots checked in the session picker, for "Tile selected". Persists across
// refreshes; pruned to live slots whenever the list re-renders.
let sessSelected = new Set();

// Last rendered session list, so "send" can tell local windows from remote
// SSH ones without a second round-trip.
let sessLast = [];

function updateTileSelectedBtn() {
  const btn = document.getElementById('tileSelectedBtn');
  if (btn) {
    const n = sessSelected.size;
    btn.disabled = n === 0;
    btn.innerHTML = '&#9707; Tile selected' + (n ? ' (' + n + ')' : '');
  }

  const selectedTotal = sessSelected.size;
  const selectedSendable = sessLast.filter(s => sessSelected.has(s.slot) && sessIsSendable(s)).length;
  const activeAvailable = sessSendTargets('active').ok.length > 0;
  ['sessSendDefaultBtn', 'sessNoteSendDefaultBtn'].forEach(id => {
    const send = document.getElementById(id);
    if (!send) return;
    if (selectedTotal) {
      send.disabled = selectedSendable === 0;
      send.textContent = 'Send to selected' + (selectedSendable ? ' (' + selectedSendable + ')' : '');
      send.title = selectedSendable ? 'Send to checked sessions' : 'No checked local terminal sessions';
    } else {
      send.disabled = !activeAvailable;
      send.textContent = 'Send to active';
      send.title = activeAvailable ? 'Send to the active terminal tab' : 'The active tab is not a local terminal';
    }
  });
}

function sessEscHtml(s) {
  return String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

// Persist a tab's name as the tmux window name so it shows identically on every
// device. automatic-rename is turned off so the chosen label sticks instead of
// reverting to the running command.
async function syncWindowName(slot, name, refreshOpenManager) {
  if (!Number.isInteger(slot) || !name) throw new Error('invalid session name');
  const cmd = tmuxFindWindow(slot) + '; [ -n "$W" ] || { echo "its session has ended" >&2; exit 1; }; '
            + 'tmux setw -t "$W" automatic-rename off 2>/dev/null; '
            + 'tmux rename-window -t "$W" ' + sessShqStrict(name) + ' 2>/dev/null';
  const res = await fetch('/api/exec', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ command: cmd })
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || data.exit_code !== 0) throw new Error(data.stderr || ('HTTP ' + res.status));

  const cached = sessLast.find(s => s.slot === slot);
  if (cached) { cached.name = name; cached.autoRename = false; }
  const overlay = document.getElementById('sessionsModal');
  if (refreshOpenManager !== false && overlay && overlay.classList.contains('open')) {
    renderSessionList(await fetchSessions());
  }
  return true;
}

function sessFmtAgo(epoch) {
  const n = parseInt(epoch, 10);
  if (!n) return '';
  const d = Math.max(0, Math.floor(Date.now() / 1000) - n);
  if (d < 5) return 'active now';
  if (d < 60) return d + 's ago';
  if (d < 3600) return Math.floor(d / 60) + 'm ago';
  if (d < 86400) return Math.floor(d / 3600) + 'h ago';
  return Math.floor(d / 86400) + 'd ago';
}

async function fetchSessions() {
  const fmt = '#{window_index}\\t#{window_name}\\t#{pane_current_command}\\t#{window_activity}\\t#{window_panes}\\t#{@webterminal_server_id}\\t#{automatic-rename}\\t#{pane_current_path}\\t#{@webterminal_cmd}';
  // The trailing "~<dir>" line is the user's home (/api/exec runs there), so
  // tab labels can show it as "~".
  const res = await fetch('/api/exec', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ command: "tmux list-windows -t " + TMUX_SESSION + " -F '" + fmt + "' 2>/dev/null" + '; echo "~$(pwd -P)"' })
  });
  const data = await res.json().catch(() => ({}));
  // A failed request must not look like "no sessions": callers would treat
  // every open tab as ended. The home line is printed even without tmux.
  if (!res.ok || !/^~/m.test(data.stdout || '')) throw new Error(data.error || ('HTTP ' + res.status));
  // tmux 3.4 prints "$" in option values as "\\$".
  const optText = v => String(v || '').split('\\\\$').join('$');
  const out = [];
  (data.stdout || '').split('\\n').forEach(line => {
    if (!line.trim()) return;
    if (line.charAt(0) === '~') { tabMetaHome = line.slice(1); return; }
    const p = line.split('\\t');
    const slot = parseInt(p[0], 10);
    if (!Number.isInteger(slot)) return;
    out.push({ slot: slot, name: p[1] || ('Shell ' + slot), cmd: p[2] || '', activity: p[3] || '',
               panes: p[4] || '1', serverId: (p[5] || '').trim(),
               autoRename: p[6] === '1' || p[6] === 'on',
               path: optText(p[7]), lastCmd: optText(p[8]).trim() });
  });
  out.sort((a, b) => a.slot - b.slot);
  return out;
}

// Keep the browser and tmux views of a terminal name identical. tmux is the
// source of truth once a window has an explicit name. Legacy windows that are
// still automatically named (usually "bash", "node", etc.) are migrated once
// from the saved browser label, then automatic rename is disabled.
function reconcileSessionNames(sessions) {
  const bySlot = new Map(sessions.map(s => [s.slot, s]));
  let changed = false;
  tabs.filter(isTerminalTab).forEach(tab => {
    const session = bySlot.get(tab.windowSlot);
    if (!session || !session.name) return;
    if (session.autoRename && tab.name) {
      session.name = tab.name;
      session.autoRename = false;
      syncWindowName(tab.windowSlot, tab.name, false).catch((error) => {
        console.warn('Could not migrate tmux window name for slot ' + tab.windowSlot, error);
      });
    } else if (tab.name !== session.name) {
      tab.name = session.name;
      changed = true;
    }
  });
  if (changed) {
    renderTabs();
    saveTabs();
  }
  return changed;
}

// A tmux window created for a remote SSH tab carries @webterminal_server_id.
// Those (and desktop/remote-web tabs, which are iframes and have no tmux window
// at all) are never valid targets for "send command" — typing into them would
// land in a remote shell the user didn't select.
function sessIsSendable(s) { return !s.serverId; }

async function openSessions() {
  const overlay = document.getElementById('sessionsModal');
  const body = document.getElementById('sessionsList');
  if (!overlay || !body) return;
  overlay.classList.add('open');
  body.innerHTML = '<div style="color:#9a9abf;padding:16px">Loading sessions…</div>';
  try { renderSessionList(await fetchSessions()); }
  catch (e) { body.innerHTML = '<div style="color:#e94560;padding:16px">Failed to load sessions.</div>'; }
}

function closeSessions() {
  const overlay = document.getElementById('sessionsModal');
  if (overlay) overlay.classList.remove('open');
  closeSessQuickPicker();
  closeSessNotes();
}

function renderSessionList(sessions) {
  const body = document.getElementById('sessionsList');
  if (!body) return;
  reconcileSessionNames(sessions);
  // Fresh folder/command data: bring the tab labels up to date as well.
  applyTabMeta(sessions);
  sessLast = sessions;
  updateClearEndedBtn(sessions);
  if (!sessions.length) {
    body.innerHTML = '<div style="color:#9a9abf;padding:16px">No live sessions found.</div>';
    sessSelected.clear();
    updateTileSelectedBtn();
    return;
  }
  const openHere = new Set(tabs.filter(t => isTerminalTab(t) && Number.isInteger(t.windowSlot)).map(t => t.windowSlot));
  // Drop any checked slots that no longer exist, then refresh the button.
  const liveSlots = new Set(sessions.map(s => s.slot));
  [...sessSelected].forEach(sl => { if (!liveSlots.has(sl)) sessSelected.delete(sl); });
  body.innerHTML = '';
  sessions.forEach(s => {
    const here = openHere.has(s.slot);
    const label = sessionDisplayName(s);
    // When the label replaces the window's name, keep that name in the
    // sub-line: rename and the tmux window still go by it.
    const sub = [label !== s.name ? s.name : '', 'slot ' + s.slot, s.cmd, sessFmtAgo(s.activity),
                 (parseInt(s.panes, 10) > 1 ? s.panes + ' panes' : '')].filter(Boolean).join(' · ');
    const tip = [label];
    if (label !== s.name) tip.push(s.name);
    if (!s.serverId && s.path) tip.push(s.path);
    const row = document.createElement('div');
    row.className = 'session-row';
    const cb = document.createElement('input');
    cb.type = 'checkbox';
    cb.className = 'session-check';
    cb.title = 'Select for "Tile selected"';
    cb.checked = sessSelected.has(s.slot);
    cb.onchange = () => { if (cb.checked) sessSelected.add(s.slot); else sessSelected.delete(s.slot); updateTileSelectedBtn(); };
    row.appendChild(cb);
    const info = document.createElement('div');
    info.className = 'session-info';
    info.title = tip.join('\\n');
    info.innerHTML = '<div class="session-name">' + sessEscHtml(label)
                   + (here ? ' <span class="session-badge">open here</span>' : '')
                   + (sessIsSendable(s) ? '' : ' <span class="session-badge remote">remote</span>') + '</div>'
                   + '<div class="session-sub">' + sessEscHtml(sub) + '</div>';
    const actions = document.createElement('div');
    actions.className = 'session-actions';
    const openBtn = document.createElement('button');
    openBtn.className = 'fp-btn';
    openBtn.textContent = here ? 'Focus' : 'Open';
    openBtn.onclick = () => { openSessionSlot(s.slot, s.name); closeSessions(); };
    const killBtn = document.createElement('button');
    killBtn.className = 'fp-btn danger';
    killBtn.innerHTML = '&#10005;';
    killBtn.title = 'Kill session';
    killBtn.onclick = (ev) => { ev.stopPropagation(); killSession(s.slot, label); };
    actions.appendChild(openBtn);
    actions.appendChild(killBtn);
    row.appendChild(info);
    row.appendChild(actions);
    body.appendChild(row);
  });
  updateTileSelectedBtn();
}

// --- Clear ended tabs --------------------------------------------------------
// A tab outlives its tmux window when the shell exits or another device kills
// the session: tmux then shows some other window in it. Desktop and remote-web
// tabs never have a window, so they are never "ended".
// A tab that just opened is skipped until its iframe has had time to attach
// and create the window.
const TAB_ATTACH_GRACE_MS = 5000;

function endedTabs(sessions) {
  const live = new Set(sessions.map(s => s.slot));
  const now = Date.now();
  return tabs.filter(t => isTerminalTab(t) && Number.isInteger(t.windowSlot) && !live.has(t.windowSlot)
                       && now - (t.openedAt || 0) >= TAB_ATTACH_GRACE_MS);
}

function updateClearEndedBtn(sessions) {
  const btn = document.getElementById('clearEndedTabsBtn');
  if (!btn) return;
  const ended = endedTabs(sessions);
  btn.textContent = 'Clear ended tabs' + (ended.length ? ' (' + ended.length + ')' : '');
  btn.title = ['Close tabs here whose session is no longer in the list']
    .concat(ended.map(t => '- ' + tabDisplayName(t))).join('\\n');
}

// No confirmation: the sessions are already gone, and no window is killed.
async function clearEndedTabs() {
  let sessions;
  try { sessions = await fetchSessions(); }
  catch (e) { showToast('Failed to load sessions', true); return; }
  const ended = endedTabs(sessions);
  if (ended.length && ended.length === tabs.length) {
    // Every tab ended, and one must stay open: attach a live session, or start
    // a shell. Slot 0 is the window a new tmux server creates.
    if (sessions.length) addTab(sessions[0].slot, sessions[0].name);
    else addTab(0);
  }
  ended.forEach(t => removeTab(t.id));
  renderSessionList(sessions);
  if (!sessions.length) {
    setTimeout(async () => { try { renderSessionList(await fetchSessions()); } catch (e) {} }, 1500);
  }
  showToast(ended.length ? 'Cleared ' + ended.length + ' ended tab' + (ended.length > 1 ? 's' : '')
                         : 'No ended tabs to clear');
}

function openSessionSlot(slot, name) {
  const existing = tabs.find(t => isTerminalTab(t) && t.windowSlot === slot);
  if (existing) { switchTab(existing.id); return; }
  addTab(slot, name);
}

async function killSession(slot, name) {
  const ok = await dlgOpen({ kind: 'confirm', danger: true, title: 'Kill session', okText: 'Kill',
    message: 'Kill session "' + name + '" (slot ' + slot + ')? This closes it on every device.' });
  if (!ok) return;
  const t = tabs.find(t => isTerminalTab(t) && t.windowSlot === slot);
  if (t && tabs.length > 1) {
    closeTab(t.id);        // removes the local tab and kills its window
  } else {
    killTabWindow(slot);   // not open here (or it's the last tab): kill directly
  }
  setTimeout(async () => { try { renderSessionList(await fetchSessions()); } catch (e) {} }, 250);
}

// --- Send reviewed text into terminal sessions ------------------------------
// Delivery is server-side through tmux, not through the iframe, so a session
// that isn't attached on this device still receives it.

function sessShqStrict(s) { return "'" + String(s).replace(/'/g, "'\\\\''") + "'"; }

function sessResolveSendScope(scope) {
  if (scope === 'all' || scope === 'selected' || scope === 'active') return scope;
  return sessSelected.size ? 'selected' : 'active';
}

function sessSendTargets(scope) {
  const resolved = sessResolveSendScope(scope);
  let chosen = [];
  let error = '';
  if (resolved === 'all') {
    chosen = sessLast.slice();
  } else if (resolved === 'selected') {
    chosen = sessLast.filter(s => sessSelected.has(s.slot));
    if (!chosen.length) error = 'Check the sessions you want first';
  } else {
    const tab = tabs.find(item => item.id === activeTabId);
    if (!tab || !isTerminalTab(tab) || !Number.isInteger(tab.windowSlot)) {
      error = 'The active tab is not a terminal session';
    } else {
      const live = sessLast.find(s => s.slot === tab.windowSlot);
      chosen = [live || { slot: tab.windowSlot, serverId: tab.serverId || '' }];
    }
  }
  const ok = chosen.filter(sessIsSendable);
  const skipped = chosen.filter(s => !sessIsSendable(s)).length;
  if (!ok.length && skipped && resolved === 'active') error = 'The active tab is a remote session and cannot receive text here';
  return { scope: resolved, ok: ok, skipped: skipped, error: error };
}

async function sendSessionText(raw, scope) {
  const text = String(raw || '').replace(/\\r/g, '');
  if (!text.trim()) { showToast('Type some text first', true); return false; }
  const targets = sessSendTargets(scope);
  const { ok, skipped } = targets;
  if (!ok.length) {
    if (targets.error) showToast(targets.error, true);
    else if (skipped) showToast('Only remote sessions matched — nothing sent', true);
    else showToast(targets.scope === 'all' ? 'No sessions to send to' : 'Check the sessions you want first', true);
    return false;
  }
  if (targets.scope === 'all' && ok.length > 1) {
    const preview = text.length > 1200 ? text.slice(0, 1200) + '…' : text;
    const go = await dlgOpen({ kind: 'confirm', title: 'Send to all sessions', okText: 'Send',
      message: 'Send this text to ' + ok.length + ' sessions and press Enter?\\n\\n' + preview });
    if (!go) return false;
  }

  // Load the text into one temporary tmux buffer and paste it to every target.
  // This handles multiline/Unicode notes and avoids duplicating a long payload
  // once per session in the /api/exec command. The command prints how many
  // sessions got the text: one may have ended since the list was loaded.
  const buffer = 'webterminal-' + Date.now() + '-' + Math.floor(Math.random() * 100000);
  const parts = ['n=0', 'tmux set-buffer -b ' + buffer + ' -- ' + sessShqStrict(text)];
  ok.forEach(s => {
    parts.push(tmuxFindWindow(s.slot));
    parts.push('[ -n "$W" ] && tmux paste-buffer -b ' + buffer + ' -t "$W" 2>/dev/null'
             + ' && tmux send-keys -t "$W" Enter 2>/dev/null && n=$((n+1))');
  });
  parts.push('tmux delete-buffer -b ' + buffer + ' 2>/dev/null');
  parts.push('echo "$n"');
  let sent = 0;
  try {
    const res = await fetch('/api/exec', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ command: parts.join('; ') })
    });
    if (!res.ok) throw new Error('HTTP ' + res.status);
    const data = await res.json().catch(() => ({}));
    sent = parseInt(data.stdout, 10);
    if (!Number.isInteger(sent)) throw new Error(data.stderr || 'no reply from tmux');
  } catch (e) {
    showToast('Send failed: ' + (e.message || e), true);
    return false;
  }
  if (!sent) {
    showToast('Nothing sent: ' + (ok.length > 1 ? 'those sessions have' : 'that session has') + ' ended', true);
    return false;
  }
  const missed = ok.length - sent;
  const destination = targets.scope === 'active'
    ? 'active tab'
    : sent + ' session' + (sent > 1 ? 's' : '');
  showToast('Sent to ' + destination + (missed ? ' · ' + missed + ' ended' : '')
          + (skipped ? ' · ' + skipped + ' remote skipped' : ''));
  return true;
}

async function sendToSessions(scope) {
  const input = document.getElementById('sessSendInput');
  if (!input) return;
  if (await sendSessionText(input.value, scope)) input.value = '';
}

function sessSendKeydown(ev) {
  if (ev.key !== 'Enter') return;
  ev.preventDefault();
  sendToSessions(ev.ctrlKey || ev.metaKey ? 'all' : undefined);
}

// Quick-command picker for the send box: same catalog as the Quick Commands
// modal (/api/quick-commands), but picking fills the input instead of running.
let sessQcCache = null;

function closeSessQuickPicker() {
  const pop = document.getElementById('sessQcPopover');
  if (pop) pop.classList.remove('open');
}

async function toggleSessQuickPicker(ev) {
  if (ev) ev.stopPropagation();
  closeSessNotes();
  const pop = document.getElementById('sessQcPopover');
  if (!pop) return;
  if (pop.classList.contains('open')) { closeSessQuickPicker(); return; }
  pop.classList.add('open');
  const search = document.getElementById('sessQcSearch');
  if (search) { search.value = ''; search.focus(); }
  const list = document.getElementById('sessQcList');
  if (sessQcCache) { sessQcRender(); return; }
  list.innerHTML = '<div class="sess-qc-empty">Loading…</div>';
  try {
    const res = await fetch('/api/quick-commands');
    if (!res.ok) throw new Error('HTTP ' + res.status);
    const data = await res.json();
    if (data.error) throw new Error(data.error);
    sessQcCache = data.commands || [];
    sessQcRender();
  } catch (e) {
    list.innerHTML = '<div class="sess-qc-empty" style="color:#e94560">Error: ' + sessEscHtml(e.message || e) + '</div>';
  }
}

function sessQcRender() {
  const list = document.getElementById('sessQcList');
  if (!list) return;
  const q = ((document.getElementById('sessQcSearch') || {}).value || '').toLowerCase().trim();
  const items = (sessQcCache || []).filter(c => !q
    || (c.name || '').toLowerCase().includes(q)
    || (c.command || '').toLowerCase().includes(q)
    || (c.tags || '').toLowerCase().includes(q));
  list.innerHTML = '';
  if (!items.length) {
    list.innerHTML = '<div class="sess-qc-empty">No quick commands found.</div>';
    return;
  }
  items.forEach(c => {
    const el = document.createElement('div');
    el.className = 'sess-qc-item';
    el.innerHTML = '<div class="sess-qc-name">' + sessEscHtml(c.name || '') + '</div>'
                 + '<div class="sess-qc-cmd">' + sessEscHtml(c.command || '') + '</div>';
    el.onclick = () => {
      const input = document.getElementById('sessSendInput');
      if (input) { input.value = c.command || ''; input.focus(); }
      closeSessQuickPicker();
    };
    list.appendChild(el);
  });
}

// Persistent notes for composing/reviewing text before it reaches a terminal.
let sessNotesCache = null;
let sessNoteEditingId = null;
let sessNoteRecognition = null;
let sessNoteMobileVoice = null;

function sessNoteUsesMobileVoice() {
  const ua = navigator.userAgent || '';
  return !!((navigator.userAgentData && navigator.userAgentData.mobile)
    || /Android|iPhone|iPad|iPod|Mobile/i.test(ua)
    || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1));
}

function sessNoteVoiceSupported() {
  if (sessNoteUsesMobileVoice()) {
    const AudioCtx = window.AudioContext || window.webkitAudioContext;
    return !!(window.MediaRecorder && navigator.mediaDevices
      && navigator.mediaDevices.getUserMedia && AudioCtx);
  }
  return !!(window.SpeechRecognition || window.webkitSpeechRecognition);
}

function sessNoteVoiceButton(state) {
  const btn = document.getElementById('sessNoteVoiceBtn');
  if (!btn) return;
  const recording = state === 'recording';
  const addingBatch = recording && sessNoteMobileVoice && sessNoteMobileVoice.pendingUploads > 0;
  btn.classList.toggle('listening', recording);
  btn.setAttribute('aria-pressed', recording ? 'true' : 'false');
  btn.disabled = !sessNoteVoiceSupported() || state === 'starting' || state === 'transcribing';
  btn.setAttribute('aria-label', recording ? 'Stop voice input' : 'Start voice input');
  btn.innerHTML = state === 'starting' ? '&#127908; Starting…'
    : state === 'recording' ? (addingBatch ? '&#9632; Stop · Adding…' : '&#9632; Stop')
    : state === 'transcribing' ? '&#8987; Transcribing…'
    : '&#127908; Voice';
}

function sessNoteVoiceInsert(session, transcript) {
  const content = document.getElementById('sessNoteContent');
  if (!content) return;
  const insertAt = Math.min(session.insertAt, content.value.length);
  const replaceUntil = session.replaceUntil == null
    ? insertAt
    : Math.max(insertAt, Math.min(session.replaceUntil, content.value.length));
  let before = content.value.slice(0, insertAt);
  const suffix = content.value.slice(replaceUntil);
  let spoken = String(transcript || '').trim();
  if (before && spoken && !/\\s$/.test(before)) before += ' ';
  if (suffix && spoken && !/^\\s/.test(suffix)) spoken += ' ';
  const maxLength = parseInt(content.getAttribute('maxlength'), 10) || 32768;
  content.value = (before + spoken + suffix).slice(0, maxLength);
  const caret = Math.min(before.length + spoken.length, content.value.length);
  session.insertAt = caret;
  session.replaceUntil = null;
  content.setSelectionRange(caret, caret);
  content.dispatchEvent(new Event('input', { bubbles: true }));
}

function sessNoteDesktopVoiceStop(abort) {
  const recognition = sessNoteRecognition;
  sessNoteRecognition = null;
  sessNoteVoiceButton('idle');
  if (!recognition) return;
  try { abort ? recognition.abort() : recognition.stop(); } catch (e) { /* already stopped */ }
}

function sessNoteDesktopVoiceStart() {
  const Recognition = window.SpeechRecognition || window.webkitSpeechRecognition;
  if (!Recognition) {
    showToast('Voice input is not supported by this browser', true);
    return;
  }
  const content = document.getElementById('sessNoteContent');
  if (!content) return;

  const recognition = new Recognition();
  const selectionStart = typeof content.selectionStart === 'number' ? content.selectionStart : content.value.length;
  const selectionEnd = typeof content.selectionEnd === 'number' ? content.selectionEnd : selectionStart;
  const prefix = content.value.slice(0, selectionStart);
  const suffix = content.value.slice(selectionEnd);
  recognition.lang = navigator.language || document.documentElement.lang || 'en-US';
  recognition.continuous = true;
  recognition.interimResults = true;
  recognition.maxAlternatives = 1;
  recognition.onresult = (event) => {
    let transcript = '';
    for (let i = 0; i < event.results.length; i++) transcript += event.results[i][0].transcript;
    let before = prefix;
    let spoken = transcript.trim();
    if (before && spoken && !/\\s$/.test(before)) before += ' ';
    if (suffix && spoken && !/^\\s/.test(suffix)) spoken += ' ';
    const maxLength = parseInt(content.getAttribute('maxlength'), 10) || 32768;
    content.value = (before + spoken + suffix).slice(0, maxLength);
    const caret = Math.min(before.length + spoken.length, content.value.length);
    content.setSelectionRange(caret, caret);
    content.dispatchEvent(new Event('input', { bubbles: true }));
  };
  recognition.onerror = (event) => {
    if (event.error === 'not-allowed' || event.error === 'service-not-allowed') {
      modalAlert(
        'Open this site\\'s browser settings (or the installed app\\'s system settings), set Microphone to Allow, reload, and tap Voice again.',
        'Microphone permission needed'
      );
      return;
    }
    const messages = {
      'audio-capture': 'No microphone is available',
      'network': 'Voice recognition could not reach its service'
    };
    if (messages[event.error]) showToast(messages[event.error], true);
  };
  recognition.onend = () => {
    if (sessNoteRecognition === recognition) sessNoteRecognition = null;
    sessNoteVoiceButton('idle');
  };

  sessNoteRecognition = recognition;
  sessNoteVoiceButton('recording');
  try { recognition.start(); }
  catch (e) {
    sessNoteRecognition = null;
    sessNoteVoiceButton('idle');
    showToast('Could not start voice input', true);
  }
}

function sessNoteMobileRelease(session) {
  if (session.frame) cancelAnimationFrame(session.frame);
  session.frame = null;
  if (session.audioContext) session.audioContext.close().catch(() => {});
  session.audioContext = null;
  if (session.stream) session.stream.getTracks().forEach(track => track.stop());
  session.stream = null;
}

function sessNoteMobileQueueUpload(session, blob, mimeType) {
  session.pendingUploads++;
  if (!session.stopped) sessNoteVoiceButton('recording');
  session.queue = session.queue.then(async () => {
    if (session.discard) return;
    const res = await fetch('/api/transcribe', {
      method: 'POST',
      headers: {
        'Content-Type': mimeType,
        'X-Audio-Language': navigator.language || document.documentElement.lang || ''
      },
      body: blob
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok || data.error) throw new Error(data.error || ('HTTP ' + res.status));
    if (sessNoteMobileVoice === session && !session.discard && String(data.text || '').trim()) {
      sessNoteVoiceInsert(session, data.text);
    }
  }).catch((error) => {
    if (!session.discard) showToast(error.message || 'Voice transcription failed', true);
  }).finally(() => {
    session.pendingUploads--;
    if (sessNoteMobileVoice === session && !session.stopped) sessNoteVoiceButton('recording');
  });
}

function sessNoteMobileFinish(session) {
  if (session.finalizing) return;
  session.finalizing = true;
  sessNoteMobileRelease(session);
  session.queue.finally(() => {
    if (sessNoteMobileVoice === session) sessNoteMobileVoice = null;
    sessNoteVoiceButton('idle');
  });
}

function sessNoteMobileStartRecorder(session) {
  let recorder;
  try {
    recorder = session.recorderMime
      ? new MediaRecorder(session.stream, { mimeType: session.recorderMime })
      : new MediaRecorder(session.stream);
  } catch (error) {
    recorder = new MediaRecorder(session.stream);
  }
  const chunks = [];
  recorder.ondataavailable = (event) => { if (event.data && event.data.size) chunks.push(event.data); };
  recorder.onerror = () => {
    if (session.discard) return;
    sessNoteMobileVoiceStop(true);
    modalAlert('The browser could not record microphone audio.', 'Voice input');
  };
  recorder.onstop = () => {
    const reason = recorder._voiceStopReason || 'rotate';
    const hadSpeech = recorder._voiceHadSpeech;
    const mimeType = (recorder.mimeType || session.recorderMime || 'audio/webm').split(';', 1)[0];
    const blob = new Blob(chunks, { type: mimeType });
    session.rotating = false;

    if (!session.discard && blob.size && (hadSpeech || reason === 'silence' || reason === 'final')) {
      sessNoteMobileQueueUpload(session, blob, mimeType);
    }
    if (session.discard) {
      sessNoteMobileRelease(session);
    } else if (session.stopped) {
      sessNoteMobileFinish(session);
    } else {
      sessNoteMobileStartRecorder(session);
      sessNoteVoiceButton('recording');
    }
  };
  session.recorder = recorder;
  session.batchHasSpeech = false;
  session.loudFrames = 0;
  session.lastLoudAt = 0;
  session.noiseFloor = 0.008;
  session.batchStartedAt = performance.now();
  recorder.start(500);
}

function sessNoteMobileFlush(finalBatch) {
  const session = sessNoteMobileVoice;
  if (!session || session.discard || session.rotating) return;
  if (finalBatch) {
    session.stopped = true;
    if (session.frame) cancelAnimationFrame(session.frame);
    session.frame = null;
    sessNoteVoiceButton('transcribing');
  }
  const recorder = session.recorder;
  if (!recorder || recorder.state === 'inactive') {
    if (finalBatch) sessNoteMobileFinish(session);
    return;
  }
  session.rotating = true;
  recorder._voiceStopReason = finalBatch ? 'final' : 'silence';
  recorder._voiceHadSpeech = session.batchHasSpeech;
  try { recorder.stop(); }
  catch (error) {
    session.rotating = false;
    if (finalBatch) sessNoteMobileFinish(session);
  }
}

function sessNoteMobileMonitor(session) {
  if (sessNoteMobileVoice !== session || session.stopped || session.discard) return;
  session.analyser.getByteTimeDomainData(session.levelData);
  let energy = 0;
  for (let i = 0; i < session.levelData.length; i++) {
    const sample = (session.levelData[i] - 128) / 128;
    energy += sample * sample;
  }
  const rms = Math.sqrt(energy / session.levelData.length);
  const now = performance.now();
  if (!session.batchHasSpeech) {
    const startThreshold = Math.max(0.025, session.noiseFloor * 2.8);
    if (rms > startThreshold) session.loudFrames++;
    else {
      session.loudFrames = 0;
      session.noiseFloor = session.noiseFloor * 0.96 + rms * 0.04;
    }
    if (session.loudFrames >= 3) {
      session.batchHasSpeech = true;
      session.lastLoudAt = now;
    }
  } else if (rms > Math.max(0.014, session.noiseFloor * 1.6)) {
    session.lastLoudAt = now;
  }

  if (session.batchHasSpeech && !session.rotating && now - session.lastLoudAt >= 900) {
    sessNoteMobileFlush(false);
  } else if (!session.batchHasSpeech && !session.rotating && now - session.batchStartedAt >= 30000) {
    // Rotate an idle recorder without uploading it so leaving dictation open
    // during a long pause cannot build an indefinitely large in-memory blob.
    session.rotating = true;
    session.recorder._voiceStopReason = 'idle';
    session.recorder._voiceHadSpeech = false;
    try { session.recorder.stop(); }
    catch (error) {
      session.rotating = false;
      session.batchStartedAt = now;
    }
  }
  session.frame = requestAnimationFrame(() => sessNoteMobileMonitor(session));
}

function sessNoteMobileVoiceStop(discard) {
  const session = sessNoteMobileVoice;
  if (!session) { sessNoteVoiceButton('idle'); return; }
  session.discard = !!discard;
  session.stopped = true;
  if (session.frame) cancelAnimationFrame(session.frame);
  session.frame = null;
  if (discard) {
    if (session.recorder && session.recorder.state !== 'inactive') {
      session.recorder._voiceStopReason = 'discard';
      try { session.recorder.stop(); } catch (error) { sessNoteMobileRelease(session); }
    } else {
      sessNoteMobileRelease(session);
    }
    if (sessNoteMobileVoice === session) sessNoteMobileVoice = null;
    sessNoteVoiceButton('idle');
    return;
  }
  sessNoteMobileFlush(true);
}

async function sessNoteMobileVoiceStart() {
  const content = document.getElementById('sessNoteContent');
  if (!content) return;
  const selectionStart = typeof content.selectionStart === 'number' ? content.selectionStart : content.value.length;
  const selectionEnd = typeof content.selectionEnd === 'number' ? content.selectionEnd : selectionStart;
  const session = {
    discard: false,
    stopped: false,
    finalizing: false,
    rotating: false,
    recorder: null,
    stream: null,
    audioContext: null,
    analyser: null,
    frame: null,
    queue: Promise.resolve(),
    pendingUploads: 0,
    insertAt: selectionStart,
    replaceUntil: selectionEnd,
    recorderMime: ''
  };
  sessNoteMobileVoice = session;
  sessNoteVoiceButton('starting');
  try {
    const stream = await navigator.mediaDevices.getUserMedia({
      audio: { echoCancellation: true, noiseSuppression: true, autoGainControl: true }
    });
    if (sessNoteMobileVoice !== session || session.discard) {
      stream.getTracks().forEach(track => track.stop());
      return;
    }
    session.stream = stream;
    const mimeTypes = ['audio/webm;codecs=opus', 'audio/mp4', 'audio/webm', 'audio/ogg;codecs=opus'];
    session.recorderMime = mimeTypes.find(type => !MediaRecorder.isTypeSupported || MediaRecorder.isTypeSupported(type)) || '';
    const AudioCtx = window.AudioContext || window.webkitAudioContext;
    session.audioContext = new AudioCtx();
    session.analyser = session.audioContext.createAnalyser();
    session.analyser.fftSize = 512;
    session.analyser.smoothingTimeConstant = 0.2;
    session.levelData = new Uint8Array(session.analyser.fftSize);
    session.audioContext.createMediaStreamSource(stream).connect(session.analyser);
    await session.audioContext.resume();
    if (sessNoteMobileVoice !== session || session.discard) return;
    sessNoteMobileStartRecorder(session);
    sessNoteVoiceButton('recording');
    sessNoteMobileMonitor(session);
  } catch (e) {
    if (session.discard || sessNoteMobileVoice !== session) return;
    sessNoteMobileRelease(session);
    if (sessNoteMobileVoice === session) sessNoteMobileVoice = null;
    sessNoteVoiceButton('idle');
    const denied = e && (e.name === 'NotAllowedError' || e.name === 'SecurityError');
    await modalAlert(
      denied
        ? 'Open this site\\'s browser settings (or the installed app\\'s system settings), set Microphone to Allow, reload, and tap Voice again.'
        : 'The browser could not open the microphone: ' + (e.message || e),
      denied ? 'Microphone permission needed' : 'Voice input'
    );
  }
}

function sessNoteVoiceToggle() {
  if (sessNoteMobileVoice) { sessNoteMobileVoiceStop(false); return; }
  if (sessNoteRecognition) { sessNoteDesktopVoiceStop(false); return; }
  if (sessNoteUsesMobileVoice()) sessNoteMobileVoiceStart();
  else sessNoteDesktopVoiceStart();
}

function sessNoteVoiceStop(abort) {
  if (sessNoteMobileVoice) sessNoteMobileVoiceStop(abort);
  if (sessNoteRecognition) sessNoteDesktopVoiceStop(abort);
  if (!sessNoteMobileVoice && !sessNoteRecognition) sessNoteVoiceButton('idle');
}

function sessNoteVoiceInit() {
  const btn = document.getElementById('sessNoteVoiceBtn');
  if (!btn) return;
  const supported = sessNoteVoiceSupported();
  btn.disabled = !supported;
  btn.title = supported
    ? (sessNoteUsesMobileVoice() ? 'Dictate in automatic speech batches' : 'Dictate into this note')
    : 'Voice input is not supported by this browser';
}

function closeSessNotes() {
  sessNoteVoiceStop(true);
  const overlay = document.getElementById('sessionsModal');
  const pop = document.getElementById('sessNotesPopover');
  if (overlay) overlay.classList.remove('sess-notes-mode');
  if (pop) {
    pop.classList.remove('open');
    pop.style.removeProperty('--sess-notes-viewport-height');
    pop.style.removeProperty('--sess-notes-viewport-top');
  }
}

// Mobile browser chrome and the on-screen keyboard change the visual viewport
// without consistently changing CSS vh units (notably in installed PWAs).
// Size the full-screen note editor to the actually visible area.
function syncSessNotesViewport() {
  const pop = document.getElementById('sessNotesPopover');
  if (!pop || !pop.classList.contains('open') || !window.matchMedia('(max-width: 600px)').matches) return;
  const viewport = window.visualViewport;
  pop.style.setProperty('--sess-notes-viewport-height', Math.round(viewport ? viewport.height : window.innerHeight) + 'px');
  pop.style.setProperty('--sess-notes-viewport-top', Math.round(viewport ? viewport.offsetTop : 0) + 'px');
}

async function toggleSessNotes(ev) {
  if (ev) ev.stopPropagation();
  const overlay = document.getElementById('sessionsModal');
  const pop = document.getElementById('sessNotesPopover');
  if (!pop) return;
  if (pop.classList.contains('open')) { closeSessNotes(); return; }
  closeSessQuickPicker();
  if (overlay) overlay.classList.add('sess-notes-mode');
  pop.classList.add('open');
  syncSessNotesViewport();
  await sessNotesLoad(true);
  const content = document.getElementById('sessNoteContent');
  // Keep an unsaved draft when the popover is closed accidentally.
  if (!sessNoteEditingId && content && !content.value) sessNoteNew();
  if (content) content.focus();
}

window.addEventListener('resize', syncSessNotesViewport);
if (window.visualViewport) {
  window.visualViewport.addEventListener('resize', syncSessNotesViewport);
  window.visualViewport.addEventListener('scroll', syncSessNotesViewport);
}
sessNoteVoiceInit();

async function sessNotesLoad(force) {
  const list = document.getElementById('sessNotesList');
  if (!list) return;
  if (!force && sessNotesCache) { sessNotesRender(); return; }
  list.innerHTML = '<div class="sess-qc-empty">Loading…</div>';
  try {
    const res = await fetch('/api/notes');
    const data = await res.json().catch(() => ({}));
    if (!res.ok || data.error) throw new Error(data.error || ('HTTP ' + res.status));
    sessNotesCache = Array.isArray(data.notes) ? data.notes : [];
    sessNotesRender();
  } catch (e) {
    list.innerHTML = '<div class="sess-qc-empty" style="color:#e94560">Error: '
      + sessEscHtml(e.message || e) + '</div>';
  }
}

function sessNotesRender() {
  const list = document.getElementById('sessNotesList');
  if (!list) return;
  list.innerHTML = '';
  if (!sessNotesCache || !sessNotesCache.length) {
    list.innerHTML = '<div class="sess-qc-empty">No saved notes yet.</div>';
    return;
  }
  sessNotesCache.forEach(note => {
    const item = document.createElement('div');
    item.className = 'sess-note-item' + (note.id === sessNoteEditingId ? ' active' : '');
    const title = document.createElement('div');
    title.className = 'sess-note-item-title';
    title.textContent = note.title || 'Untitled note';
    const preview = document.createElement('div');
    preview.className = 'sess-note-item-preview';
    preview.textContent = (note.content || '').replace(/\\s+/g, ' ').trim();
    item.appendChild(title);
    item.appendChild(preview);
    item.onclick = () => sessNoteSelect(note.id);
    list.appendChild(item);
  });
}

function sessNoteSelect(id) {
  const note = (sessNotesCache || []).find(item => item.id === id);
  if (!note) return;
  sessNoteEditingId = note.id;
  document.getElementById('sessNoteTitle').value = note.title || '';
  document.getElementById('sessNoteContent').value = note.content || '';
  document.getElementById('sessNoteDeleteBtn').disabled = false;
  document.getElementById('sessNoteSaveBtn').textContent = 'Save changes';
  sessNotesRender();
}

function sessNoteNew() {
  sessNoteEditingId = null;
  const title = document.getElementById('sessNoteTitle');
  const content = document.getElementById('sessNoteContent');
  if (title) title.value = '';
  if (content) { content.value = ''; content.focus(); }
  const del = document.getElementById('sessNoteDeleteBtn');
  if (del) del.disabled = true;
  const save = document.getElementById('sessNoteSaveBtn');
  if (save) save.textContent = 'Save note';
  sessNotesRender();
}

async function sessNoteSave(silent) {
  const title = document.getElementById('sessNoteTitle');
  const content = document.getElementById('sessNoteContent');
  const save = document.getElementById('sessNoteSaveBtn');
  const body = content ? content.value : '';
  if (!body.trim()) { showToast('Type note text first', true); if (content) content.focus(); return false; }
  const payload = { action: sessNoteEditingId ? 'update' : 'add',
    title: title ? title.value : '', content: body };
  if (sessNoteEditingId) payload.id = sessNoteEditingId;
  if (save) save.disabled = true;
  try {
    const res = await fetch('/api/notes', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok || data.error) throw new Error(data.error || ('HTTP ' + res.status));
    if (data.id) sessNoteEditingId = data.id;
    await sessNotesLoad(true);
    if (sessNoteEditingId) sessNoteSelect(sessNoteEditingId);
    if (!silent) showToast(payload.action === 'add' ? 'Note saved' : 'Note updated');
    return true;
  } catch (e) {
    showToast('Could not save note: ' + (e.message || e), true);
    return false;
  } finally {
    if (save) save.disabled = false;
  }
}

async function sessNoteDelete() {
  if (!sessNoteEditingId) return;
  const note = (sessNotesCache || []).find(item => item.id === sessNoteEditingId);
  const ok = await dlgOpen({ kind: 'confirm', danger: true, title: 'Delete note', okText: 'Delete',
    message: 'Delete "' + ((note && note.title) || 'this note') + '"?' });
  if (!ok) return;
  try {
    const res = await fetch('/api/notes', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action: 'delete', id: sessNoteEditingId })
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok || data.error) throw new Error(data.error || ('HTTP ' + res.status));
    sessNoteEditingId = null;
    await sessNotesLoad(true);
    sessNoteNew();
    showToast('Note deleted');
  } catch (e) {
    showToast('Could not delete note: ' + (e.message || e), true);
  }
}

async function sessNoteSend(scope) {
  const content = document.getElementById('sessNoteContent');
  if (!content || !content.value.trim()) {
    showToast('Type note text first', true);
    if (content) content.focus();
    return;
  }
  if (!await sessNoteSave(true)) return;
  await sendSessionText(content.value, scope);
}

function getSettings() {
  return {
    fontSize: document.getElementById('fontSize').value,
    fontFamily: document.getElementById('fontFamily').value,
    cursorStyle: document.getElementById('cursorStyle').value,
    cursorBlink: document.getElementById('cursorBlink').checked,
    scrollback: document.getElementById('scrollback').value,
    disableLeaveAlert: document.getElementById('disableLeaveAlert').checked,
    titleTemplate: document.getElementById('titleTemplate').value,
    theme: currentTheme,
    colorBg: document.getElementById('colorBg').value,
    colorFg: document.getElementById('colorFg').value,
    colorCursor: document.getElementById('colorCursor').value,
    colorSelection: document.getElementById('colorSelection').value,
  };
}

const DEFAULT_TITLE_TEMPLATE = '{tab} — Web Terminal';

function updateDocumentTitle() {
  let tpl = '';
  try {
    const el = document.getElementById('titleTemplate');
    if (el) tpl = el.value;
  } catch(e) {}
  if (!tpl) tpl = DEFAULT_TITLE_TEMPLATE;
  const active = tabs.find(t => t.id === activeTabId);
  const tabName = active ? tabDisplayName(active) : '';
  const title = tpl
    .replace(/\\{tab\\}/g, tabName)
    .replace(/\\{user\\}/g, APP_USERNAME || '')
    .replace(/\\{host\\}/g, window.location.host || '')
    .replace(/\\{count\\}/g, String(tabs.length));
  document.title = title || DEFAULT_TITLE_TEMPLATE.replace('{tab}', tabName);
}

// The tab-title template is stored server-side (per user) so every one of the
// user's clients/devices shows the same browser-tab title. localStorage is kept
// only as a fast initial value; the server value is the source of truth.
let _titleSaveTimer = null;
function saveTitleTemplateToServer() {
  const el = document.getElementById('titleTemplate');
  if (!el) return;
  const val = el.value;
  if (_titleSaveTimer) clearTimeout(_titleSaveTimer);
  _titleSaveTimer = setTimeout(() => {
    fetch('/api/settings', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ titleTemplate: val }),
    }).catch(() => {});
  }, 400);
}

// The PWA app name (shown when installed) is also stored server-side so it is
// shared across the user's devices. It is applied to the manifest the next time
// the browser fetches it; we re-point the <link> to nudge an immediate refresh.
let _pwaNameSaveTimer = null;
function savePwaNameToServer() {
  const el = document.getElementById('pwaName');
  if (!el) return;
  const val = el.value;
  if (_pwaNameSaveTimer) clearTimeout(_pwaNameSaveTimer);
  _pwaNameSaveTimer = setTimeout(() => {
    fetch('/api/settings', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ pwaName: val }),
    }).then(() => refreshManifestLink()).catch(() => {});
  }, 400);
}

// Force the browser to re-read the (now updated) manifest by replacing the
// <link rel="manifest"> element. Installed PWAs pick up the new name on their
// next manifest update check.
function refreshManifestLink() {
  const old = document.querySelector('link[rel="manifest"]');
  if (!old) return;
  const link = document.createElement('link');
  link.rel = 'manifest';
  link.crossOrigin = 'use-credentials';
  link.href = '/manifest.webmanifest?v=' + Date.now();
  old.parentNode.replaceChild(link, old);
}

async function loadTitleTemplateFromServer() {
  try {
    const r = await fetch('/api/settings');
    if (r.ok) {
      const data = await r.json();
      const s = (data && data.settings) || {};
      if (typeof s.titleTemplate === 'string') {
        const el = document.getElementById('titleTemplate');
        if (el) el.value = s.titleTemplate;
      }
      if (typeof s.pwaName === 'string') {
        const el = document.getElementById('pwaName');
        if (el) el.value = s.pwaName;
      }
    }
  } catch (e) {}
  updateDocumentTitle();
}

function clampFontSize(v) {
  return Math.max(8, Math.min(36, v));
}

function updateQuickFontDisplay(v) {
  const el = document.getElementById('quickFontSizeDisplay');
  if (el) el.textContent = String(v) + 'px';
}

function saveSettingsOnly() {
  localStorage.setItem('ttyd_settings', JSON.stringify(getSettings()));
}

function bindPersist(id, ev, fn) {
  const el = document.getElementById(id);
  if (!el) return;
  el.addEventListener(ev, fn || (() => saveSettingsOnly()));
}

function wireSettingsPersistence() {
  // Persist basic settings as user changes them (no need to click Apply).
  bindPersist('fontFamily', 'change');
  bindPersist('cursorStyle', 'change');
  bindPersist('cursorBlink', 'change');
  bindPersist('scrollback', 'change');
  bindPersist('disableLeaveAlert', 'change');
  bindPersist('titleTemplate', 'input', () => { saveSettingsOnly(); updateDocumentTitle(); saveTitleTemplateToServer(); });
  bindPersist('pwaName', 'input', () => { savePwaNameToServer(); });
  bindPersist('colorBg', 'input');
  bindPersist('colorFg', 'input');
  bindPersist('colorCursor', 'input');
  bindPersist('colorSelection', 'input');
}

let toastTimer = null;

function showToast(msg, isError) {
  const t = document.getElementById('toast');
  if (!t) return;
  t.textContent = msg;
  t.classList.toggle('error', !!isError);
  t.classList.add('show');
  if (toastTimer) clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.remove('show'), 1400);
}

// --- Dialog modal helpers (replaces alert/confirm/prompt) ---
let dlgResolve = null;
let dlgKind = 'alert'; // alert|confirm|prompt

function dlgSetOpen(open) {
  const overlay = document.getElementById('dlgOverlay');
  if (!overlay) return;
  overlay.classList.toggle('open', !!open);
}

function dlgClose(result) {
  dlgSetOpen(false);
  const r = dlgResolve;
  dlgResolve = null;
  dlgKind = 'alert';
  if (typeof r === 'function') r(result);
}

function dlgOpen(opts) {
  opts = opts || {};
  const titleEl = document.getElementById('dlgTitle');
  const bodyEl = document.getElementById('dlgBody');
  const inputEl = document.getElementById('dlgInput');
  const okEl = document.getElementById('dlgOk');
  const cancelEl = document.getElementById('dlgCancel');
  const closeEl = document.getElementById('dlgClose');
  const overlay = document.getElementById('dlgOverlay');

  if (!titleEl || !bodyEl || !inputEl || !okEl || !cancelEl || !closeEl || !overlay) {
    // Hard fallback if modal isn't present.
    if ((opts.kind || 'alert') === 'confirm') return Promise.resolve(window.confirm(opts.message || ''));
    if ((opts.kind || 'alert') === 'prompt') return Promise.resolve(window.prompt(opts.message || '', opts.defaultValue || ''));
    window.alert(opts.message || '');
    return Promise.resolve(true);
  }

  dlgKind = opts.kind || 'alert';
  titleEl.textContent = opts.title || (dlgKind === 'confirm' ? 'Confirm' : dlgKind === 'prompt' ? 'Input' : 'Notice');
  if (opts.html) bodyEl.innerHTML = opts.message || '';
  else bodyEl.textContent = opts.message || '';

  const showInput = dlgKind === 'prompt';
  inputEl.style.display = showInput ? 'block' : 'none';
  if (showInput) {
    inputEl.type = (opts.inputType || 'text');
    inputEl.value = (opts.defaultValue !== undefined && opts.defaultValue !== null) ? String(opts.defaultValue) : '';
  } else {
    inputEl.value = '';
  }

  okEl.textContent = opts.okText || (dlgKind === 'confirm' ? 'OK' : 'OK');
  cancelEl.textContent = opts.cancelText || (dlgKind === 'confirm' || dlgKind === 'prompt' ? 'Cancel' : 'Close');
  cancelEl.style.display = (dlgKind === 'confirm' || dlgKind === 'prompt') ? 'inline-flex' : 'none';

  okEl.classList.remove('danger');
  okEl.classList.add('primary');
  if (opts.danger) {
    okEl.classList.remove('primary');
    okEl.classList.add('danger');
  }

  // Remove previous handlers by cloning buttons (cheap and reliable)
  const okNew = okEl.cloneNode(true);
  okEl.parentNode.replaceChild(okNew, okEl);
  const cancelNew = cancelEl.cloneNode(true);
  cancelEl.parentNode.replaceChild(cancelNew, cancelEl);
  const closeNew = closeEl.cloneNode(true);
  closeEl.parentNode.replaceChild(closeNew, closeEl);

  return new Promise((resolve) => {
    dlgResolve = resolve;
    dlgSetOpen(true);

    okNew.addEventListener('click', () => {
      if (dlgKind === 'prompt') dlgClose(inputEl.value);
      else dlgClose(true);
    });
    cancelNew.addEventListener('click', () => {
      if (dlgKind === 'prompt') dlgClose(null);
      else dlgClose(false);
    });
    closeNew.addEventListener('click', () => {
      if (dlgKind === 'prompt') dlgClose(null);
      else dlgClose(false);
    });
    overlay.addEventListener('click', (e) => {
      if (e.target === overlay) {
        if (dlgKind === 'prompt') dlgClose(null);
        else dlgClose(false);
      }
    }, { once: true });

    document.addEventListener('keydown', function onKey(e) {
      if (!document.getElementById('dlgOverlay').classList.contains('open')) {
        document.removeEventListener('keydown', onKey);
        return;
      }
      if (e.key === 'Escape') {
        e.preventDefault();
        document.removeEventListener('keydown', onKey);
        if (dlgKind === 'prompt') dlgClose(null);
        else dlgClose(false);
      } else if (e.key === 'Enter') {
        if (dlgKind === 'prompt' && document.activeElement === inputEl) {
          e.preventDefault();
          document.removeEventListener('keydown', onKey);
          dlgClose(inputEl.value);
        }
      }
    });

    setTimeout(() => {
      try {
        if (showInput) inputEl.focus();
        else okNew.focus();
      } catch (e) {}
    }, 0);
  });
}

function modalAlert(message, title) {
  return dlgOpen({ kind: 'alert', title: title || 'Notice', message: message || '' });
}

function modalConfirm(message, title, danger) {
  return dlgOpen({ kind: 'confirm', title: title || 'Confirm', message: message || '', danger: !!danger, okText: 'OK', cancelText: 'Cancel' });
}

function modalPrompt(message, title, defaultValue) {
  return dlgOpen({ kind: 'prompt', title: title || 'Input', message: message || '', defaultValue: defaultValue || '' });
}

function looksLikeTerminal(obj) {
  return !!obj && (
    typeof obj.scrollLines === 'function' ||
    typeof obj.write === 'function' ||
    typeof obj.paste === 'function' ||
    typeof obj.open === 'function'
  ) && (
    typeof obj.loadAddon === 'function' ||
    typeof obj.onData === 'function' ||
    typeof obj.scrollLines === 'function' ||
    !!obj._core
  );
}

function findTerminalObject(win) {
  try {
    const direct = [
      win.term, win.terminal, win.xterm,
      win.app && win.app.term,
      win.app && win.app.terminal,
      win.ttyd && win.ttyd.term,
    ];
    for (const c of direct) {
      if (looksLikeTerminal(c)) return c;
    }

    // Best-effort scan top-level globals for ttyd's internal terminal object.
    const keys = Object.getOwnPropertyNames(win);
    for (const key of keys) {
      let v;
      try { v = win[key]; } catch (e) { continue; }
      if (looksLikeTerminal(v)) return v;
      if (v && typeof v === 'object') {
        try {
          if (looksLikeTerminal(v.term)) return v.term;
          if (looksLikeTerminal(v.terminal)) return v.terminal;
        } catch (e) {}
      }
    }
  } catch (e) {}
  return null;
}

function applyFontSizeToFrame(frame, size) {
  try {
    const w = frame.contentWindow;
    const term = w ? findTerminalObject(w) : null;
    if (term) {
      let changed = false;
      if (typeof term.setOption === 'function') {
        term.setOption('fontSize', size);
        changed = true;
      } else if (term.options && typeof term.options === 'object') {
        term.options.fontSize = size;
        changed = true;
      }
      if (changed) {
        if (typeof term.refresh === 'function' && typeof term.rows === 'number') {
          term.refresh(0, Math.max(0, term.rows - 1));
        }
        try { w.dispatchEvent(new Event('resize')); } catch (e) {}
        return true;
      }
    }

    const doc = frame.contentDocument;
    if (!doc) return false;
    const xterm = doc.querySelector('.xterm');
    if (!xterm) return false;
    xterm.style.fontSize = String(size) + 'px';
    return true;
  } catch (e) {
    return false;
  }
}

function applyFontSizeToAllLiveSessions(size) {
  const frames = getAllIframes();
  let applied = 0;
  frames.forEach((f) => {
    if (applyFontSizeToFrame(f, size)) applied++;
  });
  return { applied, total: frames.length };
}

function getActiveTerminal() {
  const frame = document.getElementById('frame-' + activeTabId);
  if (!frame || !frame.contentWindow) return null;
  const term = findTerminalObject(frame.contentWindow);
  return term || null;
}

function getActiveFrame() {
  const frame = document.getElementById('frame-' + activeTabId);
  return frame || null;
}

function collectTerminalBuffer(term, maxLines) {
  try {
    const buf = term && term.buffer && term.buffer.active;
    if (!buf || typeof buf.length !== 'number' || typeof buf.getLine !== 'function') return '';
    const keep = Math.max(1, maxLines || 4000);
    const start = Math.max(0, buf.length - keep);
    const lines = [];
    for (let i = start; i < buf.length; i++) {
      const line = buf.getLine(i);
      lines.push(line && typeof line.translateToString === 'function'
        ? line.translateToString(true)
        : '');
    }
    // NOTE: This script is embedded in a Python string; backslashes are double-escaped.
    return lines.join('\\n').replace(/\\n+$/g, '');
  } catch (e) {
    return '';
  }
}

function collectTerminalTextFromDOM(frame, maxLines) {
  // Fallback when we can't access ttyd's internal terminal object: read rendered rows.
  try {
    if (!frame) return '';
    const doc = frame.contentDocument;
    if (!doc) return '';

    // Prefer container innerText: it preserves line breaks in many browsers.
    const rowsEl = doc.querySelector('.xterm-rows');
    if (rowsEl) {
      const t = (rowsEl.innerText || rowsEl.textContent || '').replace(/\\s+$/g, '');
      if (t) {
        // Keep only last N lines if requested.
        if (maxLines && typeof maxLines === 'number') {
          const parts = t.split('\\n');
          const keep = Math.max(1, maxLines);
          return parts.slice(Math.max(0, parts.length - keep)).join('\\n').replace(/\\n+$/g, '');
        }
        return t;
      }
    }

    let rows = doc.querySelectorAll('.xterm-rows > div');
    if ((!rows || !rows.length) && doc.querySelector('.xterm-rows')) {
      rows = doc.querySelectorAll('.xterm-rows div');
    }
    if (!rows || !rows.length) {
      const xterm = doc.querySelector('.xterm');
      if (xterm) {
        const t = (xterm.innerText || xterm.textContent || '').trim();
        return t ? t : '';
      }
      const bt = (doc.body && (doc.body.innerText || doc.body.textContent) || '').trim();
      return bt ? bt : '';
    }
    const keep = Math.max(1, maxLines || 4000);
    const start = Math.max(0, rows.length - keep);
    const lines = [];
    for (let i = start; i < rows.length; i++) {
      const t = rows[i].textContent || '';
      lines.push(t.replace(/\\s+$/g, ''));
    }
    return lines.join('\\n').replace(/\\n+$/g, '');
  } catch (e) {
    return '';
  }
}

function snapshotTerminalText(mode) {
  const frame = getActiveFrame();
  const term = getActiveTerminal();

  // 1) Selection via terminal API
  if (term) {
    try {
      if (typeof term.getSelection === 'function') {
        const s = term.getSelection() || '';
        if (s) return { text: s, source: 'term.selection' };
      }
    } catch (e) {}
  }

  // 2) Selection inside iframe
  if (frame && frame.contentWindow) {
    try {
      const sel = frame.contentWindow.getSelection && frame.contentWindow.getSelection();
      const s = sel ? String(sel.toString() || '') : '';
      if (s) return { text: s, source: 'iframe.selection' };
    } catch (e) {}
  }

  // 3) Full buffer via terminal API (best)
  if (term) {
    const t = collectTerminalBuffer(term, 4000);
    if (t) return { text: t, source: 'term.buffer' };
  }

  // 4) DOM rows text
  const dom = collectTerminalTextFromDOM(frame, 1200);
  if (dom) return { text: dom, source: 'dom.rows' };

  return { text: '', source: 'none' };
}

async function copyTextToClipboard(text) {
  if (!text) return false;
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch (e) {}
  try {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    ta.style.left = '-9999px';
    document.body.appendChild(ta);
    ta.focus();
    ta.select();
    const ok = document.execCommand('copy');
    ta.remove();
    return !!ok;
  } catch (e) {
    return false;
  }
}

function isCoarsePointer() {
  try {
    return !!(window.matchMedia && window.matchMedia('(pointer: coarse)').matches);
  } catch (e) {
    return false;
  }
}

function isIOS() {
  try {
    const ua = navigator.userAgent || '';
    return /iPad|iPhone|iPod/.test(ua) || (ua.includes('Mac') && 'ontouchend' in document);
  } catch (e) {
    return false;
  }
}

function openInNewTab(url) {
  try {
    const a = document.createElement('a');
    a.href = url;
    a.target = '_blank';
    a.rel = 'noopener';
    document.body.appendChild(a);
    a.click();
    a.remove();
    return true;
  } catch (e) {
    try { window.open(url, '_blank', 'noopener'); return true; } catch (e2) {}
    return false;
  }
}

function openCopyModal(text) {
  const overlay = document.getElementById('copyModal');
  const ta = document.getElementById('copyModalText');
  if (!overlay || !ta) return;
  ta.value = text || '';
  overlay.classList.add('open');
  setTimeout(() => {
    try { ta.focus(); } catch (e) {}
  }, 0);
}

function closeCopyModal() {
  const overlay = document.getElementById('copyModal');
  if (overlay) overlay.classList.remove('open');
}

async function copyFromActiveTerminal(mode) {
  // On mobile, text selection inside xterm-in-iframe is unreliable. Always open the
  // selectable modal, then populate it (with retries while the iframe is loading).
  if (isCoarsePointer()) {
    openCopyModal('Loading terminal text...');
    let tries = 0;
    const timer = setInterval(() => {
      tries++;
      const snap = snapshotTerminalText(mode);
      if (snap.text) {
        const ta = document.getElementById('copyModalText');
        if (ta) ta.value = snap.text;
        clearInterval(timer);
        return;
      }
      if (tries >= 12) { // ~2.4s
        const ta = document.getElementById('copyModalText');
        if (ta && (ta.value || '').startsWith('Loading')) {
          ta.value = 'Copy unavailable: terminal not ready or not accessible for readback.\\n\\nTip: wait a moment and tap Copy again.';
        }
        clearInterval(timer);
      }
    }, 200);
    return;
  }

  const snap = snapshotTerminalText(mode);
  if (!snap.text) {
    showToast('Copy unavailable (terminal not ready)', true);
    return;
  }

  const ok = await copyTextToClipboard(snap.text);
  if (!ok) openCopyModal(snap.text);
  else showToast('Copied to clipboard', false);
}

function suppressLeaveAlertInFrame(frame) {
  try {
    const w = frame.contentWindow;
    if (!w) return;
    // Clear common handlers first.
    w.onbeforeunload = null;
    if (w.document) w.document.onbeforeunload = null;
    // Capture-phase blocker to prevent existing listeners from firing.
    w.addEventListener('beforeunload', (e) => {
      try {
        e.stopImmediatePropagation();
        e.stopPropagation();
      } catch (err) {}
    }, true);
  } catch (e) {}
}

function reconnectAllTabsNoLeaveAlert() {
  // Fallback path: apply without browser "leave alert".
  const activeSlots = tabs.filter(isTerminalTab).map(t => t.windowSlot).join(',');
  const ts = Date.now();
  getAllIframes().forEach((f) => {
    const tabId = f.id.replace('frame-', '');
    const tab = tabs.find(t => t.id === tabId);
    if (!isTerminalTab(tab)) return;
    suppressLeaveAlertInFrame(f);
    try {
      if (f.contentWindow) f.contentWindow.postMessage({ action: 'reconnect' }, '*');
    } catch (e) {}
    f.src = buildTermUrl(tab, { disableLeaveAlert: true, _activeSlots: activeSlots, _t: ts });
  });
}

function quickAdjustFontSize(delta) {
  const input = document.getElementById('fontSize');
  const cur = parseInt(input.value, 10) || 15;
  const next = clampFontSize(cur + delta);
  if (next === cur) return;
  input.value = String(next);
  updateQuickFontDisplay(next);
  saveSettingsOnly();
  reconnectAllTabsNoLeaveAlert();
}

function applySettings(initial) {
  const s = getSettings();
  localStorage.setItem('ttyd_settings', JSON.stringify(s));
  getAllIframes().forEach(f => {
    const tabId = f.id.replace('frame-', '');
    const tab = tabs.find(t => t.id === tabId);
    if (!isTerminalTab(tab)) return;
    f.src = buildTermUrl(tab);
  });
  updateQuickFontDisplay(parseInt(s.fontSize, 10) || 15);
  if (!initial) {
    document.getElementById('settingsPanel').classList.remove('open');
    document.getElementById('themePanel').classList.remove('open');
    document.getElementById('settingsBtn').classList.remove('active');
    document.getElementById('themeBtn').classList.remove('active');
  }
}

function selectTheme(name) {
  currentTheme = name;
  const t = THEMES[name];
  document.getElementById('colorBg').value = t.bg;
  document.getElementById('colorFg').value = t.fg;
  document.getElementById('colorCursor').value = t.cursor;
  document.getElementById('colorSelection').value = t.selection;
  applyThemeUI(name);
  saveSettingsOnly();
}

function applyThemeUI(name) {
  document.querySelectorAll('.theme-chip').forEach(c => {
    c.classList.toggle('active', c.textContent.toLowerCase().includes(name) ||
      (name === 'default' && c.textContent === 'Default Dark') ||
      (name === 'tokyonight' && c.textContent === 'Tokyo Night') ||
      (name === 'solarized' && c.textContent === 'Solarized Dark'));
  });
}

function toggleSettings() {
  const p = document.getElementById('settingsPanel');
  const open = p.classList.toggle('open');
  document.getElementById('settingsBtn').classList.toggle('active', open);
  document.getElementById('themePanel').classList.remove('open');
  document.getElementById('themeBtn').classList.remove('active');
  document.getElementById('filePanel').classList.remove('open');
  document.getElementById('filesBtn').classList.remove('active');
  if (open) apiTokenLoad();
}

// --- API Token management ---
function _escHtml(s) {
  return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}

async function apiTokenLoad() {
  const list = document.getElementById('apiTokenList');
  if (!list) return;
  list.innerHTML = '<span style="color:#7a7a9e;font-size:12px;">Loading…</span>';
  try {
    const r = await fetch('/api/tokens');
    if (!r.ok) { list.innerHTML = '<span style="color:#7a7a9e;font-size:12px;">Failed to load tokens.</span>'; return; }
    const data = await r.json();
    const tokens = data.tokens || [];
    if (tokens.length === 0) {
      list.innerHTML = '<span style="color:#7a7a9e;font-size:12px;">No tokens yet. Create one to enable scripted API access.</span>';
      return;
    }
    list.innerHTML = tokens.map(t => {
      const created = new Date(t.created_at * 1000).toLocaleDateString();
      const used = t.last_used ? new Date(t.last_used * 1000).toLocaleDateString() : 'never';
      return `<div style="display:flex;align-items:center;gap:8px;background:#0f3460;border-radius:6px;padding:6px 10px;">
        <span style="flex:1;font-size:13px;color:#e2e2e2;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${_escHtml(t.name)}</span>
        <span style="font-size:11px;color:#7a7a9e;flex-shrink:0;">created ${_escHtml(created)}</span>
        <span style="font-size:11px;color:#7a7a9e;flex-shrink:0;">used ${_escHtml(used)}</span>
        <button class="fp-btn" style="font-size:11px;padding:2px 7px;color:#e94560;flex-shrink:0;" onclick="apiTokenRevoke(${JSON.stringify(t.name)})">Revoke</button>
      </div>`;
    }).join('');
  } catch(e) {
    list.innerHTML = '<span style="color:#7a7a9e;font-size:12px;">Error loading tokens.</span>';
  }
}

async function apiTokenCreate() {
  const name = await modalPrompt('Token name (e.g. "ci-bot", "laptop"):', 'New API Token');
  if (!name || !name.trim()) return;
  try {
    const r = await fetch('/api/tokens', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({name: name.trim()})
    });
    const data = await r.json();
    if (!r.ok) { await modalAlert(data.error || 'Failed to create token', 'Error'); return; }
    const token = data.token;
    const origin = window.location.origin;
    const curlEx = `curl -H "Authorization: Bearer ${token}" ${origin}/api/files/list`;
    await dlgOpen({
      kind: 'alert',
      title: 'New API Token: ' + name.trim(),
      html: true,
      message:
        '<b style="color:#e94560;">Copy this token now — it won\\\'t be shown again.</b><br><br>' +
        '<label style="color:#7a7a9e;font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:.5px;">Token</label><br>' +
        `<textarea style="width:100%;height:56px;background:#0a1628;border:1px solid #0f3460;color:#e2e2e2;font-family:monospace;font-size:11px;padding:6px;border-radius:6px;resize:vertical;margin-top:4px;" onclick="this.select()" readonly>${_escHtml(token)}</textarea><br><br>` +
        '<label style="color:#7a7a9e;font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:.5px;">Example curl</label><br>' +
        `<textarea style="width:100%;height:44px;background:#0a1628;border:1px solid #0f3460;color:#e2e2e2;font-family:monospace;font-size:11px;padding:6px;border-radius:6px;resize:vertical;margin-top:4px;" onclick="this.select()" readonly>${_escHtml(curlEx)}</textarea>`
    });
    apiTokenLoad();
  } catch(e) {
    await modalAlert('Error creating token: ' + e.message, 'Error');
  }
}

async function apiTokenRevoke(name) {
  const ok = await modalConfirm(`Revoke token "${name}"? This cannot be undone.`, 'Revoke Token', true);
  if (!ok) return;
  try {
    const r = await fetch('/api/tokens/revoke', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({name})
    });
    if (!r.ok) {
      const data = await r.json();
      await modalAlert(data.error || 'Failed to revoke token', 'Error');
      return;
    }
    apiTokenLoad();
  } catch(e) {
    await modalAlert('Error: ' + e.message, 'Error');
  }
}

function toggleThemePanel() {
  const p = document.getElementById('themePanel');
  const open = p.classList.toggle('open');
  document.getElementById('themeBtn').classList.toggle('active', open);
  document.getElementById('settingsPanel').classList.remove('open');
  document.getElementById('settingsBtn').classList.remove('active');
  document.getElementById('filePanel').classList.remove('open');
  document.getElementById('filesBtn').classList.remove('active');
}

function fullscreen() {
  const f = document.getElementById('frame-' + activeTabId);
  if (f) {
    if (f.requestFullscreen) f.requestFullscreen();
    else if (f.webkitRequestFullscreen) f.webkitRequestFullscreen();
  }
}

function reconnect() {
  showToast('Reconnecting...', false);
  const activeSlots = tabs.filter(isTerminalTab).map(t => t.windowSlot).join(',');
  const ts = Date.now();
  getAllIframes().forEach((f) => {
    const tabId = f.id.replace('frame-', '');
    const tab = tabs.find(t => t.id === tabId);
    if (!tab) return;
    suppressLeaveAlertInFrame(f);
    try {
      if (f.contentWindow) f.contentWindow.postMessage({ action: 'reconnect' }, '*');
    } catch (e) {}
    if (tab.type === 'web') {
      const server = remoteServers.find(item => item.id === tab.serverId);
      if (server) {
        const u = new URL(buildRemoteWebUrl(server), window.location.href);
        u.searchParams.set('_t', String(ts));
        f.src = u.toString();
      }
    } else if (tab.type === 'desktop') {
      if (tab.wsPort) f.src = buildDesktopUrl(tab.wsPort) + '&_t=' + ts;
    } else {
      f.src = buildTermUrl(tab, { disableLeaveAlert: true, _activeSlots: activeSlots, _t: ts });
    }
  });
}

function logout() {
  document.cookie = '__COOKIE_NAME__=; Path=/; Max-Age=0';
  localStorage.removeItem('ttyd_settings');
  window.location.href = '/login';
}

// Help manual
let helpLoaded = false;
function showHelp() {
  const modal = document.getElementById('helpModal');
  modal.classList.add('open');
  if (!helpLoaded) {
    fetch('/api/help').then(r => r.text()).then(md => {
      var hc = document.getElementById('helpContent');
      hc.innerHTML = renderMarkdown(md);
      // Rewrite relative image paths to absolute /api/help/images/
      hc.querySelectorAll('img').forEach(img => {
        const src = img.getAttribute('src');
        if (src && !src.startsWith('http') && !src.startsWith('/')) {
          img.src = '/api/help/' + src;
        }
      });
      renderMermaidIn(hc);
      helpLoaded = true;
    }).catch(() => {
      document.getElementById('helpContent').innerHTML = '<p style="color:#e94560">Failed to load manual.</p>';
    });
  }
}
function closeHelp() {
  document.getElementById('helpModal').classList.remove('open');
}
document.getElementById('helpModal').addEventListener('click', (e) => {
  if (e.target.id === 'helpModal') closeHelp();
});

// About dialog — version, build, brief description.
const APP_VERSION = '__APP_VERSION__';
const APP_BUILD = '__APP_BUILD__';
const APP_USERNAME = '__USERNAME__';
const TMUX_SESSION = '__TMUX_SESSION__';
function showAbout() {
  document.getElementById('aboutVersion').textContent = APP_VERSION;
  document.getElementById('aboutBuild').textContent = APP_BUILD;
  document.getElementById('aboutUser').textContent = APP_USERNAME;
  document.getElementById('aboutModal').classList.add('open');
}
function closeAbout() {
  document.getElementById('aboutModal').classList.remove('open');
}
document.getElementById('aboutModal').addEventListener('click', (e) => {
  if (e.target.id === 'aboutModal') closeAbout();
});
document.getElementById('sessionsModal').addEventListener('click', (e) => {
  if (e.target.id === 'sessionsModal') { closeSessions(); return; }
  if (!e.target.closest('#sessQcPopover') && !e.target.closest('#sessQcBtn')) closeSessQuickPicker();
  if (!e.target.closest('#sessNotesPopover') && !e.target.closest('#sessNoteBtn')) closeSessNotes();
});

// Keyboard shortcuts
document.addEventListener('keydown', (e) => {
  // Ctrl+Shift+T = new tab
  if (e.ctrlKey && e.shiftKey && e.key === 'T') { e.preventDefault(); addTab(); }
  // Ctrl+Shift+W = close tab
  if (e.ctrlKey && e.shiftKey && e.key === 'W') { e.preventDefault(); closeTab(activeTabId); }
  // Ctrl+Shift+E = toggle file panel
  if (e.ctrlKey && e.shiftKey && e.key === 'E') { e.preventDefault(); toggleFilePanel(); }
  // Ctrl+Shift+\\ = split right
  if (e.ctrlKey && e.shiftKey && e.code === 'Backslash') { e.preventDefault(); splitRight(); }
  // Ctrl+Shift+- = split down
  if (e.ctrlKey && e.shiftKey && e.code === 'Minus') { e.preventDefault(); splitDown(); }
  // Ctrl+Shift+U = unsplit
  if (e.ctrlKey && e.shiftKey && e.key === 'U') { e.preventDefault(); unsplit(); }
  // Ctrl+Shift+] = next tab
  if (e.ctrlKey && e.shiftKey && e.key === ']') {
    e.preventDefault();
    const idx = tabs.findIndex(t => t.id === activeTabId);
    if (idx < tabs.length - 1) switchTab(tabs[idx + 1].id);
  }
  // Ctrl+Shift+[ = prev tab
  if (e.ctrlKey && e.shiftKey && e.key === '[') {
    e.preventDefault();
    const idx = tabs.findIndex(t => t.id === activeTabId);
    if (idx > 0) switchTab(tabs[idx - 1].id);
  }
  // Escape = close modals
  if (e.key === 'Escape') {
    closeFileModal();
    closeQuickCommands();
  }
});

// Hamburger menu toggle
function toggleHamburger() {
  document.getElementById('navDropdown').classList.toggle('open');
}
// Close hamburger when clicking outside
document.addEventListener('click', (e) => {
  const dd = document.getElementById('navDropdown');
  if (dd.classList.contains('open') && !e.target.closest('.hamburger') && !e.target.closest('.nav-dropdown')) {
    dd.classList.remove('open');
  }
  const remoteMenu = document.getElementById('remoteTabMenu');
  if (remoteMenu && remoteMenu.classList.contains('open') && !e.target.closest('.new-tab-launcher')) {
    remoteMenu.classList.remove('open');
  }
});

// Clipboard image paste handler
document.addEventListener('paste', async (e) => {
  if (!e.clipboardData || !e.clipboardData.items) return;
  const active = document.activeElement;
  if (active && (active.tagName === 'INPUT' || active.tagName === 'TEXTAREA' || active.isContentEditable)) return;
  const imageBlobs = [];
  for (const item of e.clipboardData.items) {
    if (item.kind === 'file' && item.type.startsWith('image/')) {
      const blob = item.getAsFile();
      if (blob) imageBlobs.push({ blob, type: item.type });
    }
  }
  if (!imageBlobs.length) return;
  e.preventDefault();
  await _promptAndUploadClipboardImages(imageBlobs);
});

// Special keys toolbar
let modCtrl = false, modAlt = false;
let _pendingModKeyDetach = null;

// Ctrl/Alt toolbar buttons are sticky one-shot modifiers: after tapping one,
// the next character typed on the real keyboard is sent as a modified chord.
// Synthetic KeyboardEvents can't reliably carry modifier state and mobile
// IMEs don't produce usable keydown events at all, so instead we intercept
// the next keystroke inside the terminal iframe (keydown for physical
// keyboards, beforeinput for mobile IMEs) and write the control/escape
// bytes straight into the terminal's data pipeline via the xterm object
// that term-hook.js exposes on the iframe window.
function _sendTermData(win, data) {
  try {
    var t = win.term || win.terminal || win.xterm;
    if (!t) return false;
    if (typeof t.input === 'function') { t.input(data, true); return true; }
    if (t._core && t._core.coreService && typeof t._core.coreService.triggerDataEvent === 'function') {
      t._core.coreService.triggerDataEvent(data, true);
      return true;
    }
    if (typeof t.paste === 'function') { t.paste(data); return true; }
  } catch (e) {}
  return false;
}

function _modChordData(ch, ctrl, alt) {
  var out = ch;
  if (ctrl) {
    var code = ch.toUpperCase().charCodeAt(0);
    if (ch === ' ' || ch === '@') out = String.fromCharCode(0);
    else if (ch === '?') out = String.fromCharCode(127);
    else if (code >= 64 && code <= 95) out = String.fromCharCode(code - 64);
  }
  if (alt) out = String.fromCharCode(27) + out;
  return out;
}

function _clearPendingModKeyListener() {
  if (_pendingModKeyDetach) { _pendingModKeyDetach(); _pendingModKeyDetach = null; }
}

function _resetOneShotMods() {
  _clearPendingModKeyListener();
  if (modCtrl) { modCtrl = false; document.getElementById('modCtrl').classList.remove('active'); }
  if (modAlt) { modAlt = false; document.getElementById('modAlt').classList.remove('active'); }
}

function _focusActiveTerminal() {
  try {
    const frame = document.getElementById('frame-' + activeTabId);
    const ta = frame.contentDocument.querySelector('.xterm-helper-textarea');
    if (ta) ta.focus();
  } catch (e) {}
}

function _armPendingModKeyListener() {
  _clearPendingModKeyListener();
  if (!modCtrl && !modAlt) return;
  const frame = document.getElementById('frame-' + activeTabId);
  if (!frame || !frame.contentDocument || !frame.contentWindow) return;
  const doc = frame.contentDocument;
  const win = frame.contentWindow;

  const consume = function(e, ch) {
    e.preventDefault();
    e.stopImmediatePropagation();
    const data = _modChordData(ch, modCtrl, modAlt);
    _resetOneShotMods();
    if (data) _sendTermData(win, data);
  };
  const onKeydown = function(e) {
    if (!e.key || e.key === 'Unidentified' || e.keyCode === 229) return; // IME key: wait for beforeinput
    if (e.key === 'Control' || e.key === 'Alt' || e.key === 'Shift' || e.key === 'Meta' || e.key === 'CapsLock') return;
    if (e.key.length === 1) { consume(e, e.key); return; }
    // Named keys (Enter, arrows, ...): fake the modifier flags so xterm
    // emits the proper modified escape sequence itself.
    if (modCtrl && !e.ctrlKey) Object.defineProperty(e, 'ctrlKey', { get: function () { return true; }, configurable: true });
    if (modAlt && !e.altKey) Object.defineProperty(e, 'altKey', { get: function () { return true; }, configurable: true });
    _resetOneShotMods();
  };
  const onBeforeInput = function(e) {
    if (e.inputType && e.inputType.indexOf('insert') !== 0) return;
    if (!e.data || e.data.length !== 1) return;
    consume(e, e.data);
  };
  doc.addEventListener('keydown', onKeydown, true);
  doc.addEventListener('beforeinput', onBeforeInput, true);
  _pendingModKeyDetach = function() {
    try { doc.removeEventListener('keydown', onKeydown, true); } catch (e) {}
    try { doc.removeEventListener('beforeinput', onBeforeInput, true); } catch (e) {}
  };
}

function sendKeyToTerminal(key, opts) {
  opts = opts || {};
  const frame = document.getElementById('frame-' + activeTabId);
  if (!frame || !frame.contentWindow) return;
  try {
    const textarea = frame.contentDocument.querySelector('.xterm-helper-textarea');
    if (!textarea) return;
    textarea.focus();
    const ev = new KeyboardEvent('keydown', {
      key: key,
      code: opts.code || '',
      keyCode: opts.keyCode || 0,
      ctrlKey: !!opts.ctrlKey || modCtrl,
      altKey: !!opts.altKey || modAlt,
      shiftKey: !!opts.shiftKey,
      bubbles: true,
      cancelable: true
    });
    textarea.dispatchEvent(ev);
  } catch(e) {}
  _resetOneShotMods();
}

function getCharKeyOptions(ch) {
  // Avoid object literal keys with tricky escaping inside this embedded script.
  if (ch === '/') return { code: 'Slash', keyCode: 191 };
  if (ch === '\\\\') return { code: 'Backslash', keyCode: 220 };
  if (ch === '-') return { code: 'Minus', keyCode: 189 };
  if (ch === '_') return { code: 'Minus', keyCode: 189, shiftKey: true };
  if (ch && ch.length === 1 && ch.charCodeAt(0) === 96) return { code: 'Backquote', keyCode: 192 };          // `
  if (ch && ch.length === 1 && ch.charCodeAt(0) === 126) return { code: 'Backquote', keyCode: 192, shiftKey: true }; // ~
  if (ch === '|') return { code: 'Backslash', keyCode: 220, shiftKey: true };
  return { keyCode: (ch && ch.length ? ch.charCodeAt(0) : 0) };
}

document.getElementById('specialKeys').addEventListener('click', function(e) {
  var btn = e.target.closest('.skey');
  if (!btn) return;
  e.preventDefault();

  if (btn.dataset.action === 'copy') {
    copyFromActiveTerminal('smart');
    return;
  }

  // Modifier toggle
  if (btn.dataset.mod === 'ctrl') {
    modCtrl = !modCtrl;
    btn.classList.toggle('active', modCtrl);
    _armPendingModKeyListener();
    _focusActiveTerminal();
    return;
  }
  if (btn.dataset.mod === 'alt') {
    modAlt = !modAlt;
    btn.classList.toggle('active', modAlt);
    _armPendingModKeyListener();
    _focusActiveTerminal();
    return;
  }

  // Combo keys (e.g. ctrl+c) — inject the control byte directly
  if (btn.dataset.combo) {
    var parts = btn.dataset.combo.split('+');
    var mod = parts[0], k = parts[1];
    var comboFrame = document.getElementById('frame-' + activeTabId);
    if (comboFrame && comboFrame.contentWindow) {
      var comboData = _modChordData(k, mod === 'ctrl' || modCtrl, mod === 'alt' || modAlt);
      if (!_sendTermData(comboFrame.contentWindow, comboData)) {
        sendKeyToTerminal(k, { ctrlKey: mod === 'ctrl', altKey: mod === 'alt',
          keyCode: k.charCodeAt(0) - 96 });
      }
      _focusActiveTerminal();
    }
    _resetOneShotMods();
    return;
  }

  // Character keys
  if (btn.dataset.char !== undefined) {
    sendKeyToTerminal(btn.dataset.char, getCharKeyOptions(btn.dataset.char));
    return;
  }

  // Named keys
  if (btn.dataset.key) {
    var keyMap = {
      'Escape': 27, 'Tab': 9,
      'ArrowUp': 38, 'ArrowDown': 40, 'ArrowLeft': 37, 'ArrowRight': 39
    };
    sendKeyToTerminal(btn.dataset.key, { keyCode: keyMap[btn.dataset.key] || 0 });
  }
});

// Load settings and create first tab
async function init() {
  await loadRemoteServers(false);
  try {
    const s = JSON.parse(localStorage.getItem('ttyd_settings') || '{}');
    if (s.fontSize) document.getElementById('fontSize').value = s.fontSize;
    if (s.fontFamily) document.getElementById('fontFamily').value = s.fontFamily;
    if (s.cursorStyle) document.getElementById('cursorStyle').value = s.cursorStyle;
    if (s.cursorBlink !== undefined) document.getElementById('cursorBlink').checked = s.cursorBlink;
    if (s.scrollback) document.getElementById('scrollback').value = s.scrollback;
    if (s.disableLeaveAlert) document.getElementById('disableLeaveAlert').checked = s.disableLeaveAlert;
    if (typeof s.titleTemplate === 'string') document.getElementById('titleTemplate').value = s.titleTemplate;
    if (s.theme) { currentTheme = s.theme; applyThemeUI(s.theme); }
    if (s.colorBg) document.getElementById('colorBg').value = s.colorBg;
    if (s.colorFg) document.getElementById('colorFg').value = s.colorFg;
    if (s.colorCursor) document.getElementById('colorCursor').value = s.colorCursor;
    if (s.colorSelection) document.getElementById('colorSelection').value = s.colorSelection;
  } catch(e) {}
  updateQuickFontDisplay(parseInt(document.getElementById('fontSize').value || '15', 10) || 15);

  wireSettingsPersistence();

  // Override the cached localStorage tab-title with the shared server value.
  loadTitleTemplateFromServer();

  // Auto-reconnect if terminal WebSocket disconnected while tab/device was asleep
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible') {
      const activeSlots = tabs.filter(isTerminalTab).map(t => t.windowSlot).join(',');
      const ts = Date.now();
      getAllIframes().forEach((f) => {
        try {
          const w = f.contentWindow;
          if (w && w._activeTermWs && (w._activeTermWs.readyState === 2 || w._activeTermWs.readyState === 3)) {
            const tabId = f.id.replace('frame-', '');
            const tab = tabs.find(t => t.id === tabId);
            if (tab && isTerminalTab(tab)) {
              suppressLeaveAlertInFrame(f);
              try { if (w.postMessage) w.postMessage({ action: 'reconnect' }, '*'); } catch (e) {}
              f.src = buildTermUrl(tab, { disableLeaveAlert: true, _activeSlots: activeSlots, _t: ts });
            }
          }
        } catch (e) {}
      });
    }
  });

  document.getElementById('fontSize').addEventListener('input', () => {
    const input = document.getElementById('fontSize');
    const v = clampFontSize(parseInt(input.value, 10) || 15);
    input.value = String(v);
    updateQuickFontDisplay(v);
    saveSettingsOnly();
    const r = applyFontSizeToAllLiveSessions(v);
    if (r.applied < r.total) {
      reconnectAllTabsNoLeaveAlert();
    }
  });

  // Restore tabs from localStorage, or create one new tab
  let saved = [];
  try { saved = JSON.parse(localStorage.getItem('ttyd_tabs') || '[]'); } catch(e) {}
  saved = saved.filter(t => {
    if (!t) return false;
    if (t.type === 'ssh') return remoteServers.some(server => server.id === t.serverId);
    if (t.type === 'web') return remoteServers.some(server => server.id === t.serverId && server.web_hostname);
    return true;
  });
  if (saved.length > 0) {
    // Resolve existing slots before rebuilding the tab bar. Explicit tmux
    // names win over stale per-device localStorage; legacy auto-named windows
    // are migrated in the opposite direction by reconcileSessionNames().
    let initialSessions = [];
    try { initialSessions = await fetchSessions(); } catch (e) {}
    const initialBySlot = new Map(initialSessions.map(s => [s.slot, s]));
    saved.forEach((t, idx) => {
      tabCounter++;
      const tabObj = { id: 'tab-' + tabCounter, name: t.name || ('Shell ' + tabCounter) };
      if (t.type !== 'desktop' && t.type !== 'web') {
        const slot = Number.isInteger(t.windowSlot) && t.windowSlot >= 0 ? t.windowSlot : idx;
        tabObj.windowSlot = slot;
        // Frames load one by one below (300ms apart).
        tabObj.openedAt = Date.now() + idx * 300;
        nextWindowSlot = Math.max(nextWindowSlot, slot + 1);
        const live = initialBySlot.get(slot);
        if (live && !live.autoRename && live.name) tabObj.name = live.name;
      }
      if (t.type === 'desktop') { tabObj.type = 'desktop'; }
      if (t.type === 'ssh') {
        const server = remoteServers.find(item => item.id === t.serverId);
        tabObj.type = 'ssh';
        tabObj.serverId = server.id;
        tabObj.sshMode = server.ssh_mode;
      }
      if (t.type === 'web') {
        tabObj.type = 'web';
        tabObj.serverId = t.serverId;
      }
      tabs.push(tabObj);
    });
    reconcileSessionNames(initialSessions);
    applyTabMeta(initialSessions);
    renderTabs();
    switchTab(tabs[0].id);
    // Clear stale split state — tab IDs are regenerated on reload so
    // the saved split tree references are no longer reliable.
    localStorage.removeItem('ttyd_split');
    // Load all iframes eagerly with a small stagger so each tab's tmux
    // window is created at startup. Lazy-loading inactive tabs left their
    // tmux slots unspawned, so the status bar showed fewer windows than
    // browser tabs and split panes rendered empty when the second pane
    // had never been visited.
    const activeSlots = tabs.filter(isTerminalTab).map(t => t.windowSlot).join(',');
    tabs.forEach((t, i) => {
      const isActive = (t.id === activeTabId);
      setTimeout(async () => {
        if (!tabs.includes(t)) return;
        if (t.type === 'ssh') {
          try {
            await ensureRemoteWindow(t);
          } catch (error) {
            showToast('Could not restore ' + t.name + ': ' + (error.message || error), true);
            return;
          }
        }
        const iframe = document.createElement('iframe');
        iframe.id = 'frame-' + t.id;
        iframe.allow = 'clipboard-read; clipboard-write';
        let url;
        if (t.type === 'desktop') {
          url = 'about:blank';
        } else if (t.type === 'web') {
          const server = remoteServers.find(item => item.id === t.serverId);
          url = buildRemoteWebUrl(server);
        } else {
          url = buildTermUrl(t, { _activeSlots: activeSlots });
        }
        iframe.src = url;
        // A drag can split restored tabs before their staggered frames arrive.
        if (!isSplitActive() && activeTabId === t.id) iframe.classList.add('active');
        document.getElementById('termContainer').appendChild(iframe);
        if (isSplitActive() && findPaneNode(splitRoot, t.id)) renderSplitLayout();
        if (t.type === 'desktop') loadDesktopIframe(iframe, t);
      }, isActive ? 0 : i * 300);
    });
    updateSplitButtons();
  } else {
    addTab();
    updateSplitButtons();
  }

  // Restore file panel open state
  if (localStorage.getItem('ttyd_fp_open') === '1') {
    const panel = document.getElementById('filePanel');
    panel.classList.add('open');
    document.getElementById('filesBtn').classList.add('active');
    if (localStorage.getItem('ttyd_fp_fullscreen') === '1') {
      panel.classList.add('fp-fullscreen');
      document.getElementById('fpFullscreenBtn').innerHTML = '&#x2716;';
      document.getElementById('fpFullscreenBtn').title = 'Exit fullscreen';
    }
    const savedToken = localStorage.getItem('ttyd_fp_last_token') || '';
    fetchFiles(savedToken);
  }

  // Copy modal wiring
  const cmClose = document.getElementById('copyModalClose');
  const cmCopy = document.getElementById('copyModalCopy');
  const cmOverlay = document.getElementById('copyModal');
  if (cmClose) cmClose.addEventListener('click', closeCopyModal);
  if (cmOverlay) cmOverlay.addEventListener('click', (e) => {
    if (e.target === cmOverlay) closeCopyModal();
  });
  if (cmCopy) cmCopy.addEventListener('click', async () => {
    const ta = document.getElementById('copyModalText');
    if (!ta) return;
    const s = ta.selectionStart || 0;
    const e = ta.selectionEnd || 0;
    const sel = (e > s) ? ta.value.slice(s, e) : '';
    const payload = sel || ta.value;
    const ok = await copyTextToClipboard(payload);
    showToast(ok ? 'Copied to clipboard' : 'Copy failed', !ok);
  });
}

// --- File Browser ---
let fpCurrentPath = '~';
let fpCurrentPathToken = '';
let fpParentToken = '';
// Multi-window file modal system
let _fmNextId = 0;
let _fmTopZ = 200;
const _fmModals = new Map();
function _fmEl(st, sel) { return st.el.querySelector(sel); }
let fpSortBy = localStorage.getItem('ttyd_fp_sort_by') || 'name';
let fpSortAsc = localStorage.getItem('ttyd_fp_sort_asc') !== '0';
let fpCurrentEntries = [];
const FP_RECENT_MAX = 10;

function fpGetRecentFolders() {
  try { return JSON.parse(localStorage.getItem('ttyd_fp_recent') || '[]'); } catch(e) { return []; }
}
function fpAddRecentFolder(path, token) {
  if (!path || !token) return;
  let recent = fpGetRecentFolders();
  recent = recent.filter(r => r.path !== path);
  recent.unshift({ path: path, token: token });
  if (recent.length > FP_RECENT_MAX) recent = recent.slice(0, FP_RECENT_MAX);
  localStorage.setItem('ttyd_fp_recent', JSON.stringify(recent));
}
function toggleRecentFolders() {
  const drop = document.getElementById('fpRecentDrop');
  const isOpen = drop.classList.toggle('open');
  if (isOpen) {
    const recent = fpGetRecentFolders();
    if (recent.length === 0) {
      drop.innerHTML = '<div class="fp-recent-empty">No recent folders</div>';
    } else {
      drop.innerHTML = '';
      recent.forEach(r => {
        const btn = document.createElement('button');
        btn.className = 'fp-recent-item';
        btn.textContent = r.path;
        btn.title = r.path;
        btn.onclick = () => { drop.classList.remove('open'); fetchFiles(null, r.path); };
        drop.appendChild(btn);
      });
    }
    // Close on outside click
    setTimeout(() => {
      const closer = (e) => {
        if (!drop.contains(e.target) && e.target.id !== 'fpRecentBtn') {
          drop.classList.remove('open');
          document.removeEventListener('click', closer);
        }
      };
      document.addEventListener('click', closer);
    }, 0);
  }
}

function isImageFile(name) {
  return /\\.(png|jpe?g|gif|webp|bmp|svg|ico|avif|heic)$/i.test(name || '');
}

function isVideoFile(name) {
  return /\\.(mp4|webm|ogg|mov|m4v)$/i.test(name || '');
}

function isAudioFile(name) {
  return /\\.(mp3|wav|m4a|aac|flac|ogg|oga|opus)$/i.test(name || '');
}

function isPdfFile(name) {
  return /\\.(pdf)$/i.test(name || '');
}

function isMdFile(name) {
  return /\\.(md|markdown|mkd|mdx)$/i.test(name || '');
}

function isHtmlFile(name) {
  return /\\.(html?|xhtml)$/i.test(name || '');
}

function renderMarkdown(src, imgBaseUrl) {
  var placeholders = [];
  function ph(content) {
    placeholders.push(content);
    return '\\x00PH' + (placeholders.length - 1) + '\\x00';
  }
  function escapeAttr(value) {
    return String(value).replace(/&/g, '&amp;').replace(/"/g, '&quot;')
      .replace(/</g, '&lt;').replace(/>/g, '&gt;');
  }
  function imageHtml(src, alt) {
    src = src.trim();
    if (!/^(?:https?:\\/\\/|data:image\\/|blob:|\\/)/i.test(src)) {
      if (/^[a-z][a-z0-9+.-]*:/i.test(src)) return escapeAttr(alt);
      if (imgBaseUrl) src = imgBaseUrl + encodeURIComponent(src);
    }
    return '<img src="' + escapeAttr(src) + '" alt="' + escapeAttr(alt) + '">';
  }
  var h = src.replace(/\\r\\n/g, '\\n').replace(/\\r/g, '\\n');
  // 1. Extract raw HTML/SVG blocks (opening tag at line start, closing tag at line start)
  h = h.replace(/^(<(?:svg|div|details|figure|picture|section)(?:\\s[^>]*)?>(?:[\\s\\S]*?)\\n<\\/(?:svg|div|details|figure|picture|section)>)/gm, function(m) {
    return ph(m);
  });
  // 2a. Mermaid code blocks (render as diagrams, before general fenced blocks)
  h = h.replace(/^`{3,}[ \\t]*mermaid[ \\t]*\\n([\\s\\S]*?)\\n[ \\t]*`{3,}[ \\t]*$/gm, function(m, code) {
    return ph('<pre class="mermaid">' + code.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;') + '</pre>');
  });
  // 2. Fenced code blocks (before escaping)
  h = h.replace(/^`{3,}(\\w*)[ \\t]*\\n([\\s\\S]*?)\\n[ \\t]*`{3,}[ \\t]*$/gm, function(m, lang, code) {
    var escaped = code.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
    return ph('<pre><code class="language-' + (lang||'') + '">' + escaped + '</code></pre>');
  });
  // 3. Inline code (before escaping so backtick content is protected)
  h = h.replace(/`([^`\\n]+)`/g, function(m, code) {
    var escaped = code.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
    return ph('<code>' + escaped + '</code>');
  });
  // 4. Images are protected before HTML escaping so URLs with & stay intact.
  h = h.replace(/<img\\b[^>]*>/gi, function(tag) {
    var src = tag.match(/\\bsrc\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))/i);
    var alt = tag.match(/\\balt\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))/i);
    return src ? ph(imageHtml(src[1] || src[2] || src[3], alt ? (alt[1] || alt[2] || alt[3]) : '')) : tag;
  });
  h = h.replace(/!\\[([^\\]]*)\\]\\(([^)]+)\\)/g, function(m, alt, src) {
    return ph(imageHtml(src, alt));
  });
  // 5. Escape remaining HTML
  h = h.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  // 6. Tables (must be before lists/hr to avoid conflicts with | and ---)
  h = h.replace(/^(\\|.+\\|)\\n(\\|[\\s:|-]+\\|)\\n((\\|.+\\|(?:\\n|$))*)/gm, function(m, hdr, sep, body) {
    var cols = hdr.split('|').slice(1, -1);
    var aligns = sep.split('|').slice(1, -1).map(function(c) {
      c = c.trim();
      if (c.startsWith(':') && c.endsWith(':')) return 'center';
      if (c.endsWith(':')) return 'right';
      return 'left';
    });
    var t = '<table><thead><tr>';
    cols.forEach(function(c, i) {
      t += '<th align="' + (aligns[i]||'left') + '">' + c.trim() + '</th>';
    });
    t += '</tr></thead><tbody>';
    var rows = body.trim().split('\\n');
    rows.forEach(function(row) {
      if (!row.trim()) return;
      var cells = row.split('|').slice(1, -1);
      t += '<tr>';
      cells.forEach(function(c, i) {
        t += '<td align="' + (aligns[i]||'left') + '">' + c.trim() + '</td>';
      });
      t += '</tr>';
    });
    t += '</tbody></table>';
    return ph(t);
  });
  // 6. Blockquotes (consecutive lines)
  h = h.replace(/(^&gt; .+$\\n?)+/gm, function(block) {
    var lines = block.replace(/^&gt; /gm, '').trim();
    return ph('<blockquote><p>' + lines.replace(/\\n/g, '<br>') + '</p></blockquote>');
  });
  // 7. Headings
  h = h.replace(/^###### (.+)$/gm, function(m,t){ return ph('<h6>'+t+'</h6>'); });
  h = h.replace(/^##### (.+)$/gm, function(m,t){ return ph('<h5>'+t+'</h5>'); });
  h = h.replace(/^#### (.+)$/gm, function(m,t){ return ph('<h4>'+t+'</h4>'); });
  h = h.replace(/^### (.+)$/gm, function(m,t){ return ph('<h3>'+t+'</h3>'); });
  h = h.replace(/^## (.+)$/gm, function(m,t){ return ph('<h2>'+t+'</h2>'); });
  h = h.replace(/^# (.+)$/gm, function(m,t){ return ph('<h1>'+t+'</h1>'); });
  // 8. Horizontal rules (only standalone lines of 3+ dashes/stars/underscores)
  h = h.replace(/^[ \\t]*[-]{3,}[ \\t]*$/gm, function(m){ return ph('<hr>'); });
  h = h.replace(/^[ \\t]*[*]{3,}[ \\t]*$/gm, function(m){ return ph('<hr>'); });
  h = h.replace(/^[ \\t]*[_]{3,}[ \\t]*$/gm, function(m){ return ph('<hr>'); });
  // 10. Links
  h = h.replace(/\\[([^\\]]+)\\]\\(([^)]+)\\)/g, '<a href="$2" target="_blank" rel="noopener">$1</a>');
  // 11. Bold + italic (order matters)
  h = h.replace(/\\*\\*\\*(.+?)\\*\\*\\*/g, '<strong><em>$1</em></strong>');
  h = h.replace(/\\*\\*(.+?)\\*\\*/g, '<strong>$1</strong>');
  h = h.replace(/(?<![\\w*])\\*([^*\\n]+)\\*(?![\\w*])/g, '<em>$1</em>');
  h = h.replace(/&amp;mdash;/g, '\\u2014');
  h = h.replace(/&amp;rarr;/g, '\\u2192');
  h = h.replace(/&amp;bull;/g, '\\u2022');
  // 12. Checkboxes
  h = h.replace(/\\[x\\]/gi, '&#9745;').replace(/\\[ \\]/g, '&#9744;');
  // 13. Unordered lists (consecutive lines starting with - or * or +, not HR)
  h = h.replace(/(^[ \\t]*[-*+] .+(?:\\n|$))+/gm, function(block) {
    var items = block.trim().split('\\n').map(function(l) {
      return '<li>' + l.replace(/^[ \\t]*[-*+] /, '') + '</li>';
    }).join('\\n');
    return ph('<ul>' + items + '</ul>');
  });
  // 14. Ordered lists
  h = h.replace(/(^[ \\t]*\\d+\\. .+(?:\\n|$))+/gm, function(block) {
    var items = block.trim().split('\\n').map(function(l) {
      return '<li>' + l.replace(/^[ \\t]*\\d+\\. /, '') + '</li>';
    }).join('\\n');
    return ph('<ol>' + items + '</ol>');
  });
  // 15. Paragraphs: group consecutive non-empty, non-block lines
  var lines = h.split('\\n');
  var out = [], para = [];
  function flushPara() {
    if (para.length) {
      out.push('<p>' + para.join('<br>') + '</p>');
      para = [];
    }
  }
  for (var i = 0; i < lines.length; i++) {
    var ln = lines[i];
    if (ln.indexOf('\\x00PH') !== -1 || ln.match(/^\\s*$/)) {
      flushPara();
      out.push(ln);
    } else {
      para.push(ln);
    }
  }
  flushPara();
  h = out.join('\\n');
  // 16. Restore all placeholders (repeat to handle nested placeholders)
  for (var pass = 0; pass < 3; pass++) {
    var changed = false;
    for (var j = 0; j < placeholders.length; j++) {
      var marker = '\\x00PH' + j + '\\x00';
      if (h.indexOf(marker) !== -1) {
        h = h.split(marker).join(placeholders[j]);
        changed = true;
      }
    }
    if (!changed) break;
  }
  // Clean up empty paragraphs
  h = h.replace(/<p>\\s*<\\/p>/g, '');
  return h;
}

function _mdImgBase() {
  return fpCurrentPathToken
    ? '/api/files/download?inline=1&dir_token=' + encodeURIComponent(fpCurrentPathToken) + '&rel='
    : '';
}

var _mermaidLoading = null;
function renderMermaidIn(container) {
  var els = container.querySelectorAll('pre.mermaid:not([data-processed])');
  if (!els.length) return;
  function doRender() {
    var targets = container.querySelectorAll('pre.mermaid:not([data-processed])');
    if (!targets.length) return;
    return window.mermaid.run({nodes: targets, suppressErrors: true});
  }
  if (!_mermaidLoading) {
    _mermaidLoading = new Promise(function(resolve, reject) {
      var script = document.createElement('script');
      script.src = '/api/files/preview/mermaid.js';
      script.onload = function() {
        window.mermaid.initialize({startOnLoad: false, theme: 'dark', securityLevel: 'strict'});
        resolve();
      };
      script.onerror = function() { reject(new Error('Mermaid script could not be loaded')); };
      document.head.appendChild(script);
    });
  }
  _mermaidLoading.then(doRender).catch(function(e) {
    console.error('Mermaid render failed:', e);
    _mermaidLoading = null;
  });
}

function getInlinePreviewUrl(pathToken) {
  return '/api/files/download?inline=1&path_token=' + encodeURIComponent(pathToken);
}

// --- Multi-window file modal: create / close / helpers ---
function _fmCreate(name) {
  const id = ++_fmNextId;
  const z = ++_fmTopZ;
  const cascade = ((id - 1) % 8) * 25;
  const overlay = document.createElement('div');
  overlay.className = 'fp-modal-overlay open';
  overlay.style.zIndex = z;
  overlay.innerHTML =
    '<div class="fp-modal" style="transform:translate(' + cascade + 'px,' + cascade + 'px)">' +
      '<div class="fp-modal-header">' +
        '<span class="fp-modal-title"></span>' +
        '<button class="fp-btn fp-btn-html-toggle" style="display:none">&#9654; Render</button>' +
        '<button class="fp-btn fp-btn-md-toggle" style="display:none">&#60;/&#62; Source</button>' +
        '<button class="fp-btn fp-btn-edit" style="display:none">&#9998; Edit</button>' +
        '<button class="fp-btn fp-btn-save" style="display:none">&#10003; Save</button>' +
        '<button class="fp-btn fp-btn-download">&#8595; Download</button>' +
        '<button class="fp-btn fp-btn-fullscreen" title="Toggle fullscreen">&#x26F6;</button>' +
        '<button class="fp-btn fp-btn-close">&#10005;</button>' +
      '</div>' +
      '<div class="fp-modal-body">' +
        '<div class="fp-modal-note"></div>' +
        '<pre></pre>' +
        '<div class="fp-modal-md-render"></div>' +
        '<textarea spellcheck="false"></textarea>' +
        '<img class="fp-modal-image" alt="Image preview">' +
        '<video class="fp-modal-video" controls preload="metadata"></video>' +
        '<audio class="fp-modal-audio" controls preload="metadata"></audio>' +
        '<iframe class="fp-modal-pdf" title="PDF preview"></iframe>' +
        '<iframe class="fp-modal-html" title="HTML preview"></iframe>' +
      '</div>' +
    '</div>';

  const st = {
    id: id, el: overlay, path: '', text: '', isText: false, editing: false,
    kind: 'binary', encoding: 'utf-8', mdRendered: false, htmlRendered: false
  };
  _fmModals.set(id, st);
  document.body.appendChild(overlay);

  // Bring to front on click (attach to .fp-modal since overlay is pointer-events:none)
  _fmEl(st, '.fp-modal').addEventListener('pointerdown', function() { overlay.style.zIndex = ++_fmTopZ; });

  // Wire buttons
  _fmEl(st, '.fp-btn-close').onclick = function() { _fmClose(id); };
  _fmEl(st, '.fp-btn-fullscreen').onclick = function() { _fmToggleFullscreen(st); };
  _fmEl(st, '.fp-btn-md-toggle').onclick = function() { _fmToggleMd(st); };
  _fmEl(st, '.fp-btn-html-toggle').onclick = function() { _fmToggleHtml(st); };
  _fmEl(st, '.fp-modal-title').textContent = name || '';

  // Per-modal drag
  _fmInitDrag(st);
  return st;
}

function _fmClose(id) {
  const st = _fmModals.get(id);
  if (!st) return;
  const vid = _fmEl(st, '.fp-modal-video');
  const aud = _fmEl(st, '.fp-modal-audio');
  const htmlIf = _fmEl(st, '.fp-modal-html');
  _fmEl(st, '.fp-modal-image').src = '';
  vid.pause(); vid.removeAttribute('src'); vid.load();
  aud.pause(); aud.removeAttribute('src'); aud.load();
  _fmEl(st, '.fp-modal-pdf').removeAttribute('src');
  htmlIf.src = 'about:blank';
  if (st._dragAbort) st._dragAbort.abort();
  if (st._dragRo) st._dragRo.disconnect();
  st.el.remove();
  _fmModals.delete(id);
}

function _fmCloseTop() {
  let topId = null, topZ = -1;
  for (const [id, st] of _fmModals) {
    const z = parseInt(st.el.style.zIndex) || 0;
    if (z > topZ) { topZ = z; topId = id; }
  }
  if (topId !== null) _fmClose(topId);
}

// Legacy wrappers (Escape key calls closeFileModal)
function closeFileModal() { _fmCloseTop(); }

function _fmToggleFullscreen(st) {
  const overlay = st.el;
  const modal = _fmEl(st, '.fp-modal');
  const btn = _fmEl(st, '.fp-btn-fullscreen');
  overlay.classList.toggle('fp-fullscreen');
  overlay.classList.remove('fp-dragged');
  modal.style.left = ''; modal.style.top = ''; modal.style.transform = '';
  btn.innerHTML = overlay.classList.contains('fp-fullscreen') ? '&#x2750;' : '&#x26F6;';
}

function _fmToggleMd(st) {
  st.mdRendered = !st.mdRendered;
  var btn = _fmEl(st, '.fp-btn-md-toggle');
  btn.innerHTML = st.mdRendered ? '&#60;/&#62; Source' : '&#128196; Rendered';
  var pre = _fmEl(st, '.fp-modal-body pre');
  var md = _fmEl(st, '.fp-modal-md-render');
  if (st.mdRendered) {
    md.innerHTML = renderMarkdown(st.text, st.mdImgBase);
    renderMermaidIn(md);
    md.style.display = 'block';
    pre.style.display = 'none';
  } else {
    md.style.display = 'none';
    pre.style.display = 'block';
  }
}

function _fmToggleHtml(st) {
  st.htmlRendered = !st.htmlRendered;
  var btn = _fmEl(st, '.fp-btn-html-toggle');
  btn.innerHTML = st.htmlRendered ? '&#60;/&#62; Source' : '&#9654; Render';
  var pre = _fmEl(st, '.fp-modal-body pre');
  var htmlIframe = _fmEl(st, '.fp-modal-html');
  if (st.htmlRendered) {
    htmlIframe.src = getInlinePreviewUrl(st.path);
    htmlIframe.style.display = 'block';
    pre.style.display = 'none';
  } else {
    htmlIframe.style.display = 'none';
    htmlIframe.src = 'about:blank';
    pre.style.display = 'block';
  }
}

function _fmInitDrag(st) {
  let dragging = false, startX = 0, startY = 0, origX = 0, origY = 0;
  const ac = new AbortController();
  st._dragAbort = ac;
  const overlay = st.el;
  const header = _fmEl(st, '.fp-modal-header');
  const modal = _fmEl(st, '.fp-modal');

  function endDrag() {
    if (!dragging) return;
    dragging = false;
    header.style.cursor = 'grab';
    overlay.classList.remove('fp-dragging');
    if (modal.style.left || modal.style.top) overlay.classList.add('fp-dragged');
  }
  header.addEventListener('pointerdown', function(e) {
    if (e.target.tagName === 'BUTTON') return;
    if (overlay.classList.contains('fp-fullscreen')) return;
    e.preventDefault();
    dragging = true;
    header.style.cursor = 'grabbing';
    overlay.classList.add('fp-dragging');
    modal.style.transform = '';
    var rect = modal.getBoundingClientRect();
    startX = e.clientX; startY = e.clientY;
    origX = rect.left; origY = rect.top;
  });
  document.addEventListener('pointermove', function(e) {
    if (!dragging) return;
    var dx = e.clientX - startX, dy = e.clientY - startY;
    modal.style.left = (origX + dx) + 'px';
    modal.style.top = (origY + dy) + 'px';
  }, { signal: ac.signal });
  document.addEventListener('pointerup', endDrag, { signal: ac.signal });
  document.addEventListener('pointercancel', endDrag, { signal: ac.signal });
  window.addEventListener('blur', endDrag, { signal: ac.signal });
  if (typeof ResizeObserver !== 'undefined') {
    var ro = new ResizeObserver(function() { if (!dragging) header.style.cursor = 'grab'; });
    ro.observe(modal);
    st._dragRo = ro;
  }
}

function _fmSetEditing(st, editing) {
  st.editing = !!editing;
  var pre = _fmEl(st, '.fp-modal-body pre');
  var editor = _fmEl(st, '.fp-modal-body textarea');
  var editBtn = _fmEl(st, '.fp-btn-edit');
  var saveBtn = _fmEl(st, '.fp-btn-save');
  var note = _fmEl(st, '.fp-modal-note');
  var img = _fmEl(st, '.fp-modal-image');
  var vid = _fmEl(st, '.fp-modal-video');
  var aud = _fmEl(st, '.fp-modal-audio');
  var pdf = _fmEl(st, '.fp-modal-pdf');
  var mdRender = _fmEl(st, '.fp-modal-md-render');
  var mdToggle = _fmEl(st, '.fp-btn-md-toggle');
  var htmlIframe = _fmEl(st, '.fp-modal-html');
  var htmlToggle = _fmEl(st, '.fp-btn-html-toggle');

  pre.style.display = 'none';
  editor.style.display = 'none';
  img.style.display = 'none';
  vid.style.display = 'none';
  aud.style.display = 'none';
  pdf.style.display = 'none';
  htmlIframe.style.display = 'none';
  mdRender.style.display = 'none';
  editBtn.style.display = 'none';
  saveBtn.style.display = 'none';
  note.style.display = 'none';
  mdToggle.style.display = 'none';
  htmlToggle.style.display = 'none';

  if (st.kind === 'text') {
    var fname = _fmEl(st, '.fp-modal-title').textContent;
    var isMd = isMdFile(fname);
    var isHtml = isHtmlFile(fname);
    editBtn.style.display = 'inline-block';
    editBtn.innerHTML = st.editing ? '&#10005; Cancel' : '&#9998; Edit';
    saveBtn.style.display = st.editing ? 'inline-block' : 'none';
    if (st.editing) {
      editor.style.display = 'block';
    } else if (isHtml) {
      htmlToggle.style.display = 'inline-block';
      htmlToggle.innerHTML = st.htmlRendered ? '&#60;/&#62; Source' : '&#9654; Render';
      if (st.htmlRendered) {
        htmlIframe.src = getInlinePreviewUrl(st.path);
        htmlIframe.style.display = 'block';
      } else {
        pre.style.display = 'block';
      }
    } else if (isMd) {
      mdToggle.style.display = 'inline-block';
      mdToggle.innerHTML = st.mdRendered ? '&#60;/&#62; Source' : '&#128196; Rendered';
      if (st.mdRendered) {
        mdRender.innerHTML = renderMarkdown(st.text, st.mdImgBase);
        renderMermaidIn(mdRender);
        mdRender.style.display = 'block';
      } else {
        pre.style.display = 'block';
      }
    } else {
      pre.style.display = 'block';
    }
    if (st.encoding !== 'utf-8') note.style.display = 'block';
    return;
  }
  if (st.kind === 'image') { img.style.display = 'block'; return; }
  if (st.kind === 'video') { vid.style.display = 'block'; return; }
  if (st.kind === 'audio') { aud.style.display = 'block'; return; }
  if (st.kind === 'pdf') { pdf.style.display = 'block'; return; }
  note.style.display = 'block';
}

function _fmStartEdit(st) {
  if (!st.isText) return;
  _fmEl(st, '.fp-modal-body textarea').value = st.text;
  _fmSetEditing(st, true);
}

async function _fmSave(st) {
  if (!st.isText || !st.path) return;
  var editor = _fmEl(st, '.fp-modal-body textarea');
  var newContent = editor.value;
  try {
    var res = await fetch('/api/files/write', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({ path_token: st.path, content: newContent, encoding: st.encoding }),
    });
    var data = await res.json().catch(function() { return {}; });
    if (!res.ok || data.error) throw new Error(data.error || ('HTTP ' + res.status));
    st.text = newContent;
    _fmEl(st, '.fp-modal-body pre').textContent = st.text;
    _fmSetEditing(st, false);
    fetchFiles(fpCurrentPathToken);
  } catch (e) {
    await modalAlert('Save failed: ' + e.message, 'Save Failed');
  }
}

function toggleFilePanel() {
  const panel = document.getElementById('filePanel');
  const open = panel.classList.toggle('open');
  document.getElementById('filesBtn').classList.toggle('active', open);
  document.getElementById('settingsPanel').classList.remove('open');
  document.getElementById('settingsBtn').classList.remove('active');
  document.getElementById('themePanel').classList.remove('open');
  document.getElementById('themeBtn').classList.remove('active');
  localStorage.setItem('ttyd_fp_open', open ? '1' : '0');
  if (open) {
    const savedToken = localStorage.getItem('ttyd_fp_last_token') || '';
    fetchFiles(fpCurrentPathToken || savedToken);
  }
}

function toggleFilePanelFullscreen() {
  const panel = document.getElementById('filePanel');
  const isFs = panel.classList.toggle('fp-fullscreen');
  document.getElementById('fpFullscreenBtn').innerHTML = isFs ? '&#x2716;' : '&#x26F6;';
  document.getElementById('fpFullscreenBtn').title = isFs ? 'Exit fullscreen' : 'Fullscreen';
  localStorage.setItem('ttyd_fp_fullscreen', isFs ? '1' : '0');
}

// File panel resize
(function() {
  const handle = document.getElementById('fpResizeHandle');
  const panel = document.getElementById('filePanel');
  if (!handle || !panel) return;
  let startX, startW;
  handle.addEventListener('mousedown', function(e) {
    if (panel.classList.contains('fp-fullscreen')) return;
    e.preventDefault();
    startX = e.clientX;
    startW = panel.offsetWidth;
    handle.classList.add('active');
    // Block iframes from stealing mouse events and prevent text selection
    document.body.style.userSelect = 'none';
    document.querySelectorAll('iframe').forEach(f => f.style.pointerEvents = 'none');
    const onMove = (e) => {
      const w = Math.max(200, Math.min(startW + (e.clientX - startX), window.innerWidth * 0.8));
      panel.style.width = w + 'px';
    };
    const onUp = () => {
      handle.classList.remove('active');
      document.body.style.userSelect = '';
      document.querySelectorAll('iframe').forEach(f => f.style.pointerEvents = '');
      document.removeEventListener('mousemove', onMove);
      document.removeEventListener('mouseup', onUp);
      localStorage.setItem('ttyd_fp_width', panel.style.width);
    };
    document.addEventListener('mousemove', onMove);
    document.addEventListener('mouseup', onUp);
  });
  // Restore saved width
  const savedW = localStorage.getItem('ttyd_fp_width');
  if (savedW) panel.style.width = savedW;
})();

async function fetchFiles(pathToken, rawPath) {
  const list = document.getElementById('fpList');
  list.innerHTML = '<div style="padding:20px;color:#7a7a9e;text-align:center;">Loading...</div>';
  try {
    let url = '/api/files/list';
    if (pathToken) {
      url += '?path_token=' + encodeURIComponent(pathToken);
    } else if (rawPath) {
      url += '?path=' + encodeURIComponent(rawPath);
    }
    const res = await fetch(url, {cache: 'no-store'});
    if (!res.ok) throw new Error('HTTP ' + res.status);
    const data = await res.json();
    if (data.error) { list.innerHTML = '<div style="padding:12px;color:#e94560;">' + escHtml(data.error) + '</div>'; return; }
    fpCurrentPath = data.path;
    fpCurrentPathToken = data.path_token || '';
    fpParentToken = data.parent_token || '';
    localStorage.setItem('ttyd_fp_last_token', fpCurrentPathToken);
    localStorage.setItem('ttyd_fp_last_path', fpCurrentPath);
    fpAddRecentFolder(fpCurrentPath, fpCurrentPathToken);
    renderBreadcrumbs(data.breadcrumbs || []);
    fpCurrentEntries = data.entries || [];
    renderSortBar();
    renderFileList(fpCurrentEntries);
  } catch (e) {
    list.innerHTML = '<div style="padding:12px;color:#e94560;">Error: ' + escHtml(e.message) + '</div>';
  }
}

function escHtml(s) {
  const d = document.createElement('div');
  d.textContent = s;
  return d.innerHTML;
}

function renderBreadcrumbs(breadcrumbs) {
  const bc = document.getElementById('fpBreadcrumbs');
  bc.innerHTML = '';
  (breadcrumbs || []).forEach((c, i) => {
    if (i > 0) {
      const sep = document.createElement('span');
      sep.textContent = ' / ';
      sep.style.color = '#3a3a5a';
      bc.appendChild(sep);
    }
    const crumb = document.createElement('span');
    crumb.className = 'fp-crumb';
    crumb.textContent = c.name || '/';
    crumb.onclick = () => fetchFiles(c.token || '');
    bc.appendChild(crumb);
  });
  // Scroll to end
  bc.scrollLeft = bc.scrollWidth;
}

function startPathEdit() {
  const bc = document.getElementById('fpBreadcrumbs');
  const inp = document.getElementById('fpPathInput');
  bc.style.display = 'none';
  inp.style.display = 'block';
  inp.value = fpCurrentPath || '~';
  inp.focus();
  inp.select();
}

function cancelPathEdit() {
  const bc = document.getElementById('fpBreadcrumbs');
  const inp = document.getElementById('fpPathInput');
  inp.style.display = 'none';
  bc.style.display = 'flex';
}

async function commitPathEdit() {
  const inp = document.getElementById('fpPathInput');
  const raw = (inp.value || '').trim();
  cancelPathEdit();
  if (!raw || raw === fpCurrentPath) return;
  try {
    const res = await fetch('/api/files/list?path=' + encodeURIComponent(raw));
    if (!res.ok) { showToast('Path not found: ' + raw, true); return; }
    const data = await res.json();
    if (data.error) { showToast(data.error, true); return; }
    fpCurrentPath = data.path;
    fpCurrentPathToken = data.path_token || '';
    fpParentToken = data.parent_token || '';
    localStorage.setItem('ttyd_fp_last_token', fpCurrentPathToken);
    localStorage.setItem('ttyd_fp_last_path', fpCurrentPath);
    fpAddRecentFolder(fpCurrentPath, fpCurrentPathToken);
    renderBreadcrumbs(data.breadcrumbs || []);
    fpCurrentEntries = data.entries || [];
    renderSortBar();
    renderFileList(fpCurrentEntries);
  } catch (e) {
    showToast('Error: ' + e.message, true);
  }
}

function renderFileList(entries) {
  const list = document.getElementById('fpList');
  list.innerHTML = '';
  const sorted = sortEntries(entries);
  // Parent directory link
  if (fpParentToken) {
    const parent = document.createElement('div');
    parent.className = 'fp-item';
    parent.innerHTML = '<span class="fp-item-icon">&#128193;</span><span class="fp-item-name">..</span>';
    parent.onclick = () => fetchFiles(fpParentToken);
    list.appendChild(parent);
  }
  sorted.forEach(e => {
    const item = document.createElement('div');
    item.className = 'fp-item';
    const icon = document.createElement('span');
    icon.className = 'fp-item-icon';
    icon.innerHTML = e.type === 'dir' ? '&#128193;' : fileIcon(e.name);
    item.appendChild(icon);
    const name = document.createElement('span');
    name.className = 'fp-item-name';
    name.textContent = e.name;
    if (e.link) name.style.fontStyle = 'italic';
    item.appendChild(name);
    if (e.mtime) {
      const dt = document.createElement('span');
      dt.className = 'fp-item-date';
      dt.textContent = formatDate(e.mtime);
      item.appendChild(dt);
    }
    if (e.type !== 'dir') {
      const sz = document.createElement('span');
      sz.className = 'fp-item-size';
      sz.textContent = formatSize(e.size);
      item.appendChild(sz);
    }
    // Action buttons
    const actions = document.createElement('span');
    actions.className = 'fp-item-actions';
    if (e.type !== 'dir') {
      const dl = document.createElement('button');
      dl.className = 'fp-act';
      dl.innerHTML = '&#8595;';
      dl.title = 'Download';
      dl.onclick = (ev) => { ev.stopPropagation(); downloadFile(e.token, e.name); };
      actions.appendChild(dl);
    }
    const ren = document.createElement('button');
    ren.className = 'fp-act';
    ren.innerHTML = '&#9998;';
    ren.title = 'Rename';
    ren.onclick = (ev) => { ev.stopPropagation(); renameFile(e.token, e.name); };
    actions.appendChild(ren);
    const del = document.createElement('button');
    del.className = 'fp-act';
    del.innerHTML = '&#128465;';
    del.title = 'Delete';
    del.style.color = '#e94560';
    del.onclick = (ev) => { ev.stopPropagation(); deleteFile(e.token, e.name, e.type); };
    actions.appendChild(del);
    item.appendChild(actions);
    // Click handler
    item.onclick = () => {
      if (e.type === 'dir') fetchFiles(e.token);
      else previewFile(e.token, e.name);
    };
    list.appendChild(item);
  });
}

async function previewFile(pathToken, name) {
  var lowerName = (name || '').toLowerCase();
  var st = _fmCreate(name);
  st.path = pathToken;
  st.mdImgBase = _mdImgBase();

  _fmEl(st, '.fp-btn-download').onclick = function() { downloadFile(pathToken, name); };
  _fmEl(st, '.fp-btn-save').onclick = function() { _fmSave(st); };
  _fmEl(st, '.fp-btn-edit').onclick = function() {
    if (st.editing) {
      _fmEl(st, '.fp-modal-body textarea').value = st.text;
      _fmSetEditing(st, false);
    } else {
      _fmStartEdit(st);
    }
  };

  if (isImageFile(lowerName)) {
    st.kind = 'image'; st.isText = false;
    _fmEl(st, '.fp-modal-note').textContent = '';
    _fmEl(st, '.fp-modal-image').src = getInlinePreviewUrl(pathToken);
    _fmSetEditing(st, false);
    return;
  }

  if (isVideoFile(lowerName)) {
    st.kind = 'video'; st.isText = false;
    _fmEl(st, '.fp-modal-note').textContent = '';
    _fmEl(st, '.fp-modal-video').src = getInlinePreviewUrl(pathToken);
    _fmSetEditing(st, false);
    return;
  }

  if (isAudioFile(lowerName)) {
    st.kind = 'audio'; st.isText = false;
    _fmEl(st, '.fp-modal-note').textContent = '';
    _fmEl(st, '.fp-modal-audio').src = getInlinePreviewUrl(pathToken);
    _fmSetEditing(st, false);
    return;
  }

  if (isPdfFile(lowerName)) {
    var url = getInlinePreviewUrl(pathToken);
    if (isCoarsePointer && isCoarsePointer()) {
      _fmClose(st.id);
      openInNewTab(url);
      showToast('Opened PDF in a new tab', false);
      return;
    }
    st.kind = 'pdf'; st.isText = false;
    var note = _fmEl(st, '.fp-modal-note');
    note.textContent = ''; note.innerHTML = '';
    var pdf = _fmEl(st, '.fp-modal-pdf');
    if (isIOS()) {
      var msg = document.createElement('div');
      msg.textContent = 'PDF preview is blocked by iOS Safari when embedded. Open it instead:';
      msg.style.marginBottom = '8px';
      var row = document.createElement('div');
      row.style.display = 'flex'; row.style.gap = '8px'; row.style.flexWrap = 'wrap';
      var aNew = document.createElement('a');
      aNew.className = 'fp-btn'; aNew.href = url; aNew.target = '_blank'; aNew.rel = 'noopener';
      aNew.textContent = 'Open in new tab';
      var aHere = document.createElement('a');
      aHere.className = 'fp-btn'; aHere.href = url; aHere.textContent = 'Open here';
      row.appendChild(aNew); row.appendChild(aHere);
      note.appendChild(msg); note.appendChild(row);
      pdf.removeAttribute('src');
      _fmSetEditing(st, false);
      return;
    }
    pdf.src = url;
    _fmSetEditing(st, false);
    return;
  }

  try {
    var res = await fetch('/api/files/read?path_token=' + encodeURIComponent(pathToken));
    if (!res.ok) throw new Error('HTTP ' + res.status);
    var data = await res.json();
    if (data.error) { _fmClose(st.id); await modalAlert(data.error, 'Preview'); return; }
    st.isText = !!data.is_text;
    st.kind = st.isText ? 'text' : 'binary';
    st.text = data.content || '';
    st.encoding = data.encoding || 'utf-8';
    st.mdRendered = st.isText && isMdFile(name);
    _fmEl(st, '.fp-modal-body pre').textContent = st.text;
    _fmEl(st, '.fp-modal-body textarea').value = st.text;
    _fmEl(st, '.fp-modal-note').textContent = st.isText
      ? (st.encoding !== 'utf-8' ? 'Encoding: ' + st.encoding : '')
      : 'Binary file preview is disabled. Use Download.';
    _fmSetEditing(st, false);
  } catch (e) {
    _fmClose(st.id);
    await modalAlert('Cannot preview: ' + e.message, 'Preview Failed');
  }
}

function downloadFile(pathToken, name) {
  const a = document.createElement('a');
  a.href = '/api/files/download?path_token=' + encodeURIComponent(pathToken);
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
}

function _clipboardDefaultName(mimeType) {
  const now = new Date();
  const ts = now.getFullYear().toString() +
    String(now.getMonth() + 1).padStart(2, '0') +
    String(now.getDate()).padStart(2, '0') + '_' +
    String(now.getHours()).padStart(2, '0') +
    String(now.getMinutes()).padStart(2, '0') +
    String(now.getSeconds()).padStart(2, '0');
  const ext = mimeType === 'image/png' ? '.png' :
              mimeType === 'image/jpeg' ? '.jpg' :
              mimeType === 'image/gif' ? '.gif' :
              mimeType === 'image/webp' ? '.webp' : '.png';
  return 'clipboard_' + ts + ext;
}

async function _promptAndUploadClipboardImages(blobs) {
  // blobs: array of { blob: Blob, type: string }
  if (!blobs.length) return;

  // Ensure file panel is open so user sees the current folder
  const panel = document.getElementById('filePanel');
  if (!panel.classList.contains('open')) {
    panel.classList.add('open');
    document.getElementById('filesBtn').classList.add('active');
  }
  if (!fpCurrentPathToken) await fetchFiles('');
  if (!fpCurrentPathToken) { showToast('Cannot determine upload path', true); return; }

  // Prompt for folder — default to current file-panel path
  const folder = await modalPrompt(
    'Save to folder (relative to home, or absolute):',
    'Paste Image — Choose Folder',
    fpCurrentPath || '~'
  );
  if (folder === null || folder === undefined) return; // cancelled

  // Resolve folder to a path token via the API
  let targetToken = fpCurrentPathToken;
  const trimmed = folder.trim();
  if (trimmed && trimmed !== fpCurrentPath) {
    try {
      const res = await fetch('/api/files/list?path=' + encodeURIComponent(trimmed));
      if (!res.ok) { showToast('Folder not found: ' + trimmed, true); return; }
      const data = await res.json();
      if (data.error) { showToast(data.error, true); return; }
      targetToken = data.path_token || '';
    } catch (e) {
      showToast('Error resolving folder: ' + e.message, true);
      return;
    }
  }
  if (!targetToken) { showToast('Cannot determine upload path', true); return; }

  for (let i = 0; i < blobs.length; i++) {
    const item = blobs[i];
    const defaultName = _clipboardDefaultName(item.type);
    const chosenName = await modalPrompt(
      'File name' + (blobs.length > 1 ? ' (' + (i + 1) + '/' + blobs.length + ')' : '') + ':',
      'Paste Image — File Name',
      defaultName
    );
    if (chosenName === null || chosenName === undefined) return; // cancelled
    const finalName = chosenName.trim() || defaultName;
    const file = new File([item.blob], finalName, { type: item.type });

    try {
      const body = await file.arrayBuffer();
      const nameB64 = btoa(unescape(encodeURIComponent(file.name))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
      const res = await fetch('/api/files/upload?path_token=' + encodeURIComponent(targetToken), {
        method: 'POST',
        headers: { 'X-Path-Token': targetToken, 'X-File-Name-B64': nameB64 },
        body: body,
      });
      if (!res.ok) {
        const d = await res.json().catch(() => ({}));
        await modalAlert('Upload failed: ' + (d.error || res.status), 'Upload Failed');
      } else {
        showToast('Saved ' + finalName);
      }
    } catch (e) {
      await modalAlert('Upload error: ' + e.message, 'Upload Failed');
    }
  }
  fetchFiles(fpCurrentPathToken);
}

async function pasteImageFromClipboard() {
  try {
    const items = await navigator.clipboard.read();
    const imageBlobs = [];
    for (const item of items) {
      const imageType = item.types.find(t => t.startsWith('image/'));
      if (imageType) {
        const blob = await item.getType(imageType);
        imageBlobs.push({ blob, type: imageType });
      }
    }
    if (!imageBlobs.length) {
      showToast('No image in clipboard', true);
      return;
    }
    await _promptAndUploadClipboardImages(imageBlobs);
  } catch (e) {
    if (e.name === 'NotAllowedError') {
      showToast('Clipboard access denied', true);
    } else {
      showToast('Paste failed: ' + e.message, true);
    }
  }
}

async function handleUpload(files) {
  if (!files || !files.length) return;
  for (const file of files) {
    try {
      const body = await file.arrayBuffer();
      const nameB64 = btoa(unescape(encodeURIComponent(file.name))).replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/, '');
      const res = await fetch('/api/files/upload?path_token=' + encodeURIComponent(fpCurrentPathToken), {
        method: 'POST',
        headers: {
          'X-Path-Token': fpCurrentPathToken,
          'X-File-Name-B64': nameB64,
        },
        body: body,
      });
      if (!res.ok) {
        const d = await res.json().catch(() => ({}));
        await modalAlert('Upload failed: ' + (d.error || res.status), 'Upload Failed');
      }
    } catch (e) {
      await modalAlert('Upload error: ' + e.message, 'Upload Failed');
    }
  }
  fetchFiles(fpCurrentPathToken);
}

async function createFolder() {
  const name = await modalPrompt('New folder name:', 'Create Folder', '');
  if (!name) return;
  try {
    const res = await fetch('/api/files/mkdir', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({path_token: fpCurrentPathToken, name: name}),
    });
    const data = await res.json();
    if (data.error) await modalAlert(data.error, 'Create Folder');
    else fetchFiles(fpCurrentPathToken);
  } catch (e) { await modalAlert('Error: ' + e.message, 'Create Folder'); }
}

async function deleteFile(pathToken, name, type) {
  const ok = await modalConfirm('Delete ' + (type === 'dir' ? 'folder' : 'file') + ' \"' + name + '\"?', 'Delete', true);
  if (!ok) return;
  try {
    const res = await fetch('/api/files/delete', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({path_token: pathToken}),
    });
    const data = await res.json();
    if (data.error) await modalAlert(data.error, 'Delete');
    else fetchFiles(fpCurrentPathToken);
  } catch (e) { await modalAlert('Error: ' + e.message, 'Delete'); }
}

async function renameFile(pathToken, name) {
  const newName = await modalPrompt('Rename \"' + name + '\" to:', 'Rename', name);
  if (!newName || newName === name) return;
  try {
    const res = await fetch('/api/files/rename', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({path_token: pathToken, new_name: newName}),
    });
    const data = await res.json();
    if (data.error) await modalAlert(data.error, 'Rename');
    else fetchFiles(fpCurrentPathToken);
  } catch (e) { await modalAlert('Error: ' + e.message, 'Rename'); }
}

function fileIcon(name) {
  const ext = name.split('.').pop().toLowerCase();
  const map = {
    js:'&#128220;', ts:'&#128220;', py:'&#128013;', rb:'&#128142;', go:'&#128220;',
    rs:'&#128220;', java:'&#128220;', c:'&#128220;', cpp:'&#128220;', h:'&#128220;',
    html:'&#127760;', css:'&#127912;', json:'&#128196;', xml:'&#128196;', yaml:'&#128196;', yml:'&#128196;',
    md:'&#128196;', txt:'&#128196;', log:'&#128196;', csv:'&#128196;',
    png:'&#127912;', jpg:'&#127912;', jpeg:'&#127912;', gif:'&#127912;', svg:'&#127912;', webp:'&#127912;',
    mp3:'&#127925;', wav:'&#127925;', mp4:'&#127910;', avi:'&#127910;', mkv:'&#127910;',
    zip:'&#128230;', tar:'&#128230;', gz:'&#128230;', bz2:'&#128230;', xz:'&#128230;', '7z':'&#128230;',
    pdf:'&#128213;', doc:'&#128213;', docx:'&#128213;', xls:'&#128213;', xlsx:'&#128213;',
    sh:'&#128187;', bash:'&#128187;', zsh:'&#128187;',
  };
  return map[ext] || '&#128196;';
}

function formatDate(ts) {
  if (!ts) return '';
  const d = new Date(ts * 1000);
  const now = new Date();
  const pad = n => String(n).padStart(2, '0');
  const months = ['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'];
  const today = now.toDateString() === d.toDateString();
  if (today) return pad(d.getHours()) + ':' + pad(d.getMinutes());
  if (d.getFullYear() === now.getFullYear()) return months[d.getMonth()] + ' ' + d.getDate();
  return months[d.getMonth()] + ' \\'' + String(d.getFullYear()).slice(2);
}

function sortEntries(entries) {
  const sorted = entries.slice();
  sorted.sort((a, b) => {
    if (a.type === 'dir' && b.type !== 'dir') return -1;
    if (a.type !== 'dir' && b.type === 'dir') return 1;
    let cmp = 0;
    if (fpSortBy === 'name') {
      cmp = a.name.toLowerCase().localeCompare(b.name.toLowerCase());
    } else if (fpSortBy === 'date') {
      cmp = (a.mtime || 0) - (b.mtime || 0);
    } else if (fpSortBy === 'size') {
      cmp = (a.size || 0) - (b.size || 0);
    }
    return fpSortAsc ? cmp : -cmp;
  });
  return sorted;
}

function setSortBy(field) {
  if (fpSortBy === field) {
    fpSortAsc = !fpSortAsc;
  } else {
    fpSortBy = field;
    fpSortAsc = field === 'name';
  }
  localStorage.setItem('ttyd_fp_sort_by', fpSortBy);
  localStorage.setItem('ttyd_fp_sort_asc', fpSortAsc ? '1' : '0');
  renderSortBar();
  renderFileList(fpCurrentEntries);
}

function renderSortBar() {
  const bar = document.getElementById('fpSortBar');
  bar.innerHTML = '';
  [{key:'name',label:'Name'},{key:'date',label:'Date'},{key:'size',label:'Size'}].forEach(f => {
    const btn = document.createElement('button');
    btn.className = 'fp-sort-btn' + (fpSortBy === f.key ? ' active' : '');
    btn.textContent = f.label + (fpSortBy === f.key ? (fpSortAsc ? ' \u25B2' : ' \u25BC') : '');
    btn.onclick = () => setSortBy(f.key);
    bar.appendChild(btn);
  });
}

function formatSize(bytes) {
  if (bytes === 0) return '0 B';
  const k = 1024;
  const sizes = ['B', 'KB', 'MB', 'GB'];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + ' ' + sizes[i];
}

// --- Quick Commands ---
let qcCommands = [];
let qcFilterTag = '';
let qcEditId = '';

function toggleQuickCommands() {
  const overlay = document.getElementById('qcOverlay');
  const isOpen = overlay.classList.contains('open');
  if (isOpen) {
    closeQuickCommands();
  } else {
    openQuickCommands();
  }
}

function openQuickCommands() {
  document.getElementById('qcOverlay').classList.add('open');
  qcEditId = '';
  qcHideForm();
  qcLoadCommands();
}

function closeQuickCommands() {
  document.getElementById('qcOverlay').classList.remove('open');
  // Delay focus to ensure the overlay is fully hidden first
  setTimeout(focusActiveTerminal, 50);
}

function focusActiveTerminal() {
  try {
    var frame = document.getElementById('frame-' + activeTabId);
    if (!frame) return;
    frame.focus();
    // Also try to focus the xterm helper textarea inside the iframe
    try {
      var doc = frame.contentDocument;
      if (doc) {
        var ta = doc.querySelector('.xterm-helper-textarea');
        if (ta) { ta.focus(); return; }
      }
    } catch(ce) {}
    // Try via contentWindow
    try {
      if (frame.contentWindow) {
        frame.contentWindow.focus();
      }
    } catch(cw) {}
  } catch(e) {}
}

async function qcLoadCommands() {
  const list = document.getElementById('qcList');
  list.innerHTML = '<div class="qc-empty">Loading...</div>';
  try {
    const res = await fetch('/api/quick-commands');
    if (!res.ok) throw new Error('HTTP ' + res.status);
    const data = await res.json();
    if (data.error) { list.innerHTML = '<div class="qc-empty" style="color:#e94560;">' + escHtml(data.error) + '</div>'; return; }
    qcCommands = data.commands || [];
    qcRenderTags();
    qcApplyFilter();
  } catch (e) {
    list.innerHTML = '<div class="qc-empty" style="color:#e94560;">Error: ' + escHtml(e.message) + '</div>';
  }
}

function qcGetAllTags() {
  const tags = new Set();
  qcCommands.forEach(c => {
    (c.tags || '').split(',').forEach(t => {
      t = t.trim();
      if (t) tags.add(t);
    });
  });
  return Array.from(tags).sort();
}

function qcRenderTags() {
  const bar = document.getElementById('qcTagsBar');
  const allTags = qcGetAllTags();
  bar.innerHTML = '';
  if (allTags.length === 0) return;
  const allChip = document.createElement('span');
  allChip.className = 'qc-tag-chip' + (qcFilterTag === '' ? ' active' : '');
  allChip.textContent = 'All';
  allChip.onclick = () => { qcFilterTag = ''; qcRenderTags(); qcApplyFilter(); };
  bar.appendChild(allChip);
  allTags.forEach(tag => {
    const chip = document.createElement('span');
    chip.className = 'qc-tag-chip' + (qcFilterTag === tag ? ' active' : '');
    chip.textContent = tag;
    chip.onclick = () => { qcFilterTag = (qcFilterTag === tag ? '' : tag); qcRenderTags(); qcApplyFilter(); };
    bar.appendChild(chip);
  });
}

function qcApplyFilter() {
  const query = (document.getElementById('qcSearch').value || '').toLowerCase().trim();
  const filtered = qcCommands.filter(c => {
    if (qcFilterTag) {
      const tags = (c.tags || '').split(',').map(t => t.trim().toLowerCase());
      if (!tags.includes(qcFilterTag.toLowerCase())) return false;
    }
    if (query) {
      const name = (c.name || '').toLowerCase();
      const cmd = (c.command || '').toLowerCase();
      const tags = (c.tags || '').toLowerCase();
      if (!name.includes(query) && !cmd.includes(query) && !tags.includes(query)) return false;
    }
    return true;
  });
  qcRenderList(filtered);
}

function qcRenderList(commands) {
  const list = document.getElementById('qcList');
  list.innerHTML = '';
  if (commands.length === 0) {
    list.innerHTML = '<div class="qc-empty">No commands found. Click "+ Add" to create one.</div>';
    return;
  }
  commands.forEach(c => {
    const item = document.createElement('div');
    item.className = 'qc-item';
    item.onclick = () => qcSendCommand(c.command);

    const body = document.createElement('div');
    body.className = 'qc-item-body';

    const name = document.createElement('div');
    name.className = 'qc-item-name';
    name.textContent = c.name;
    body.appendChild(name);

    const cmd = document.createElement('div');
    cmd.className = 'qc-item-cmd';
    cmd.textContent = c.command;
    body.appendChild(cmd);

    if (c.tags) {
      const tagsDiv = document.createElement('div');
      tagsDiv.className = 'qc-item-tags';
      c.tags.split(',').forEach(t => {
        t = t.trim();
        if (!t) return;
        const tag = document.createElement('span');
        tag.className = 'qc-item-tag';
        tag.textContent = t;
        tagsDiv.appendChild(tag);
      });
      body.appendChild(tagsDiv);
    }
    item.appendChild(body);

    const actions = document.createElement('div');
    actions.className = 'qc-item-actions';

    const editBtn = document.createElement('button');
    editBtn.className = 'fp-act';
    editBtn.innerHTML = '&#9998;';
    editBtn.title = 'Edit';
    editBtn.onclick = (ev) => { ev.stopPropagation(); qcEditCommand(c); };
    actions.appendChild(editBtn);

    const delBtn = document.createElement('button');
    delBtn.className = 'fp-act';
    delBtn.innerHTML = '&#128465;';
    delBtn.title = 'Delete';
    delBtn.style.color = '#e94560';
    delBtn.onclick = (ev) => { ev.stopPropagation(); qcDeleteCommand(c.id, c.name); };
    actions.appendChild(delBtn);

    item.appendChild(actions);
    list.appendChild(item);
  });
}

function qcSendCommand(cmd) {
  if (!cmd) return;
  const frame = getActiveFrame();
  if (!frame || !frame.contentWindow) {
    showToast('No active terminal', true);
    return;
  }
  try {
    const w = frame.contentWindow;
    const text = cmd + '\\r';

    // 1) Try term-hook exposed objects directly (works regardless of xterm version)
    const termObj = w.term || w.terminal || w.xterm;
    if (termObj) {
      // xterm.js v4: paste()
      if (typeof termObj.paste === 'function') {
        termObj.paste(text);
        closeQuickCommands();
        showToast('Command sent', false);
        return;
      }
      // xterm.js v5+: input() triggers onData which sends via WebSocket
      if (typeof termObj.input === 'function') {
        termObj.input(text);
        closeQuickCommands();
        showToast('Command sent', false);
        return;
      }
      // Try internal core data event (xterm.js v5 internals)
      try {
        var core = termObj._core || (termObj._addonManager && termObj._addonManager._terminal && termObj._addonManager._terminal._core);
        if (core && core.coreService && typeof core.coreService.triggerDataEvent === 'function') {
          core.coreService.triggerDataEvent(text);
          closeQuickCommands();
          showToast('Command sent', false);
          return;
        }
      } catch(ei) {}
    }

    // 2) Broader search: findTerminalObject (strict check)
    const term2 = findTerminalObject(w);
    if (term2 && typeof term2.paste === 'function') {
      term2.paste(text);
      closeQuickCommands();
      showToast('Command sent', false);
      return;
    }

    // 3) Try writing to WebSocket directly (ttyd protocol: type 0 = input)
    var ws = null;
    try {
      // Common ttyd WebSocket locations
      var candidates = [w.ws, w.socket, w.webSocket];
      // Also check nested objects
      var keys = Object.getOwnPropertyNames(w);
      for (var ki = 0; ki < keys.length && !ws; ki++) {
        try {
          var v = w[keys[ki]];
          if (v instanceof WebSocket && v.readyState === 1) { ws = v; break; }
          if (v && typeof v === 'object') {
            if (v.ws instanceof WebSocket && v.ws.readyState === 1) { ws = v.ws; break; }
            if (v.socket instanceof WebSocket && v.socket.readyState === 1) { ws = v.socket; break; }
          }
        } catch(ek) {}
      }
      for (var ci = 0; ci < candidates.length && !ws; ci++) {
        if (candidates[ci] instanceof WebSocket && candidates[ci].readyState === 1) { ws = candidates[ci]; break; }
      }
    } catch(ew) {}
    if (ws) {
      var enc = new TextEncoder();
      var d = enc.encode(text);
      var msg = new Uint8Array(d.length + 1);
      msg[0] = 0;
      msg.set(d, 1);
      ws.send(msg);
      closeQuickCommands();
      showToast('Command sent', false);
      return;
    }

    // 4) Last resort: type into the xterm helper textarea character by character
    try {
      var doc = frame.contentDocument;
      var ta = doc && doc.querySelector('.xterm-helper-textarea');
      if (ta) {
        ta.focus();
        for (var i = 0; i < text.length; i++) {
          var ch = text[i];
          var kc = ch.charCodeAt(0);
          var key = ch === '\\r' ? 'Enter' : ch;
          var code = ch === '\\r' ? 13 : kc;
          ta.dispatchEvent(new KeyboardEvent('keydown', { key: key, keyCode: code, which: code, bubbles: true, cancelable: true }));
          if (ch !== '\\r') {
            ta.dispatchEvent(new InputEvent('input', { data: ch, inputType: 'insertText', bubbles: true }));
          }
          ta.dispatchEvent(new KeyboardEvent('keyup', { key: key, keyCode: code, which: code, bubbles: true }));
        }
        closeQuickCommands();
        showToast('Command sent', false);
        return;
      }
    } catch(et) {}

    showToast('Terminal not accessible - try clicking the terminal first', true);
  } catch(e) {
    showToast('Failed to send: ' + e.message, true);
  }
}

function qcShowForm(editCmd) {
  const form = document.getElementById('qcForm');
  form.style.display = 'block';
  document.getElementById('qcFormName').value = editCmd ? editCmd.name : '';
  document.getElementById('qcFormCmd').value = editCmd ? editCmd.command : '';
  document.getElementById('qcFormTags').value = editCmd ? editCmd.tags : '';
  qcEditId = editCmd ? editCmd.id : '';
  document.getElementById('qcFormSave').textContent = editCmd ? 'Update' : 'Save';
  document.getElementById('qcAddBtn').style.display = 'none';
  setTimeout(() => document.getElementById('qcFormName').focus(), 0);
}

function qcHideForm() {
  document.getElementById('qcForm').style.display = 'none';
  document.getElementById('qcAddBtn').style.display = '';
  qcEditId = '';
}

async function qcSaveForm() {
  const name = document.getElementById('qcFormName').value.trim();
  const command = document.getElementById('qcFormCmd').value.trim();
  const tags = document.getElementById('qcFormTags').value.trim();
  if (!name || !command) {
    showToast('Name and command are required', true);
    return;
  }
  try {
    const body = qcEditId
      ? { action: 'update', id: qcEditId, name, command, tags }
      : { action: 'add', name, command, tags };
    const jsonBody = JSON.stringify(body);
    const res = await fetch('/api/quick-commands', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: jsonBody,
    });
    const text = await res.text();
    let data;
    try { data = JSON.parse(text); } catch(pe) {
      showToast('Server error (status ' + res.status + '): ' + text.slice(0, 120), true);
      return;
    }
    if (data.error) { showToast(data.error, true); return; }
    const wasEdit = !!qcEditId;
    qcHideForm();
    await qcLoadCommands();
    showToast(wasEdit ? 'Command updated' : 'Command added', false);
  } catch (e) {
    showToast('Error: ' + e.message, true);
  }
}

function qcEditCommand(cmd) {
  qcShowForm(cmd);
}

async function qcDeleteCommand(id, name) {
  const ok = await modalConfirm('Delete command "' + name + '"?', 'Delete Command', true);
  if (!ok) return;
  try {
    const res = await fetch('/api/quick-commands', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action: 'delete', id: id }),
    });
    const data = await res.json();
    if (data.error) { showToast(data.error, true); return; }
    await qcLoadCommands();
    showToast('Command deleted', false);
  } catch (e) {
    showToast('Error: ' + e.message, true);
  }
}

async function qcSync() {
  const button = document.getElementById('qcSyncBtn');
  if (!button || button.disabled) return;
  const oldText = button.innerHTML;
  button.disabled = true;
  button.textContent = 'Syncing...';
  try {
    const res = await fetch('/api/quick-commands/sync', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mode: 'merge' }),
    });
    const text = await res.text();
    let data;
    try {
      data = JSON.parse(text);
    } catch (parseError) {
      throw new Error('Server returned an invalid response (HTTP ' + res.status + ')');
    }
    if (!res.ok || data.error) {
      throw new Error(data.error || ('HTTP ' + res.status));
    }
    await qcLoadCommands();
    const parts = [];
    if (data.added_local) parts.push(data.added_local + ' downloaded');
    if (data.added_remote) parts.push(data.added_remote + ' uploaded');
    if (data.updated) parts.push(data.updated + ' updated');
    if (data.deduplicated) parts.push(data.deduplicated + ' deduplicated');
    showToast(
      parts.length
        ? 'Commands synced: ' + parts.join(', ')
        : 'Commands already in sync',
      false
    );
  } catch (error) {
    showToast('Sync failed: ' + error.message, true);
  } finally {
    button.disabled = false;
    button.innerHTML = oldText;
  }
}

function qcExport() {
  const a = document.createElement('a');
  a.href = '/api/quick-commands/export';
  a.download = 'ttyd_quick_command.json';
  document.body.appendChild(a);
  a.click();
  a.remove();
  showToast('Exporting commands...', false);
}

async function qcImport(files) {
  if (!files || !files.length) return;
  const file = files[0];
  try {
    const text = await file.text();
    const parsed = JSON.parse(text);
    if (!Array.isArray(parsed)) {
      showToast('Invalid file: expected a JSON array', true);
      return;
    }
    const res = await fetch('/api/quick-commands/import', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: text,
    });
    const data = await res.json();
    if (data.error) { showToast(data.error, true); return; }
    await qcLoadCommands();
    var parts = [];
    if (data.added) parts.push(data.added + ' added');
    if (data.updated) parts.push(data.updated + ' updated');
    showToast(parts.length ? 'Commands: ' + parts.join(', ') : 'No new commands to import', false);
  } catch (e) {
    showToast('Import error: ' + e.message, true);
  }
}

// Close quick commands on overlay click
document.getElementById('qcOverlay').addEventListener('click', function(e) {
  if (e.target === this) closeQuickCommands();
});

// Close quick commands on Escape (handled in existing keydown listener)

// Drag and drop for file panel
(function() {
  const panel = document.getElementById('filePanel');
  let dragCounter = 0;
  panel.addEventListener('dragenter', (e) => {
    e.preventDefault();
    dragCounter++;
    panel.classList.add('dragover');
  });
  panel.addEventListener('dragleave', (e) => {
    dragCounter--;
    if (dragCounter <= 0) { dragCounter = 0; panel.classList.remove('dragover'); }
  });
  panel.addEventListener('dragover', (e) => { e.preventDefault(); });
  panel.addEventListener('drop', (e) => {
    e.preventDefault();
    dragCounter = 0;
    panel.classList.remove('dragover');
    if (e.dataTransfer.files.length) handleUpload(e.dataTransfer.files);
  });
})();

init();
</script>
</body>
</html>"""


# --- Per-user ttyd instance management ---
# STATE_LOCK guards user_instances, user_vnc_instances, and next_port — the
# server runs as ThreadingHTTPServer so any handler may touch these from any
# thread. Held across the spawn calls because port allocation + dict insert
# need to be atomic relative to other logins. RLock so allocate_port() can
# be called while spawn_user_ttyd already holds it.
STATE_LOCK = threading.RLock()
user_instances = {}  # {username: {"port": int, "proc": Popen}}
user_vnc_instances = {}  # {username: {"vnc_port": int, "ws_port": int, "vnc_proc": Popen, "ws_proc": Popen}}
WEBSOCKIFY_BIN = os.environ.get("WEBSOCKIFY_BIN") or shutil.which("websockify") or "/home/mli/miniconda3/bin/websockify"
next_port = int(os.environ.get("TTYD_START_PORT", "7700"))


def port_is_free(port):
    """Return True if nothing is listening on 127.0.0.1:port.

    The connect() probe is the load-bearing part. bind() alone is not a
    reliable liveness test on every platform we run on: under WSL 1 the
    Winsock-backed stack lets bind() succeed with SO_REUSEADDR even while
    another socket is actively listening on the same address, so this reported
    every port as free. /app reads that as "the user's ttyd died" and bounces
    them to /login, which turned correct credentials into an endless login
    loop, and allocate_port() would hand out ports already in use.

    The bind() fallback below intentionally keeps SO_REUSEADDR so behaviour is
    unchanged on hosts where bind() already worked: whenever a socket is truly
    listening, connect() succeeds and we return False before reaching it, and
    that is exactly the case bind() was already catching there. Ports idling in
    TIME_WAIT still count as free, as before.
    """
    port = int(port)

    # Authoritative: something is accepting connections here.
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.settimeout(0.5)
        s.connect(("127.0.0.1", port))
        return False
    except OSError:
        pass
    finally:
        try:
            s.close()
        except Exception:
            pass

    # Nothing is listening; fall back to the original bind() probe to also
    # catch sockets that are bound but not listening.
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", port))
        return True
    except OSError:
        return False
    finally:
        try:
            s.close()
        except Exception:
            pass


def allocate_port():
    global next_port
    with STATE_LOCK:
        for _ in range(2000):
            p = next_port
            next_port += 1
            if port_is_free(p):
                return p
    raise RuntimeError("unable to allocate free port")

def wait_for_ttyd_ready(port, timeout=4.0):
    """Return True if something is listening/responding on 127.0.0.1:port."""
    deadline = time.time() + float(timeout)
    while time.time() < deadline:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.settimeout(0.5)
            s.connect(("127.0.0.1", int(port)))
            return True
        except OSError:
            time.sleep(0.1)
        finally:
            try:
                s.close()
            except Exception:
                pass
    return False

def spawn_user_ttyd(username, password):
    """Spawn a ttyd instance for the user via SSH. Returns the port."""
    global next_port
    with STATE_LOCK:
        # Reuse existing instance if still alive
        if username in user_instances:
            info = user_instances[username]
            if info["proc"].poll() is None:
                info["password"] = password  # refresh password
                return info["port"]
            # Dead, clean up
            del user_instances[username]

        port = allocate_port()

        # Bind ttyd to localhost only, so the per-user port isn't reachable directly from the LAN/Internet.
        # Use tmux so terminal sessions persist across page refreshes and re-logins.
        # Each tab gets a grouped session pointing at a deterministic tmux window slot.
        # Grouped sessions have destroy-unattached so they auto-clean on disconnect,
        # while the base "main" session (and its windows) persist to keep processes alive.
        # On reconnect, tabs reattach to existing windows instead of creating new ones.
        # Session name is configurable (TMUX_SESSION) so co-located webterminals
        # don't share/clobber each other's windows. Set it once as shell var $S.
        tmux_cmd = (
            f'S={shlex.quote(TMUX_SESSION)};'
            # Exported before the server can start so a brand-new tmux server
            # (and its first window) inherits it; set-environment below covers
            # a server that is already running. Only new windows pick it up.
            f' export PS0={shlex.quote(TAB_CMD_HOOK)};'
            r' RAW="$1"; case "$RAW" in *:*) SLOT="${RAW%%:*}"; ACTIVE="${RAW#*:}" ;; *) SLOT="$RAW"; ACTIVE="" ;; esac;'
            r' case "$SLOT" in (""|*[!0-9]*) SLOT=0 ;; esac;'
            # The base session must stay detached. Otherwise its first client
            # follows every new window selected in the base, mirroring later tabs.
            # Place the initial window at the requested slot in the same command
            # queue (a restore can start anywhere). Another tab may win creation.
            r' if ! tmux has-session -t "=$S" 2>/dev/null; then'
            r' tmux new-session -d -s "$S" \; if-shell -F "#{!=:#{window_index},$SLOT}" "move-window -t :$SLOT" 2>/dev/null'
            r' || tmux has-session -t "=$S" || exit 1; fi;'
            r' tmux set-environment -g PS0 "$PS0" 2>/dev/null;'
            r' tmux set -g mouse on 2>/dev/null; tmux set -g history-limit 10000 2>/dev/null; tmux set -s set-clipboard on 2>/dev/null; tmux set -g set-clipboard on 2>/dev/null; tmux setw -g aggressive-resize on 2>/dev/null;'
            # A detached new-window leaves legacy clients on the base untouched.
            # If another client wins the slot, look up its exact window ID again.
            r' slot_id() { tmux list-windows -t "=$S" -F "#{window_index} #{window_id}" | sed -n "s/^$SLOT //p"; };'
            r' W=$(slot_id); if [ -z "$W" ]; then'
            r' W=$(tmux new-window -d -t "=$S:$SLOT" -P -F "#{window_id}" 2>/dev/null) || W=$(slot_id); fi;'
            r' [ -n "$W" ] || { echo "Cannot open tmux slot $SLOT" >&2; exit 1; };'
            # NOTE: ACTIVE (a single client's tab list) is intentionally NOT used to kill
            # windows. A second device (phone/laptop) has its own tab layout, so trusting
            # one client's list would destroy another device's running windows. Windows
            # are closed explicitly via /api/exec `tmux kill-window` only when the user
            # closes a tab (see killTabWindow in the SPA).
            r' exec tmux new-session -t "$S" \; set-option destroy-unattached on \; select-window -t ":$W"'
        )
        ttyd_cmd = f"{shlex.quote(TTYD_BIN)} -W -a -i 127.0.0.1 -p {port} bash -lc {shlex.quote(tmux_cmd)} ttyd-tab"
        proc = subprocess.Popen(
            [SSHPASS_BIN, "-p", password, SSH_BIN,
             "-o", "StrictHostKeyChecking=no",
             "-o", "UserKnownHostsFile=/dev/null",
             "-o", "LogLevel=ERROR",
             "-o", "ConnectTimeout=5",
             "-o", "PreferredAuthentications=password",
             "-o", "PubkeyAuthentication=no",
             "-o", "PasswordAuthentication=yes",
             "-o", "ServerAliveInterval=30",
             f"{username}@127.0.0.1",
             ttyd_cmd],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        user_instances[username] = {"port": port, "proc": proc, "password": password}
        if not wait_for_ttyd_ready(port, timeout=4.0):
            try:
                proc.terminate()
            except Exception:
                pass
            try:
                user_instances.pop(username, None)
            except Exception:
                pass
            raise RuntimeError("ttyd failed to start")
        return port


def get_user_port(username):
    """Get the ttyd port for a user, or None if not running."""
    with STATE_LOCK:
        info = user_instances.get(username)
        if info is None:
            return None
        if info["proc"].poll() is None:
            return info["port"]
        user_instances.pop(username, None)
        return None


def spawn_user_vnc(username, password):
    """Spawn a per-user VNC desktop (Xtigervnc + xfce4 + websockify). Returns ws_port."""
    with STATE_LOCK:
        # Reuse existing instance if still alive
        if username in user_vnc_instances:
            info = user_vnc_instances[username]
            if info["ws_proc"].poll() is None:
                return info["ws_port"]
            _cleanup_vnc(username)

        vnc_port = allocate_port()
        ws_port = allocate_port()

        # Pick a display number from the VNC port to avoid collisions
        display_num = vnc_port - 5900
        if display_num < 1:
            display_num = vnc_port % 1000 + 100

        # Spawn Xtigervnc + xfce4-session via SSH as the user
        vnc_cmd = (
            f"Xtigervnc :{display_num} -rfbport {vnc_port} -localhost=1"
            f" -SecurityTypes None -geometry 1920x1080 -depth 24 &"
            f" sleep 1; DISPLAY=:{display_num} xfce4-session"
        )
        vnc_proc = subprocess.Popen(
            [SSHPASS_BIN, "-p", password, SSH_BIN,
             "-o", "StrictHostKeyChecking=no",
             "-o", "UserKnownHostsFile=/dev/null",
             "-o", "LogLevel=ERROR",
             "-o", "ConnectTimeout=5",
             "-o", "PreferredAuthentications=password",
             "-o", "PubkeyAuthentication=no",
             "-o", "PasswordAuthentication=yes",
             "-o", "ServerAliveInterval=30",
             f"{username}@127.0.0.1",
             "bash", "-lc", shlex.quote(vnc_cmd)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )

        # Wait for VNC server to be ready
        if not wait_for_ttyd_ready(vnc_port, timeout=6.0):
            try:
                vnc_proc.terminate()
            except Exception:
                pass
            raise RuntimeError("VNC server failed to start")

        # Spawn websockify to bridge WebSocket → VNC
        ws_proc = subprocess.Popen(
            [WEBSOCKIFY_BIN, "--heartbeat=30",
             f"127.0.0.1:{ws_port}", f"localhost:{vnc_port}"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )

        if not wait_for_ttyd_ready(ws_port, timeout=4.0):
            try:
                ws_proc.terminate()
                vnc_proc.terminate()
            except Exception:
                pass
            raise RuntimeError("websockify failed to start")

        user_vnc_instances[username] = {
            "vnc_port": vnc_port,
            "ws_port": ws_port,
            "vnc_proc": vnc_proc,
            "ws_proc": ws_proc,
            "display": display_num,
            "password": password,
        }
        print(f"[VNC] desktop started for {username}: display=:{display_num} vnc_port={vnc_port} ws_port={ws_port}")
        return ws_port


def _cleanup_vnc(username):
    """Clean up VNC instance for a user."""
    info = user_vnc_instances.pop(username, None)
    if not info:
        return
    for key in ("ws_proc", "vnc_proc"):
        proc = info.get(key)
        if proc:
            try:
                proc.terminate()
            except Exception:
                pass


def get_user_vnc_port(username):
    """Get the websockify port for a user's VNC session, or None."""
    if username in user_vnc_instances:
        info = user_vnc_instances[username]
        if info["ws_proc"].poll() is None:
            return info["ws_port"]
        _cleanup_vnc(username)
    return None


def make_token(username, port):
    ts = str(int(time.time()))
    msg = f"{username}:{int(port)}:{ts}"
    sig = hmac.new(SECRET_KEY.encode(), msg.encode(), hashlib.sha256).hexdigest()
    return f"{username}:{int(port)}:{ts}:{sig}"


def verify_token(token):
    """Verify token and return (username, port) if valid, else (None, None)."""
    try:
        parts = token.split(":")
        if len(parts) == 4:
            username, port_s, ts, sig = parts
            msg = f"{username}:{int(port_s)}:{ts}"
        elif len(parts) == 3:
            # Legacy tokens (pre port-binding): treat as invalid for /ut authorization.
            username, ts, sig = parts
            port_s = ""
            msg = f"{username}:{ts}"
        else:
            return None, None

        expected = hmac.new(SECRET_KEY.encode(), msg.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return None, None
        if time.time() - int(ts) > SESSION_MAX_AGE:
            return None, None
        port = int(port_s) if port_s else None
        return username, port
    except Exception:
        return None, None


def get_cookie_token(headers):
    cookie = headers.get("Cookie", "")
    for part in cookie.split(";"):
        part = part.strip()
        if part.startswith(f"{COOKIE_NAME}="):
            return part.split("=", 1)[1]
    return ""


# --- API Token helpers ---

API_TOKENS_DIR = os.path.join(BASE_DIR, ".api_tokens")


def _ensure_tokens_dir():
    os.makedirs(API_TOKENS_DIR, mode=0o700, exist_ok=True)


def _tokens_file(username):
    safe = "".join(c for c in username if c.isalnum() or c in "-_.")
    return os.path.join(API_TOKENS_DIR, f"{safe}.json")


def _load_api_tokens(username):
    try:
        with open(_tokens_file(username), "r", encoding="utf-8") as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError, ValueError):
        return []


def _save_api_tokens(username, tokens):
    _ensure_tokens_dir()
    path = _tokens_file(username)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(tokens, f, indent=2)
    os.replace(tmp, path)


def _make_api_token(username):
    """Generate a new raw token string (username:rand:hmac). Not stored server-side."""
    rand = secrets.token_hex(32)
    msg = f"{username}:{rand}"
    sig = hmac.new(SECRET_KEY.encode(), msg.encode(), hashlib.sha256).hexdigest()
    return f"{username}:{rand}:{sig}"


def _verify_api_token(token_str):
    """Verify HMAC signature and confirm token exists. Returns username or None."""
    try:
        parts = token_str.split(":", 2)
        if len(parts) != 3:
            return None
        username, rand, sig = parts
        msg = f"{username}:{rand}"
        expected = hmac.new(SECRET_KEY.encode(), msg.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return None
        token_hash = hashlib.sha256(token_str.encode()).hexdigest()
        tokens = _load_api_tokens(username)
        for t in tokens:
            if t.get("hash") == token_hash:
                t["last_used"] = int(time.time())
                _save_api_tokens(username, tokens)
                return username
        return None
    except Exception:
        return None


def make_path_token(username, path):
    """Return opaque signed token for an absolute path."""
    raw_path = os.path.abspath(path)
    path_b64 = base64.urlsafe_b64encode(raw_path.encode()).decode().rstrip("=")
    sig = hmac.new(
        SECRET_KEY.encode(),
        f"{username}:{raw_path}".encode(),
        hashlib.sha256,
    ).hexdigest()
    return f"{path_b64}.{sig}"


def parse_path_token(username, token):
    """Decode/verify a path token; return abs path or None."""
    try:
        path_b64, sig = token.rsplit(".", 1)
        pad = "=" * ((4 - len(path_b64) % 4) % 4)
        raw_path = base64.urlsafe_b64decode((path_b64 + pad).encode()).decode()
        raw_path = os.path.abspath(raw_path)
        expected = hmac.new(
            SECRET_KEY.encode(),
            f"{username}:{raw_path}".encode(),
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return None
        return raw_path
    except Exception:
        return None


def breadcrumb_tokens(username, abs_path):
    """Return breadcrumb list with opaque tokens for navigation."""
    parts = abs_path.strip("/").split("/") if abs_path != "/" else []
    crumbs = [{"name": "/", "token": make_path_token(username, "/")}]
    built = ""
    for p in parts:
        built += "/" + p
        crumbs.append({"name": p, "token": make_path_token(username, built)})
    return crumbs


def run_as_user(username, python_script, timeout=10):
    """Run a Python script as the given user. Returns (returncode, stdout_bytes, stderr_bytes).

    Prefers SSH with the login password (full login environment). When the
    password is unavailable — user_instances is in-memory, so a service restart
    empties it while the session cookie stays valid — fall back to `sudo -u`,
    exactly like /api/exec does. As root that needs no password; as a non-root
    service user it works when passwordless sudo is configured for the target
    (e.g. mli NOPASSWD:ALL). -n guarantees a missing password never blocks the
    request waiting on a prompt. Without the fallback, file browsing, uploads
    and remote tabs failed with "no session" after every deploy until the user
    logged out and back in.
    """
    info = user_instances.get(username)
    password = info.get("password") if info else None
    if not password:
        try:
            result = subprocess.run(
                ["sudo", "-n", "-u", username, "python3", "-"],
                input=python_script.encode(),
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout
            )
            return (result.returncode, result.stdout, result.stderr)
        except subprocess.TimeoutExpired:
            return (1, b"", b"timeout")
        except Exception as e:
            return (1, b"", str(e).encode())
    try:
        result = subprocess.run(
            [SSHPASS_BIN, "-p", password, SSH_BIN,
             "-o", "StrictHostKeyChecking=no",
             "-o", "UserKnownHostsFile=/dev/null",
             "-o", "LogLevel=ERROR",
             "-o", "PubkeyAuthentication=no",
             "-o", "ConnectTimeout=5",
             f"{username}@127.0.0.1", "python3", "-"],
            input=python_script.encode(),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout
        )
        return (result.returncode, result.stdout, result.stderr)
    except subprocess.TimeoutExpired:
        return (1, b"", b"timeout")
    except Exception as e:
        return (1, b"", str(e).encode())


def build_remote_window_script(server, slot, name=None):
    """Build a fixed tmux operation for one already-validated catalog entry."""
    ssh_args = [
        SSH_BIN,
        "-o", "ServerAliveInterval=30",
        "-o", "ServerAliveCountMax=3",
    ]
    if server["ssh_mode"] == "tunnel":
        proxy = f"{shlex.quote(CLOUDFLARED_BIN)} access ssh --hostname %h"
        ssh_args.extend(["-o", f"ProxyCommand={proxy}"])
    ssh_args.append(server["ssh_hostname"])
    config = {
        "slot": int(slot),
        # The webterminal's tmux session. Hardcoding "main" here broke remote
        # tabs on any deployment with a non-default TMUX_SESSION (e.g. a NAS
        # host isolated from a co-located webterminal as "main-host"): the ssh
        # window landed in the OTHER deployment's session while the tab's
        # iframe attached to an empty slot in ours.
        "session": TMUX_SESSION,
        "server_id": server["id"],
        "name": (name or server["name"]).strip(),
        "ssh_mode": server["ssh_mode"],
        "ssh_args": ssh_args,
    }
    config_json = json.dumps(config)
    return f"""\
import json
import shlex
import subprocess
import sys

cfg = json.loads({config_json!r})
slot = cfg["slot"]
sess = cfg["session"]
target = sess + ":" + str(slot)

def run(args, **kwargs):
    return subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **kwargs)

has_main = run(["tmux", "has-session", "-t", sess]).returncode == 0
if has_main:
    exists = run(["tmux", "list-windows", "-t", sess, "-F", "#{{window_index}}"])
    live_slots = exists.stdout.decode(errors="replace").splitlines()
    if str(slot) in live_slots:
        marker = run([
            "tmux", "show-window-options", "-v", "-t", target,
            "@webterminal_server_id",
        ])
        current = marker.stdout.decode(errors="replace").strip()
        if current == cfg["server_id"]:
            shown = run(["tmux", "display-message", "-p", "-t", target, "#{{window_name}}"])
            window_name = shown.stdout.decode(errors="replace").strip() or cfg["name"]
            print(json.dumps({{"ok": True, "existing": True, "slot": slot, "name": window_name}}))
            raise SystemExit(0)
        print("tmux slot is already used by another tab", file=sys.stderr)
        raise SystemExit(17)

session_shell = (
    '"$@"; rc=$?; printf "\\n[Remote SSH exited with status %s]\\n" "$rc"; '
    'printf "Press Enter to close this session..."; read -r _; exit "$rc"'
)
wrapped = ["bash", "-lc", session_shell, "remote-tab"] + cfg["ssh_args"]
window_command = shlex.join(wrapped)

if has_main:
    created = run([
        "tmux", "new-window", "-d", "-t", target,
        "-n", cfg["name"], window_command,
    ])
else:
    created = run([
        "tmux", "new-session", "-d", "-s", sess,
        "-n", cfg["name"], window_command,
    ])
    if created.returncode == 0 and slot != 0:
        created = run(["tmux", "move-window", "-s", sess + ":0", "-t", target])

if created.returncode != 0:
    sys.stderr.buffer.write(created.stderr)
    raise SystemExit(created.returncode or 1)

for option, value in (
    ("@webterminal_server_id", cfg["server_id"]),
    ("@webterminal_ssh_mode", cfg["ssh_mode"]),
):
    result = run(["tmux", "set-window-option", "-t", target, option, value])
    if result.returncode != 0:
        sys.stderr.buffer.write(result.stderr)
        raise SystemExit(result.returncode or 1)
run(["tmux", "set-window-option", "-t", target, "automatic-rename", "off"])
run(["tmux", "rename-window", "-t", target, cfg["name"]])
print(json.dumps({{"ok": True, "existing": False, "slot": slot, "name": cfg["name"]}}))
"""


def create_remote_window(username, server, slot, name=None):
    return run_as_user(username, build_remote_window_script(server, slot, name=name), timeout=15)


# --- Minimal WebSocket helpers (RFC 6455, server-side only) -----------------
# We implement the small subset needed for /api/shell so the project keeps
# its "stdlib only, no pip deps" rule. Frame size cap prevents a malicious
# client from making us allocate gigabytes for a single frame.
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
WS_MAX_FRAME = 16 * 1024 * 1024  # 16 MiB

def _ws_recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        try:
            chunk = sock.recv(n - len(buf))
        except OSError:
            return None
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)

def _ws_recv_frame(sock):
    """Read one WebSocket frame. Returns (fin, opcode, payload) or None on close/error."""
    hdr = _ws_recv_exact(sock, 2)
    if not hdr:
        return None
    fin = (hdr[0] >> 7) & 1
    opcode = hdr[0] & 0x0F
    masked = (hdr[1] >> 7) & 1
    plen = hdr[1] & 0x7F
    if plen == 126:
        ext = _ws_recv_exact(sock, 2)
        if ext is None:
            return None
        plen = struct.unpack(">H", ext)[0]
    elif plen == 127:
        ext = _ws_recv_exact(sock, 8)
        if ext is None:
            return None
        plen = struct.unpack(">Q", ext)[0]
    if plen > WS_MAX_FRAME:
        return None
    mask = _ws_recv_exact(sock, 4) if masked else None
    if masked and mask is None:
        return None
    payload = _ws_recv_exact(sock, plen) if plen else b""
    if payload is None:
        return None
    if mask:
        payload = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))
    return (fin, opcode, payload)

def _ws_send_frame(sock, opcode, payload, lock=None):
    """Send one unfragmented, unmasked WebSocket frame. Server frames must not be masked."""
    n = len(payload)
    hdr = bytearray([0x80 | (opcode & 0x0F)])
    if n < 126:
        hdr.append(n)
    elif n < 65536:
        hdr.append(126)
        hdr += struct.pack(">H", n)
    else:
        hdr.append(127)
        hdr += struct.pack(">Q", n)
    data = bytes(hdr) + payload
    if lock:
        with lock:
            sock.sendall(data)
    else:
        sock.sendall(data)


class AuthHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        if ACCESS_LOG_ENABLED:
            super().log_message(fmt, *args)

    def send_header(self, keyword, value):
        # Track response content-type for conditional security headers.
        if keyword.lower() == "content-type":
            try:
                self._resp_content_type = str(value)
            except Exception:
                self._resp_content_type = ""
        super().send_header(keyword, value)

    def end_headers(self):
        for k, v in DEFAULT_SECURITY_HEADERS.items():
            self.send_header(k, v)
        ct = getattr(self, "_resp_content_type", "") or ""
        ct_main = ct.split(";", 1)[0].strip().lower()
        # Skip CSP/XFO for inline file previews so user HTML can load external resources.
        if ct_main == "text/html" and not getattr(self, "_skip_csp", False):
            for k, v in HTML_ONLY_SECURITY_HEADERS.items():
                self.send_header(k, v)
        super().end_headers()

    def _get_authenticated_user(self):
        token = get_cookie_token(self.headers)
        username, _port = verify_token(token)
        if username:
            return username
        # Fallback: bearer token for API / scripting access
        auth = self.headers.get("Authorization", "")
        if auth.lower().startswith("bearer "):
            return _verify_api_token(auth[7:].strip())
        return None

    def _send_json(self, code, data):
        body = json.dumps(data).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_error(self, code, msg):
        self._send_json(code, {"error": msg})

    def _path_from_params(self, username, params):
        token = params.get("path_token", [""])[0]
        if token:
            p = parse_path_token(username, token)
            return p
        raw = params.get("path", [""])[0]
        return os.path.expanduser(raw) if raw else None

    def _path_from_body(self, username, req):
        token = req.get("path_token", "")
        if token:
            return parse_path_token(username, token)
        raw = req.get("path", "")
        return os.path.expanduser(raw) if raw else None

# --- Desktop VNC API handler ---

    def _handle_desktop_request(self, params):
        token = get_cookie_token(self.headers)
        username, _port = verify_token(token)
        if not username:
            self._send_error(401, "not authenticated")
            return
        # Check if user already has a running VNC session
        ws_port = get_user_vnc_port(username)
        if ws_port:
            self._send_json(200, {"ok": True, "ws_port": ws_port})
            return
        # Need password to spawn via SSH — retrieve from ttyd instance
        info = user_instances.get(username)
        if not info or not info.get("password"):
            self._send_error(400, "no active session – please open a terminal first")
            return
        try:
            ws_port = spawn_user_vnc(username, info["password"])
            self._send_json(200, {"ok": True, "ws_port": ws_port})
        except Exception as e:
            import traceback; traceback.print_exc()
            self._send_error(500, f"failed to start desktop: {e}")

    # --- Help manual handler ---

    def _handle_help_request(self, path):
        token = get_cookie_token(self.headers)
        username, _port = verify_token(token)
        if not username:
            self._send_error(401, "not authenticated")
            return
        doc_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "doc")
        if path == "/api/help":
            # Serve manual.md text
            md_path = os.path.join(doc_dir, "manual.md")
            try:
                with open(md_path, "r") as f:
                    content = f.read()
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                _resp_body = content.encode("utf-8")
                self.send_header("Content-Length", str(len(_resp_body)))
                self.end_headers()
                self.wfile.write(_resp_body)
            except FileNotFoundError:
                self._send_error(404, "manual not found")
        elif path.startswith("/api/help/images/"):
            # Serve image files from doc/images/
            fname = path.split("/api/help/images/", 1)[1]
            # Security: no path traversal
            if ".." in fname or "/" in fname:
                self._send_error(403, "forbidden")
                return
            img_path = os.path.join(doc_dir, "images", fname)
            if not os.path.isfile(img_path):
                self._send_error(404, "image not found")
                return
            ext = fname.rsplit(".", 1)[-1].lower()
            ct = {"png": "image/png", "jpg": "image/jpeg", "jpeg": "image/jpeg",
                  "gif": "image/gif", "svg": "image/svg+xml", "webp": "image/webp"}.get(ext, "application/octet-stream")
            with open(img_path, "rb") as f:
                data = f.read()
            self.send_response(200)
            self.send_header("Content-Type", ct)
            self.send_header("Cache-Control", "public, max-age=3600")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        else:
            self._send_error(404, "not found")

    # --- File API handlers ---

    def _handle_files_list(self, params):
        username = self._get_authenticated_user()
        if not username:
            self._send_error(401, "not authenticated")
            return
        path = self._path_from_params(username, params) or "~"
        script = f'''
import os, json, stat
p = os.path.expanduser({path!r})
entries = []
try:
    for e in os.scandir(p):
        try:
            s = e.stat(follow_symlinks=False)
            entries.append({{
                "name": e.name,
                "type": "dir" if e.is_dir(follow_symlinks=False) else "file",
                "size": s.st_size,
                "mtime": int(s.st_mtime),
                "link": stat.S_ISLNK(s.st_mode),
            }})
        except OSError:
            entries.append({{"name": e.name, "type": "file", "size": 0, "mtime": 0, "link": False}})
    entries.sort(key=lambda x: (x["type"] != "dir", x["name"].lower()))
    print(json.dumps({{"path": os.path.abspath(p), "entries": entries}}))
except Exception as ex:
    print(json.dumps({{"error": str(ex)}}))
'''
        rc, out, err = run_as_user(username, script)
        if rc != 0:
            self._send_error(500, err.decode(errors="replace"))
            return
        try:
            data = json.loads(out)
        except Exception:
            self._send_error(500, out.decode(errors="replace"))
            return
        if "error" in data:
            self._send_error(400, data["error"])
        else:
            abs_path = os.path.abspath(data.get("path", "/"))
            parent_token = None
            if abs_path != "/":
                parent = os.path.dirname(abs_path.rstrip("/")) or "/"
                parent_token = make_path_token(username, parent)

            for e in data.get("entries", []):
                epath = os.path.join(abs_path, e.get("name", ""))
                e["token"] = make_path_token(username, epath)

            data["path_token"] = make_path_token(username, abs_path)
            data["parent_token"] = parent_token
            data["breadcrumbs"] = breadcrumb_tokens(username, abs_path)
            self._send_json(200, data)

    def _handle_files_read(self, params):
        username = self._get_authenticated_user()
        if not username:
            self._send_error(401, "not authenticated")
            return
        path = self._path_from_params(username, params)
        if not path:
            self._send_error(400, "missing path")
            return
        script = f'''
import os, json
p = os.path.expanduser({path!r})
try:
    size = os.path.getsize(p)
    if size > 8388608:
        print(json.dumps({{"error": "file too large (>8MB)"}}))
    else:
        with open(p, "rb") as f:
            data = f.read()
        is_text = True
        content = ""
        encoding = "utf-8"
        if b"\\x00" in data:
            is_text = False
        else:
            try:
                content = data.decode("utf-8")
            except UnicodeDecodeError:
                try:
                    content = data.decode("latin-1")
                    encoding = "latin-1"
                except Exception:
                    is_text = False
        print(json.dumps({{
            "is_text": is_text,
            "content": content if is_text else "",
            "size": size,
            "encoding": encoding if is_text else ""
        }}))
except Exception as ex:
    print(json.dumps({{"error": str(ex)}}))
'''
        rc, out, err = run_as_user(username, script)
        if rc != 0:
            self._send_error(500, err.decode(errors="replace"))
            return
        try:
            data = json.loads(out)
        except Exception:
            self._send_error(500, out.decode(errors="replace"))
            return
        if "error" in data:
            self._send_error(400, data["error"])
        else:
            self._send_json(200, data)

    def _handle_files_write(self):
        username = self._get_authenticated_user()
        if not username:
            self._send_error(401, "not authenticated")
            return

        length = int(self.headers.get("Content-Length", 0))
        if length > 16 * 1024 * 1024:
            self._send_error(413, "payload too large")
            return
        body = self.rfile.read(length)
        try:
            req = json.loads(body)
        except Exception:
            self._send_error(400, "invalid json")
            return

        path = self._path_from_body(username, req)
        content = req.get("content")
        encoding = req.get("encoding", "utf-8")
        if encoding not in ("utf-8", "latin-1"):
            encoding = "utf-8"
        if not path or not isinstance(content, str):
            self._send_error(400, "missing path or content")
            return

        content_size = len(content.encode(encoding, errors="replace"))
        if content_size > 8388608:
            self._send_error(400, "file too large (>8MB)")
            return

        script = f'''
import os, json
p = os.path.expanduser({path!r})
content = {content!r}
encoding = {encoding!r}
try:
    if os.path.isdir(p):
        raise Exception("path is a directory")
    if os.path.exists(p):
        with open(p, "rb") as f:
            sample = f.read(8192)
        if b"\\x00" in sample:
            raise Exception("binary file cannot be edited here")

    with open(p, "w", encoding=encoding, newline="") as f:
        f.write(content)
    print(json.dumps({{"ok": True, "size": os.path.getsize(p)}}))
except Exception as ex:
    print(json.dumps({{"error": str(ex)}}))
'''
        rc, out, err = run_as_user(username, script, timeout=20)
        if rc != 0:
            self._send_error(500, err.decode(errors="replace"))
            return
        try:
            data = json.loads(out)
        except Exception:
            self._send_error(500, out.decode(errors="replace"))
            return
        if "error" in data:
            self._send_error(400, data["error"])
        else:
            self._send_json(200, data)

    def _handle_files_download(self, params):
        username = self._get_authenticated_user()
        if not username:
            self._send_error(401, "not authenticated")
            return
        # Support dir_token + rel for relative path resolution (markdown images)
        dir_token = params.get("dir_token", [""])[0]
        rel = params.get("rel", [""])[0]
        if dir_token and rel:
            dir_path = parse_path_token(username, dir_token)
            if not dir_path:
                self._send_error(400, "invalid directory token")
                return
            full = os.path.normpath(os.path.join(dir_path, rel))
            home = os.path.expanduser(f"~{username}")
            if not (full == home or full.startswith(home + os.sep)):
                self._send_error(403, "access denied")
                return
            path = full
        else:
            path = self._path_from_params(username, params)
        inline = params.get("inline", ["0"])[0].lower() in ("1", "true", "yes")
        if inline:
            self._skip_csp = True
        if not path:
            self._send_error(400, "missing path")
            return

        # Get file metadata (size, name) and stream content via a single
        # subprocess.  The script writes a header line "OK <size> <basename>\n"
        # then streams raw file bytes — no base64, no full-file buffering.
        script = f'''
import os, sys
p = os.path.expanduser({path!r})
try:
    st = os.stat(p)
    if not os.path.isfile(p):
        raise IsADirectoryError("not a regular file")
    name = os.path.basename(p)
    sys.stdout.buffer.write(f"OK {{st.st_size}} {{name}}\\n".encode())
    sys.stdout.buffer.flush()
    with open(p, "rb") as f:
        while True:
            chunk = f.read(262144)
            if not chunk:
                break
            sys.stdout.buffer.write(chunk)
    sys.stdout.buffer.flush()
except Exception as ex:
    sys.stdout.buffer.write(f"ERR {{ex}}\\n".encode())
    sys.stdout.buffer.flush()
'''
        info = user_instances.get(username)
        password = info.get("password") if info else None
        if password:
            command = [
                SSHPASS_BIN, "-p", password, SSH_BIN,
                "-o", "StrictHostKeyChecking=no",
                "-o", "UserKnownHostsFile=/dev/null",
                "-o", "LogLevel=ERROR",
                "-o", "PubkeyAuthentication=no",
                "-o", "ConnectTimeout=5",
                f"{username}@127.0.0.1", "python3", "-",
            ]
        else:
            # The cookie can outlive an auth service restart. Match run_as_user's
            # passwordless fallback without buffering a potentially large file.
            command = ["sudo", "-n", "-u", username, "python3", "-"]
        try:
            proc = subprocess.Popen(
                command,
                stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            proc.stdin.write(script.encode())
            proc.stdin.close()

            # Read the header line (e.g. "OK 12345 myfile.zip\n")
            header_line = proc.stdout.readline(4096)
            if not header_line:
                proc.terminate()
                self._send_error(500, "no response from file reader")
                return
            header = header_line.decode(errors="replace").strip()
            if header.startswith("ERR "):
                proc.terminate()
                self._send_error(500, header[4:])
                return
            if not header.startswith("OK "):
                proc.terminate()
                self._send_error(500, "unexpected response")
                return

            # Parse "OK <size> <filename>"
            parts = header.split(" ", 2)
            if len(parts) < 3:
                proc.terminate()
                self._send_error(500, "bad metadata")
                return
            file_size = int(parts[1])
            fname = parts[2]

            ext = os.path.splitext(fname.lower())[1]
            content_type = mimetypes.guess_type(fname)[0]
            if not content_type:
                fallback_types = {
                    ".pdf": "application/pdf",
                    ".mp3": "audio/mpeg",
                    ".wav": "audio/wav",
                    ".m4a": "audio/mp4",
                    ".aac": "audio/aac",
                    ".flac": "audio/flac",
                    ".ogg": "audio/ogg",
                    ".oga": "audio/ogg",
                    ".opus": "audio/ogg",
                    ".mp4": "video/mp4",
                    ".m4v": "video/mp4",
                    ".webm": "video/webm",
                    ".mov": "video/quicktime",
                    ".jpg": "image/jpeg",
                    ".jpeg": "image/jpeg",
                    ".png": "image/png",
                    ".gif": "image/gif",
                    ".svg": "image/svg+xml",
                    ".webp": "image/webp",
                }
                content_type = fallback_types.get(ext, "application/octet-stream")
            self.send_response(200)
            self.send_header("Content-Type", content_type if inline else "application/octet-stream")
            disp = "inline" if inline else "attachment"
            self.send_header("Content-Disposition", content_disposition(disp, fname))
            self.send_header("Content-Length", str(file_size))
            self.end_headers()

            # Stream file content in chunks
            bytes_sent = 0
            while bytes_sent < file_size:
                chunk = proc.stdout.read(min(262144, file_size - bytes_sent))
                if not chunk:
                    break
                self.wfile.write(chunk)
                bytes_sent += len(chunk)

            proc.stdout.close()
            proc.wait(timeout=5)
        except BrokenPipeError:
            # Client disconnected mid-download
            try:
                proc.terminate()
            except Exception:
                pass
        except Exception as e:
            try:
                proc.terminate()
            except Exception:
                pass
            self._send_error(500, str(e))

    def _handle_files_upload(self, params):
        username = self._get_authenticated_user()
        if not username:
            self._send_error(401, "not authenticated")
            return

        dir_path = self._path_from_params(username, params)
        if not dir_path:
            dir_token = self.headers.get("X-Path-Token", "")
            if dir_token:
                dir_path = parse_path_token(username, dir_token)

        name_b64 = self.headers.get("X-File-Name-B64", "")
        file_name = ""
        if name_b64:
            try:
                pad = "=" * ((4 - len(name_b64) % 4) % 4)
                file_name = base64.urlsafe_b64decode((name_b64 + pad).encode()).decode()
            except Exception:
                file_name = ""
        if not file_name:
            file_name = params.get("name", [""])[0]

        file_name = os.path.basename(file_name)
        if file_name in ("", ".", ".."):
            self._send_error(400, "invalid file name")
            return
        if not dir_path or not file_name:
            self._send_error(400, "missing path or name")
            return
        length = int(self.headers.get("Content-Length", 0))
        if length > 40 * 1024 * 1024:
            self._send_error(413, "file too large (>40MB)")
            return
        body = self.rfile.read(length)
        b64data = base64.b64encode(body).decode()
        script = f'''
import os, base64, json
d = os.path.expanduser({dir_path!r})
fp = os.path.join(d, {file_name!r})
try:
    data = base64.b64decode({b64data!r})
    with open(fp, "wb") as f:
        f.write(data)
    print(json.dumps({{"ok": True, "path": fp, "size": len(data)}}))
except Exception as ex:
    print(json.dumps({{"error": str(ex)}}))
'''
        rc, out, err = run_as_user(username, script, timeout=30)
        if rc != 0:
            self._send_error(500, err.decode(errors="replace"))
            return
        try:
            data = json.loads(out)
        except Exception:
            self._send_error(500, out.decode(errors="replace"))
            return
        if "error" in data:
            self._send_error(400, data["error"])
        else:
            self._send_json(200, data)

    def _handle_files_mkdir(self):
        username = self._get_authenticated_user()
        if not username:
            self._send_error(401, "not authenticated")
            return
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length)
        try:
            req = json.loads(body)
        except Exception:
            self._send_error(400, "invalid json")
            return
        parent = self._path_from_body(username, req)
        name = os.path.basename(req.get("name", ""))
        if name in (".", ".."):
            self._send_error(400, "invalid folder name")
            return
        path = req.get("path", "")
        if parent and name:
            path = os.path.join(parent, name)
        if not path:
            self._send_error(400, "missing path")
            return
        script = f'''
import os, json
p = os.path.expanduser({path!r})
try:
    os.makedirs(p, exist_ok=False)
    print(json.dumps({{"ok": True, "path": p}}))
except Exception as ex:
    print(json.dumps({{"error": str(ex)}}))
'''
        rc, out, err = run_as_user(username, script)
        if rc != 0:
            self._send_error(500, err.decode(errors="replace"))
            return
        try:
            data = json.loads(out)
        except Exception:
            self._send_error(500, out.decode(errors="replace"))
            return
        if "error" in data:
            self._send_error(400, data["error"])
        else:
            self._send_json(200, data)

    def _handle_files_delete(self):
        username = self._get_authenticated_user()
        if not username:
            self._send_error(401, "not authenticated")
            return
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length)
        try:
            req = json.loads(body)
        except Exception:
            self._send_error(400, "invalid json")
            return
        path = self._path_from_body(username, req)
        if not path:
            self._send_error(400, "missing path")
            return
        script = f'''
import os, shutil, json
p = os.path.expanduser({path!r})
try:
    if os.path.isdir(p):
        shutil.rmtree(p)
    else:
        os.remove(p)
    print(json.dumps({{"ok": True}}))
except Exception as ex:
    print(json.dumps({{"error": str(ex)}}))
'''
        rc, out, err = run_as_user(username, script)
        if rc != 0:
            self._send_error(500, err.decode(errors="replace"))
            return
        try:
            data = json.loads(out)
        except Exception:
            self._send_error(500, out.decode(errors="replace"))
            return
        if "error" in data:
            self._send_error(400, data["error"])
        else:
            self._send_json(200, data)

    # --- Session Notes API handlers ---

    def _handle_voice_transcription(self):
        username = self._get_authenticated_user()
        if not username:
            self._send_error(401, "not authenticated")
            return
        try:
            length = int(self.headers.get("Content-Length", 0))
        except ValueError:
            self._send_error(400, "invalid content length")
            return
        if length <= 0:
            self._send_error(400, "audio recording is empty")
            return
        if length > VOICE_AUDIO_MAX_BYTES:
            self._send_error(413, "audio recording is too large (maximum 25 MB)")
            return
        content_type = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
        suffixes = {
            "audio/webm": ".webm",
            "audio/mp4": ".m4a",
            "audio/ogg": ".ogg",
            "audio/wav": ".wav",
            "audio/x-wav": ".wav",
        }
        suffix = suffixes.get(content_type)
        if not suffix:
            self._send_error(415, "unsupported audio format")
            return
        body = self.rfile.read(length)
        if len(body) != length:
            self._send_error(400, "incomplete audio upload")
            return
        language = self.headers.get("X-Audio-Language", "")[:32]
        temp_path = None
        try:
            with tempfile.NamedTemporaryFile(prefix="webterminal-voice-", suffix=suffix, delete=False) as tmp:
                tmp.write(body)
                temp_path = tmp.name
            text, detected_language = transcribe_voice_audio(temp_path, language)
            self._send_json(200, {"ok": True, "text": text, "language": detected_language})
        except RuntimeError as exc:
            self._send_error(503, str(exc))
        except Exception as exc:
            print(f"Voice transcription failed for {username}: {exc}", file=sys.stderr, flush=True)
            self._send_error(500, "voice transcription failed")
        finally:
            if temp_path:
                try:
                    os.unlink(temp_path)
                except OSError:
                    pass

    def _handle_notes_list(self):
        username = self._get_authenticated_user()
        if not username:
            self._send_error(401, "not authenticated")
            return
        script = '''
import os, json
p = os.path.expanduser("~/.ttyd_notes.json")
try:
    if os.path.exists(p):
        with open(p, "r", encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, list):
            data = []
    else:
        data = []
    print(json.dumps({"ok": True, "notes": data}))
except Exception as ex:
    print(json.dumps({"error": str(ex)}))
'''
        rc, out, err = run_as_user(username, script)
        if rc != 0:
            self._send_error(500, err.decode(errors="replace"))
            return
        try:
            data = json.loads(out)
        except Exception:
            self._send_error(500, out.decode(errors="replace"))
            return
        if "error" in data:
            self._send_error(400, data["error"])
        else:
            self._send_json(200, data)

    def _handle_notes_action(self):
        username = self._get_authenticated_user()
        if not username:
            self._send_error(401, "not authenticated")
            return
        length = int(self.headers.get("Content-Length", 0))
        if length > 64 * 1024:
            self._send_error(413, "payload too large")
            return
        body = self.rfile.read(length) if length > 0 else b""
        try:
            req = json.loads(body)
        except Exception:
            self._send_error(400, "invalid json")
            return
        if not isinstance(req, dict):
            self._send_error(400, "body must be a JSON object")
            return
        action = req.get("action", "")
        if action not in ("add", "update", "delete"):
            self._send_error(400, "invalid action (must be add, update, or delete)")
            return
        req_b64 = base64.b64encode(json.dumps(req).encode()).decode()
        script = f'''
import os, json, time, secrets, base64
p = os.path.expanduser("~/.ttyd_notes.json")
req = json.loads(base64.b64decode({req_b64!r}).decode())
action = req.get("action", "")
try:
    notes = []
    if os.path.exists(p):
        with open(p, "r", encoding="utf-8") as f:
            notes = json.load(f)
        if not isinstance(notes, list):
            notes = []

    if action in ("add", "update"):
        title = req.get("title", "")
        content = req.get("content", "")
        if not isinstance(title, str) or not isinstance(content, str):
            raise Exception("title and content must be strings")
        title = title.strip()[:200]
        if not content.strip():
            raise Exception("note content is required")
        if len(content.encode("utf-8")) > 32 * 1024:
            raise Exception("note content is too large (maximum 32 KB)")
        if not title:
            title = next((line.strip() for line in content.splitlines() if line.strip()), "Untitled note")[:200]

    if action == "add":
        if len(notes) >= 200:
            raise Exception("note limit reached (maximum 200)")
        now = int(time.time())
        note_id = secrets.token_hex(6)
        notes.insert(0, {{"id": note_id, "title": title, "content": content,
                         "created": now, "updated": now}})
        result = {{"ok": True, "id": note_id}}

    elif action == "update":
        note_id = req.get("id", "")
        found = False
        for note in notes:
            if note.get("id") == note_id:
                note["title"] = title
                note["content"] = content
                note["updated"] = int(time.time())
                found = True
                break
        if not found:
            raise Exception("note not found")
        result = {{"ok": True}}

    else:
        note_id = req.get("id", "")
        new_notes = [note for note in notes if note.get("id") != note_id]
        if len(new_notes) == len(notes):
            raise Exception("note not found")
        notes = new_notes
        result = {{"ok": True}}

    tmp = p + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(notes, f, indent=2, ensure_ascii=False)
    os.replace(tmp, p)
    print(json.dumps(result))
except Exception as ex:
    print(json.dumps({{"error": str(ex)}}))
'''
        rc, out, err = run_as_user(username, script)
        if rc != 0:
            self._send_error(500, err.decode(errors="replace"))
            return
        try:
            data = json.loads(out)
        except Exception:
            self._send_error(500, out.decode(errors="replace"))
            return
        if "error" in data:
            self._send_error(400, data["error"])
        else:
            self._send_json(200, data)

    # --- Quick Commands API handlers ---

    def _handle_quick_commands_sync(self):
        username = self._get_authenticated_user()
        if not username:
            self._send_error(401, "not authenticated")
            return
        length = int(self.headers.get("Content-Length", 0))
        if length > 64 * 1024:
            self._send_error(413, "payload too large")
            return
        if length:
            body = self.rfile.read(length)
            try:
                request = json.loads(body)
            except json.JSONDecodeError:
                self._send_error(400, "invalid json")
                return
            if not isinstance(request, dict):
                self._send_error(400, "body must be a JSON object")
                return
            if request.get("mode", "merge") != "merge":
                self._send_error(400, "only merge mode is supported")
                return
        try:
            self._send_json(200, sync_quick_commands(username))
        except CommandsSyncError as exc:
            self._send_error(exc.status, str(exc))

    def _load_user_settings(self, username):
        """Return the user's persisted settings dict (best-effort; {} on error).
        Used by callers that just need a value (e.g. the PWA manifest name)."""
        script = '''
import os, json
p = os.path.expanduser("~/.ttyd_settings.json")
try:
    if os.path.exists(p):
        with open(p, "r", encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict):
            data = {}
    else:
        data = {}
    print(json.dumps({"settings": data}))
except Exception:
    print(json.dumps({"settings": {}}))
'''
        rc, out, err = run_as_user(username, script)
        if rc != 0:
            return {}
        try:
            s = json.loads(out).get("settings")
            return s if isinstance(s, dict) else {}
        except Exception:
            return {}

    def _handle_settings_get(self):
        # Per-user server-side settings shared across all of the user's clients
        # (browser tab-title template + PWA app name). Stored in the user's
        # home so each tenant is isolated under their own UID.
        username = self._get_authenticated_user()
        if not username:
            self._send_error(401, "not authenticated")
            return
        script = '''
import os, json
p = os.path.expanduser("~/.ttyd_settings.json")
try:
    if os.path.exists(p):
        with open(p, "r", encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict):
            data = {}
    else:
        data = {}
    print(json.dumps({"ok": True, "settings": data}))
except Exception as ex:
    print(json.dumps({"error": str(ex)}))
'''
        rc, out, err = run_as_user(username, script)
        if rc != 0:
            self._send_error(500, err.decode(errors="replace"))
            return
        try:
            data = json.loads(out)
        except Exception:
            self._send_error(500, out.decode(errors="replace"))
            return
        if "error" in data:
            self._send_error(400, data["error"])
        else:
            self._send_json(200, data)

    def _handle_settings_set(self):
        username = self._get_authenticated_user()
        if not username:
            self._send_error(401, "not authenticated")
            return
        length = int(self.headers.get("Content-Length", 0))
        if length > 64 * 1024:
            self._send_error(413, "payload too large")
            return
        body = self.rfile.read(length) if length > 0 else b""
        try:
            req = json.loads(body)
        except Exception as e:
            self._send_error(400, f"invalid json: {str(e)}")
            return
        if not isinstance(req, dict):
            self._send_error(400, "body must be a JSON object")
            return
        # Whitelist + validate the keys we persist server-side.
        updates = {}
        if "titleTemplate" in req:
            tpl = req.get("titleTemplate")
            if not isinstance(tpl, str):
                self._send_error(400, "titleTemplate must be a string")
                return
            updates["titleTemplate"] = tpl[:300]
        if "pwaName" in req:
            nm = req.get("pwaName")
            if not isinstance(nm, str):
                self._send_error(400, "pwaName must be a string")
                return
            updates["pwaName"] = nm[:100]
        if not updates:
            self._send_error(400, "no recognized settings to update")
            return
        upd_b64 = base64.b64encode(json.dumps(updates).encode()).decode()
        script = f'''
import os, json, base64
p = os.path.expanduser("~/.ttyd_settings.json")
updates = json.loads(base64.b64decode({upd_b64!r}).decode())
try:
    data = {{}}
    if os.path.exists(p):
        with open(p, "r", encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict):
            data = {{}}
    data.update(updates)
    with open(p, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    print(json.dumps({{"ok": True, "settings": data}}))
except Exception as ex:
    print(json.dumps({{"error": str(ex)}}))
'''
        rc, out, err = run_as_user(username, script)
        if rc != 0:
            self._send_error(500, err.decode(errors="replace"))
            return
        try:
            data = json.loads(out)
        except Exception:
            self._send_error(500, out.decode(errors="replace"))
            return
        if "error" in data:
            self._send_error(400, data["error"])
        else:
            self._send_json(200, data)

    def _handle_quick_commands_list(self):
        username = self._get_authenticated_user()
        if not username:
            self._send_error(401, "not authenticated")
            return
        script = '''
import os, json
p = os.path.expanduser("~/ttyd_quick_command.json")
try:
    if os.path.exists(p):
        with open(p, "r", encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, list):
            data = []
    else:
        data = []
    print(json.dumps({"ok": True, "commands": data}))
except Exception as ex:
    print(json.dumps({"error": str(ex)}))
'''
        rc, out, err = run_as_user(username, script)
        if rc != 0:
            self._send_error(500, err.decode(errors="replace"))
            return
        try:
            data = json.loads(out)
        except Exception:
            self._send_error(500, out.decode(errors="replace"))
            return
        if "error" in data:
            self._send_error(400, data["error"])
        else:
            self._send_json(200, data)

    def _handle_quick_commands_action(self):
        username = self._get_authenticated_user()
        if not username:
            self._send_error(401, "not authenticated")
            return
        length = int(self.headers.get("Content-Length", 0))
        if length > 512 * 1024:
            self._send_error(413, "payload too large")
            return
        body = self.rfile.read(length) if length > 0 else b""
        try:
            req = json.loads(body)
        except Exception as e:
            print(f"quick-commands: invalid json body ({length} bytes): {body[:200]!r}", flush=True)
            self._send_error(400, f"invalid json (received {length} bytes): {str(e)}")
            return
        action = req.get("action", "")
        if action not in ("add", "update", "delete"):
            self._send_error(400, "invalid action (must be add, update, or delete)")
            return
        # Pass request data as base64-encoded JSON to avoid quoting issues
        req_b64 = base64.b64encode(json.dumps(req).encode()).decode()
        script = f'''
import os, json, time, hashlib, base64
p = os.path.expanduser("~/ttyd_quick_command.json")
req = json.loads(base64.b64decode({req_b64!r}).decode())
action = req.get("action", "")
try:
    cmds = []
    if os.path.exists(p):
        with open(p, "r", encoding="utf-8") as f:
            cmds = json.load(f)
        if not isinstance(cmds, list):
            cmds = []

    if action == "add":
        name = req.get("name", "").strip()
        command = req.get("command", "").strip()
        tags = req.get("tags", "").strip()
        if not name or not command:
            raise Exception("name and command are required")
        new_id = hashlib.sha256((name + command + str(time.time())).encode()).hexdigest()[:12]
        cmds.append({{
            "id": new_id,
            "name": name,
            "command": command,
            "tags": tags,
            "created": int(time.time()),
            "updated": int(time.time()),
        }})
        with open(p, "w", encoding="utf-8") as f:
            json.dump(cmds, f, indent=2)
        print(json.dumps({{"ok": True, "id": new_id}}))

    elif action == "update":
        cmd_id = req.get("id", "")
        if not cmd_id:
            raise Exception("id is required")
        found = False
        for c in cmds:
            if c.get("id") == cmd_id:
                if "name" in req:
                    c["name"] = req["name"].strip()
                if "command" in req:
                    c["command"] = req["command"].strip()
                if "tags" in req:
                    c["tags"] = req["tags"].strip()
                c["updated"] = int(time.time())
                found = True
                break
        if not found:
            raise Exception("command not found")
        with open(p, "w", encoding="utf-8") as f:
            json.dump(cmds, f, indent=2)
        print(json.dumps({{"ok": True}}))

    elif action == "delete":
        cmd_id = req.get("id", "")
        if not cmd_id:
            raise Exception("id is required")
        new_cmds = [c for c in cmds if c.get("id") != cmd_id]
        if len(new_cmds) == len(cmds):
            raise Exception("command not found")
        with open(p, "w", encoding="utf-8") as f:
            json.dump(new_cmds, f, indent=2)
        print(json.dumps({{"ok": True}}))

except Exception as ex:
    print(json.dumps({{"error": str(ex)}}))
'''
        rc, out, err = run_as_user(username, script)
        if rc != 0:
            errmsg = err.decode(errors="replace").strip()
            print(f"quick-commands action: script failed rc={rc} err={errmsg[:300]}", flush=True)
            self._send_error(500, f"script error: {errmsg[:200]}")
            return
        try:
            data = json.loads(out)
        except Exception:
            raw = out.decode(errors="replace").strip()
            print(f"quick-commands action: bad output: {raw[:300]}", flush=True)
            self._send_error(500, f"script output not json: {raw[:200]}")
            return
        if "error" in data:
            self._send_error(400, data["error"])
        else:
            self._send_json(200, data)

    def _handle_quick_commands_export(self):
        username = self._get_authenticated_user()
        if not username:
            self._send_error(401, "not authenticated")
            return
        script = '''
import os, json, sys
p = os.path.expanduser("~/ttyd_quick_command.json")
try:
    if os.path.exists(p):
        with open(p, "r", encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, list):
            data = []
    else:
        data = []
    print(json.dumps(data))
except Exception as ex:
    print(json.dumps({"error": str(ex)}))
'''
        rc, out, err = run_as_user(username, script)
        if rc != 0:
            self._send_error(500, err.decode(errors="replace"))
            return
        try:
            data = json.loads(out)
        except Exception:
            self._send_error(500, out.decode(errors="replace"))
            return
        if isinstance(data, dict) and "error" in data:
            self._send_error(400, data["error"])
            return
        body = json.dumps(data, indent=2).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Disposition",
                         content_disposition("attachment", "ttyd_quick_command.json"))
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle_quick_commands_import(self):
        username = self._get_authenticated_user()
        if not username:
            self._send_error(401, "not authenticated")
            return
        length = int(self.headers.get("Content-Length", 0))
        if length > 8 * 1024 * 1024:
            self._send_error(413, "file too large (>8MB)")
            return
        body = self.rfile.read(length)
        try:
            imported = json.loads(body)
        except Exception:
            self._send_error(400, "invalid json")
            return
        if not isinstance(imported, list):
            self._send_error(400, "expected a JSON array of commands")
            return
        # Validate structure
        for item in imported:
            if not isinstance(item, dict):
                self._send_error(400, "each command must be a JSON object")
                return
            if not item.get("name") or not item.get("command"):
                self._send_error(400, "each command must have name and command fields")
                return
        # Pass imported data as base64-encoded JSON to avoid quoting issues
        imported_b64 = base64.b64encode(json.dumps(imported).encode()).decode()
        script = f'''
import os, json, time, hashlib, base64
p = os.path.expanduser("~/ttyd_quick_command.json")
imported = json.loads(base64.b64decode({imported_b64!r}).decode())
try:
    cmds = []
    if os.path.exists(p):
        with open(p, "r", encoding="utf-8") as f:
            cmds = json.load(f)
        if not isinstance(cmds, list):
            cmds = []
    existing_by_name = {{}}
    for i, c in enumerate(cmds):
        existing_by_name[c.get("name", "").strip().lower()] = i
    existing_ids = set(c.get("id", "") for c in cmds)
    added = 0
    updated = 0
    for item in imported:
        iname = str(item.get("name", "")).strip()
        key = iname.lower()
        if key in existing_by_name:
            idx = existing_by_name[key]
            cmds[idx]["command"] = str(item.get("command", ""))
            cmds[idx]["tags"] = str(item.get("tags", ""))
            cmds[idx]["updated"] = int(time.time())
            updated += 1
        else:
            cmd_id = item.get("id", "")
            if not cmd_id or cmd_id in existing_ids:
                cmd_id = hashlib.sha256((iname + str(item.get("command","")) + str(time.time()) + str(added)).encode()).hexdigest()[:12]
            existing_ids.add(cmd_id)
            cmds.append({{
                "id": cmd_id,
                "name": iname,
                "command": str(item.get("command", "")),
                "tags": str(item.get("tags", "")),
                "created": item.get("created", int(time.time())),
                "updated": int(time.time()),
            }})
            existing_by_name[key] = len(cmds) - 1
            added += 1
    with open(p, "w", encoding="utf-8") as f:
        json.dump(cmds, f, indent=2)
    print(json.dumps({{"ok": True, "added": added, "updated": updated, "total": len(cmds)}}))
except Exception as ex:
    print(json.dumps({{"error": str(ex)}}))
'''
        rc, out, err = run_as_user(username, script)
        if rc != 0:
            self._send_error(500, err.decode(errors="replace"))
            return
        try:
            data = json.loads(out)
        except Exception:
            self._send_error(500, out.decode(errors="replace"))
            return
        if "error" in data:
            self._send_error(400, data["error"])
        else:
            self._send_json(200, data)

    def _handle_files_rename(self):
        username = self._get_authenticated_user()
        if not username:
            self._send_error(401, "not authenticated")
            return
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length)
        try:
            req = json.loads(body)
        except Exception:
            self._send_error(400, "invalid json")
            return
        old = self._path_from_body(username, req) or req.get("old", "")
        new_name = os.path.basename(req.get("new_name", ""))
        if new_name in (".", ".."):
            self._send_error(400, "invalid new name")
            return
        if old and new_name:
            new = os.path.join(os.path.dirname(old), new_name)
        else:
            new = req.get("new", "")
        if not old or not new:
            self._send_error(400, "missing old or new")
            return
        script = f'''
import os, json
old = os.path.expanduser({old!r})
new = os.path.expanduser({new!r})
try:
    os.rename(old, new)
    print(json.dumps({{"ok": True}}))
except Exception as ex:
    print(json.dumps({{"error": str(ex)}}))
'''
        rc, out, err = run_as_user(username, script)
        if rc != 0:
            self._send_error(500, err.decode(errors="replace"))
            return
        try:
            data = json.loads(out)
        except Exception:
            self._send_error(500, out.decode(errors="replace"))
            return
        if "error" in data:
            self._send_error(400, data["error"])
        else:
            self._send_json(200, data)

    # --- API Tokens handlers ---

    def _handle_tokens_list(self):
        username = self._get_authenticated_user()
        if not username:
            self._send_error(401, "not authenticated")
            return
        tokens = _load_api_tokens(username)
        safe = [{"name": t["name"], "created_at": t.get("created_at", 0),
                 "last_used": t.get("last_used")} for t in tokens]
        self._send_json(200, {"tokens": safe})

    def _handle_tokens_create(self):
        # Token creation requires a browser session (not a bearer token itself)
        cookie_token = get_cookie_token(self.headers)
        username, _ = verify_token(cookie_token)
        if not username:
            self._send_error(403, "token creation requires a browser session")
            return
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length)
        try:
            req = json.loads(body)
        except Exception:
            self._send_error(400, "invalid json")
            return
        name = req.get("name", "").strip()
        if not name:
            self._send_error(400, "name is required")
            return
        if len(name) > 80:
            self._send_error(400, "name too long (max 80 chars)")
            return
        tokens = _load_api_tokens(username)
        if any(t["name"] == name for t in tokens):
            self._send_error(409, "a token with that name already exists")
            return
        raw_token = _make_api_token(username)
        token_hash = hashlib.sha256(raw_token.encode()).hexdigest()
        tokens.append({
            "name": name,
            "hash": token_hash,
            "created_at": int(time.time()),
            "last_used": None,
        })
        _save_api_tokens(username, tokens)
        self._send_json(200, {"token": raw_token})

    def _handle_tokens_revoke(self):
        username = self._get_authenticated_user()
        if not username:
            self._send_error(401, "not authenticated")
            return
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length)
        try:
            req = json.loads(body)
        except Exception:
            self._send_error(400, "invalid json")
            return
        name = req.get("name", "").strip()
        if not name:
            self._send_error(400, "name is required")
            return
        tokens = _load_api_tokens(username)
        new_tokens = [t for t in tokens if t["name"] != name]
        if len(new_tokens) == len(tokens):
            self._send_error(404, "token not found")
            return
        _save_api_tokens(username, new_tokens)
        self._send_json(200, {"ok": True})

    # --- Remote server catalog / tabs ---

    def _handle_servers(self, params=None):
        username = self._get_authenticated_user()
        if not username:
            self._send_error(401, "not authenticated")
            return
        force = bool(params and params.get("refresh", [""])[0] == "1")
        servers, error, configured = load_server_catalog(force=force)
        if configured and not error:
            sync_error = append_new_tunnel_ssh_hosts(servers)
            if sync_error:
                print(f"remote SSH proxy config sync failed: {sync_error}", flush=True)
        self._send_json(200, {
            "servers": public_server_catalog(servers),
            "configured": configured,
            "stale": bool(error and servers),
            "error": error,
        })

    def _handle_server_status(self, params=None):
        username = self._get_authenticated_user()
        if not username:
            self._send_error(401, "not authenticated")
            return
        force = bool(params and params.get("refresh", [""])[0] == "1")
        servers, error, configured = load_server_catalog()
        status = server_status_snapshot(servers, force=force) if configured else {}
        self._send_json(200, {
            "status": status,
            "configured": configured,
            "error": error,
        })

    def _handle_remote_tab(self):
        username = self._get_authenticated_user()
        if not username:
            self._send_error(401, "not authenticated")
            return
        length = int(self.headers.get("Content-Length", 0))
        if length <= 0 or length > 16 * 1024:
            self._send_error(400 if length <= 0 else 413, "invalid request body")
            return
        try:
            req = json.loads(self.rfile.read(length))
        except (ValueError, json.JSONDecodeError):
            self._send_error(400, "invalid json")
            return

        server_id = req.get("server_id")
        slot = req.get("slot")
        name = req.get("name")
        if not isinstance(server_id, str) or not SERVER_ID_RE.fullmatch(server_id):
            self._send_error(400, "invalid server id")
            return
        if isinstance(slot, bool) or not isinstance(slot, int) or not 0 <= slot <= 4095:
            self._send_error(400, "invalid terminal window slot")
            return
        if name is not None:
            if not isinstance(name, str) or not name.strip() or len(name) > 200:
                self._send_error(400, "invalid terminal window name")
                return
            name = name.strip()

        server = find_server_target(server_id)
        if not server:
            self._send_error(404, "server is not enabled in the remote catalog")
            return

        returncode, stdout, stderr = create_remote_window(username, server, slot, name=name)
        if returncode == 17:
            self._send_error(409, "terminal window slot is already in use")
            return
        if returncode != 0:
            detail = stderr.decode(errors="replace")[:1000]
            print(
                f"remote tab error user={username} server={server_id} slot={slot}: {detail}",
                flush=True,
            )
            self._send_error(500, "failed to create remote SSH session")
            return
        try:
            result = json.loads(stdout.decode("utf-8"))
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
            result = {"ok": True, "slot": slot}
        result["server"] = public_server_catalog([server])[0]
        self._send_json(200, result)

    # --- Exec handler ---

    def _handle_exec(self):
        username = self._get_authenticated_user()
        if not username:
            self._send_error(401, "not authenticated")
            return
        length = int(self.headers.get("Content-Length", 0))
        if length > 64 * 1024:
            self._send_error(413, "request body too large")
            return
        body = self.rfile.read(length) if length else b""
        try:
            req = json.loads(body)
        except Exception:
            self._send_error(400, "invalid json")
            return
        command = req.get("command", "").strip()
        if not command:
            self._send_error(400, "command is required")
            return
        timeout = max(1, min(int(req.get("timeout", 30)), 300))
        cwd = req.get("cwd") or os.path.expanduser(f"~{username}")
        if cwd.startswith("~"):
            cwd = os.path.expanduser(f"~{username}") + cwd[1:]
        stdin_str = req.get("stdin")
        try:
            result = subprocess.run(
                ["sudo", "-u", username, "bash", "-c", command],
                input=stdin_str.encode() if isinstance(stdin_str, str) else (stdin_str or b""),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=timeout,
                cwd=cwd if os.path.isdir(cwd) else None,
            )
            self._send_json(200, {
                "stdout": result.stdout[:512 * 1024].decode(errors="replace"),
                "stderr": result.stderr[:512 * 1024].decode(errors="replace"),
                "exit_code": result.returncode,
            })
        except subprocess.TimeoutExpired:
            self._send_error(408, f"command timed out after {timeout}s")
        except Exception as e:
            self._send_error(500, str(e))

    # --- Interactive shell over WebSocket -------------------------------------

    def _handle_shell_ws(self, params):
        """Upgrade to WebSocket and pump bytes between the client and a fresh
        login shell running as the authenticated user. Protocol:
          server -> client: binary frames of raw PTY output
          client -> server: binary frames of raw input,
                            or text frames carrying control JSON like
                            {"type":"resize","cols":80,"rows":24}
        """
        username = self._get_authenticated_user()
        if not username:
            self.send_response(401); self.end_headers(); return
        if self.headers.get("Upgrade", "").lower() != "websocket":
            self.send_response(400); self.end_headers(); return
        key = self.headers.get("Sec-WebSocket-Key", "")
        if not key:
            self.send_response(400); self.end_headers(); return

        # Lazy import — pty/fcntl/termios are unix-only and not used elsewhere.
        import pty, fcntl, termios, signal

        accept = base64.b64encode(
            hashlib.sha1((key + WS_GUID).encode()).digest()
        ).decode()
        self.send_response(101)
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", accept)
        self.end_headers()
        try:
            self.wfile.flush()
        except Exception:
            return
        # Tell the keep-alive logic this connection is finished after we return.
        self.close_connection = True

        sock = self.connection
        sock_lock = threading.Lock()

        # Optional initial geometry from query string (?cols=80&rows=24).
        try:
            cols = int(params.get("cols", ["80"])[0])
            rows = int(params.get("rows", ["24"])[0])
        except (TypeError, ValueError):
            cols, rows = 80, 24
        cols = max(20, min(cols, 500))
        rows = max(5, min(rows, 200))

        # Spawn a PTY running a fresh login shell as the user. Using sudo here
        # matches the bearer-token model: there's no SSH password to forward.
        try:
            pid, master_fd = pty.fork()
        except OSError as e:
            try:
                _ws_send_frame(sock, 0x2, f"pty.fork failed: {e}\n".encode(), sock_lock)
                _ws_send_frame(sock, 0x8, b"\x03\xee", sock_lock)
            except Exception:
                pass
            return

        if pid == 0:
            # Child: become the user via sudo. -i runs the login shell.
            try:
                env = {
                    "TERM": "xterm-256color",
                    "LANG": os.environ.get("LANG", "en_US.UTF-8"),
                    "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                }
                os.execvpe("sudo", ["sudo", "-iu", username], env)
            except Exception as e:
                os.write(2, f"exec failed: {e}\n".encode())
            os._exit(127)

        # Parent: set initial window size and pump bytes both ways.
        try:
            fcntl.ioctl(master_fd, termios.TIOCSWINSZ,
                        struct.pack("HHHH", rows, cols, 0, 0))
        except Exception:
            pass

        stop = threading.Event()

        import select as _select

        def pty_to_ws():
            try:
                while not stop.is_set():
                    try:
                        ready, _, _ = _select.select([master_fd], [], [], 0.5)
                    except (OSError, ValueError):
                        break
                    if not ready:
                        try:
                            done, _ = os.waitpid(pid, os.WNOHANG)
                            if done:
                                break
                        except OSError:
                            break
                        continue
                    try:
                        data = os.read(master_fd, 65536)
                    except OSError:
                        break
                    if not data:
                        break
                    try:
                        _ws_send_frame(sock, 0x2, data, sock_lock)
                    except OSError:
                        break
            finally:
                stop.set()
                try:
                    _ws_send_frame(sock, 0x8, b"\x03\xe8", sock_lock)
                except Exception:
                    pass
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except Exception:
                    pass

        t = threading.Thread(target=pty_to_ws, daemon=True, name=f"ws-shell-out:{username}")
        t.start()

        try:
            while not stop.is_set():
                frame = _ws_recv_frame(sock)
                if frame is None:
                    break
                fin, opcode, payload = frame
                if opcode == 0x8:  # close
                    try:
                        _ws_send_frame(sock, 0x8, payload[:2] if payload else b"", sock_lock)
                    except Exception:
                        pass
                    break
                if opcode == 0x9:  # ping → pong
                    try:
                        _ws_send_frame(sock, 0xA, payload, sock_lock)
                    except Exception:
                        break
                    continue
                if opcode == 0xA:  # pong
                    continue
                if opcode == 0x1:  # text — control JSON
                    try:
                        msg = json.loads(payload.decode("utf-8", errors="replace"))
                    except Exception:
                        continue
                    if isinstance(msg, dict) and msg.get("type") == "resize":
                        try:
                            c = max(20, min(int(msg.get("cols", 80)), 500))
                            r = max(5, min(int(msg.get("rows", 24)), 200))
                            fcntl.ioctl(master_fd, termios.TIOCSWINSZ,
                                        struct.pack("HHHH", r, c, 0, 0))
                        except Exception:
                            pass
                    continue
                if opcode == 0x2:  # binary — keystrokes
                    try:
                        os.write(master_fd, payload)
                    except OSError:
                        break
                    continue
                # Unknown opcode → ignore
        finally:
            stop.set()
            try:
                os.kill(pid, signal.SIGHUP)
            except Exception:
                pass
            try:
                os.close(master_fd)
            except Exception:
                pass
            try:
                for _ in range(20):
                    pid_done, _status = os.waitpid(pid, os.WNOHANG)
                    if pid_done:
                        break
                    time.sleep(0.05)
                else:
                    os.kill(pid, signal.SIGKILL)
                    os.waitpid(pid, 0)
            except Exception:
                pass
            t.join(timeout=1.0)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        params = urllib.parse.parse_qs(parsed.query)

        if path == "/login":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            _resp_body = LOGIN_HTML.replace("__PWA_HEAD__", PWA_HEAD).encode()
            self.send_header("Content-Length", str(len(_resp_body)))
            self.end_headers()
            self.wfile.write(_resp_body)
        elif path == "/manifest.webmanifest":
            # Per-user app name (configurable, like the browser tab title). The
            # browser sends the session cookie because the <link> uses
            # crossorigin="use-credentials"; anonymous fetches get the default.
            name = None
            username, _mport = verify_token(get_cookie_token(self.headers))
            if username:
                try:
                    val = self._load_user_settings(username).get("pwaName")
                    if isinstance(val, str):
                        name = val
                except Exception:
                    name = None
            self.send_response(200)
            self.send_header("Content-Type", "application/manifest+json")
            _resp_body = build_pwa_manifest(name).encode()
            self.send_header("Content-Length", str(len(_resp_body)))
            self.end_headers()
            self.wfile.write(_resp_body)
        elif path == "/sw.js":
            self.send_response(200)
            self.send_header("Content-Type", "application/javascript; charset=utf-8")
            # Allow root-scope control even though served from /sw.js.
            self.send_header("Service-Worker-Allowed", "/")
            _resp_body = SW_JS.replace("__APP_VERSION__", APP_VERSION).encode()
            self.send_header("Content-Length", str(len(_resp_body)))
            self.end_headers()
            self.wfile.write(_resp_body)
        elif path == "/offline.html":
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            _resp_body = OFFLINE_HTML.encode()
            self.send_header("Content-Length", str(len(_resp_body)))
            self.end_headers()
            self.wfile.write(_resp_body)
        elif path == "/icon.svg":
            self.send_response(200)
            self.send_header("Content-Type", "image/svg+xml")
            _resp_body = ICON_SVG.encode()
            self.send_header("Content-Length", str(len(_resp_body)))
            self.end_headers()
            self.wfile.write(_resp_body)
        elif path in ("/icon-192.png", "/icon-512.png", "/apple-touch-icon.png"):
            data = {"/icon-192.png": ICON_PNG_192,
                    "/icon-512.png": ICON_PNG_512,
                    "/apple-touch-icon.png": ICON_PNG_180}[path]
            self.send_response(200)
            self.send_header("Content-Type", "image/png")
            _resp_body = data
            self.send_header("Content-Length", str(len(_resp_body)))
            self.end_headers()
            self.wfile.write(_resp_body)
        elif path == "/app":
            # Extract username and port from session
            token = get_cookie_token(self.headers)
            username, port = verify_token(token)
            if not username or not port:
                self.send_response(302)
                self.send_header("Location", "/login")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            # The cookie carries the ttyd port assigned at login. If that ttyd
            # has since died (e.g. the auth service was restarted, which tears
            # down its spawned ssh/ttyd children), serving the SPA would point
            # every terminal iframe at a dead upstream — permanent 502s until
            # the user thinks to log out. Send them to login instead; a fresh
            # login spawns a new ttyd and mints a cookie with the live port.
            if port_is_free(port):
                self.send_response(302)
                self.send_header("Location", "/login")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            # Inject the user's ttyd port into the app HTML
            html = (
                APP_HTML
                .replace("__PWA_HEAD__", PWA_HEAD)
                .replace("__TTYD_PORT__", str(port))
                .replace("__TMUX_SESSION__", TMUX_SESSION)
                .replace("__USERNAME__", username)
                .replace("__COOKIE_NAME__", COOKIE_NAME)
                .replace("__APP_VERSION__", APP_VERSION)
                .replace("__APP_BUILD__", APP_BUILD)
            )
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            _resp_body = html.encode()
            self.send_header("Content-Length", str(len(_resp_body)))
            self.end_headers()
            self.wfile.write(_resp_body)
        elif path == "/api/files/preview/mermaid.js":
            if not self._get_authenticated_user():
                self._send_error(401, "not authenticated")
                return
            asset_path = os.path.join(BASE_DIR, "static", "mermaid.min.js")
            try:
                asset_size = os.path.getsize(asset_path)
                with open(asset_path, "rb") as asset:
                    self.send_response(200)
                    self.send_header("Content-Type", "application/javascript; charset=utf-8")
                    self.send_header("Content-Length", str(asset_size))
                    self.end_headers()
                    shutil.copyfileobj(asset, self.wfile)
            except FileNotFoundError:
                self._send_error(404, "Mermaid asset not found")
        elif path == "/api/term-hook.js":
            token = get_cookie_token(self.headers)
            username, _port = verify_token(token)
            if not username:
                self.send_response(401)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/javascript; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            _resp_body = TERM_HOOK_JS.encode("utf-8")
            self.send_header("Content-Length", str(len(_resp_body)))
            self.end_headers()
            self.wfile.write(_resp_body)
        elif path == "/api/auth":
            token = get_cookie_token(self.headers)
            username, token_port = verify_token(token)
            if not username:
                # Try bearer token (API scripting — no port binding, no /ut/ access)
                auth = self.headers.get("Authorization", "")
                if auth.lower().startswith("bearer "):
                    api_user = _verify_api_token(auth[7:].strip())
                    if api_user:
                        # Bearer tokens cannot authorize /ut/ terminal access
                        if (self.headers.get("X-TTYD-Port") or "").strip():
                            self.send_response(401)
                            self.send_header("Content-Length", "0")
                            self.end_headers()
                            return
                        self.send_response(200)
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                        return
                self.send_response(401)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return

            # Optional authorization for /ut/<port>/ access.
            # nginx passes the requested port in X-TTYD-Port (inherited var from /ut location).
            req_port = (self.headers.get("X-TTYD-Port") or "").strip()
            if req_port:
                try:
                    req_port_i = int(req_port)
                except ValueError:
                    self.send_response(401)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                # Enforce that the cookie is bound to the requested ttyd port.
                if token_port != req_port_i:
                    self.send_response(401)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return

            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif path == "/api/desktop":
            self._handle_desktop_request(params)
        elif path == "/api/help" or path.startswith("/api/help/"):
            self._handle_help_request(path)
        elif path == "/api/files/list":
            self._handle_files_list(params)
        elif path == "/api/files/read":
            self._handle_files_read(params)
        elif path == "/api/files/download":
            self._handle_files_download(params)
        elif path == "/api/quick-commands":
            self._handle_quick_commands_list()
        elif path == "/api/quick-commands/export":
            self._handle_quick_commands_export()
        elif path == "/api/notes":
            self._handle_notes_list()
        elif path == "/api/settings":
            self._handle_settings_get()
        elif path == "/api/tokens":
            self._handle_tokens_list()
        elif path == "/api/shell":
            self._handle_shell_ws(params)
        elif path == "/api/servers":
            self._handle_servers(params)
        elif path == "/api/server-status":
            self._handle_server_status(params)
        else:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        params = urllib.parse.parse_qs(parsed.query)

        if path == "/api/login":
            length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(length)
            try:
                data = json.loads(body)
            except Exception:
                self.send_response(400)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            username = data.get("username", "")
            password = data.get("password", "")
            if authenticate(username, password):
                try:
                    port = spawn_user_ttyd(username, password)
                except Exception:
                    self.send_response(500)
                    self.send_header("Content-Type", "application/json")
                    _resp_body = b'{"ok":false,"error":"terminal startup failed"}'
                    self.send_header("Content-Length", str(len(_resp_body)))
                    self.end_headers()
                    self.wfile.write(_resp_body)
                    return
                token = make_token(username, port)
                self.send_response(200)
                cookie_parts = [
                    f"{COOKIE_NAME}={token}",
                    "Path=/",
                    "HttpOnly",
                    "SameSite=None" if COOKIE_SECURE else "SameSite=Lax",
                    f"Max-Age={SESSION_MAX_AGE}",
                ]
                if COOKIE_SECURE:
                    cookie_parts.append("Secure")
                self.send_header("Set-Cookie", "; ".join(cookie_parts))
                self.send_header("Content-Type", "application/json")
                _resp_body = json.dumps({"ok": True, "port": port}).encode()
                self.send_header("Content-Length", str(len(_resp_body)))
                self.end_headers()
                self.wfile.write(_resp_body)
            else:
                self.send_response(401)
                self.send_header("Content-Type", "application/json")
                _resp_body = b'{"ok":false,"error":"invalid username or password"}'
                self.send_header("Content-Length", str(len(_resp_body)))
                self.end_headers()
                self.wfile.write(_resp_body)
        elif path == "/api/files/upload":
            self._handle_files_upload(params)
        elif path == "/api/files/write":
            self._handle_files_write()
        elif path == "/api/files/mkdir":
            self._handle_files_mkdir()
        elif path == "/api/files/delete":
            self._handle_files_delete()
        elif path == "/api/files/rename":
            self._handle_files_rename()
        elif path == "/api/quick-commands":
            self._handle_quick_commands_action()
        elif path == "/api/quick-commands/import":
            self._handle_quick_commands_import()
        elif path == "/api/quick-commands/sync":
            self._handle_quick_commands_sync()
        elif path == "/api/notes":
            self._handle_notes_action()
        elif path == "/api/transcribe":
            self._handle_voice_transcription()
        elif path == "/api/settings":
            self._handle_settings_set()
        elif path == "/api/tokens":
            self._handle_tokens_create()
        elif path == "/api/tokens/revoke":
            self._handle_tokens_revoke()
        elif path == "/api/exec":
            self._handle_exec()
        elif path == "/api/remote-tab":
            self._handle_remote_tab()
        else:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()


if __name__ == "__main__":
    # ThreadingHTTPServer so a long-running /api/shell session (which holds
    # the connection open for the entire interactive shell) doesn't block
    # other requests. Daemon threads exit when the main process does.
    server = http.server.ThreadingHTTPServer(("127.0.0.1", PORT), AuthHandler)
    server.daemon_threads = True
    print(f"Auth service running on http://127.0.0.1:{PORT}")
    threading.Thread(
        target=preload_voice_transcription_model,
        name="voice-model-preload",
        daemon=True,
    ).start()
    server.serve_forever()
AUTHEOF

  cat > "${auth_dir}/commands-repo.py" <<'COMMANDSREPOEOF'
#!/usr/bin/env python3
"""Validate, display, initialize, and merge the shared quick-command repository."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, NoReturn


REPOSITORY_KIND = "micsapp-webterminal-commands"
COMMAND_ID_RE = re.compile(r"^[a-f0-9]{12}$")
MAX_COMMANDS = 10_000


def fail(message: str) -> NoReturn:
    raise SystemExit(f"commands-repo: {message}")


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def normalized_name(value: str) -> str:
    return " ".join(value.strip().casefold().split())


def normalize_tags(value: Any) -> str:
    if isinstance(value, list):
        return ",".join(str(tag).strip() for tag in value if str(tag).strip())
    if value is None:
        return ""
    return str(value).strip()


def valid_timestamp(value: Any) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else 0


def canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def generated_id(command: dict[str, Any], used: set[str]) -> str:
    seed = canonical_json({
        "name": normalized_name(command["name"]),
        "command": command["command"],
        "tags": command["tags"],
    })
    attempt = 0
    while True:
        suffix = "" if attempt == 0 else f"\0{attempt}"
        candidate = hashlib.sha256((seed + suffix).encode("utf-8")).hexdigest()[:12]
        if candidate not in used:
            return candidate
        attempt += 1


def normalize_command(raw: Any, *, used_ids: set[str], require_valid_id: bool) -> dict[str, Any]:
    if not isinstance(raw, dict):
        fail("every command must be a JSON object")
    name = raw.get("name")
    command_text = raw.get("command")
    if not isinstance(name, str) or not name.strip():
        fail("every command must have a non-empty string name")
    if not isinstance(command_text, str) or not command_text.strip():
        fail("every command must have a non-empty string command")

    result = dict(raw)
    result["name"] = name.strip()
    result["command"] = command_text
    result["tags"] = normalize_tags(raw.get("tags", ""))
    result["created"] = valid_timestamp(raw.get("created"))
    result["updated"] = valid_timestamp(raw.get("updated"))

    command_id = raw.get("id")
    command_id = command_id.strip().lower() if isinstance(command_id, str) else ""
    if require_valid_id and not COMMAND_ID_RE.fullmatch(command_id):
        fail(f"invalid command id for {result['name']!r}")
    if not COMMAND_ID_RE.fullmatch(command_id) or command_id in used_ids:
        if require_valid_id and command_id in used_ids:
            fail(f"duplicate command id: {command_id}")
        command_id = generated_id(result, used_ids)
    result["id"] = command_id
    used_ids.add(command_id)
    return result


def normalize_commands(raw_commands: Any, *, remote: bool) -> list[dict[str, Any]]:
    if not isinstance(raw_commands, list):
        fail("commands must be a JSON array")
    if len(raw_commands) > MAX_COMMANDS:
        fail(f"repository exceeds the {MAX_COMMANDS} command limit")
    used_ids: set[str] = set()
    return [
        normalize_command(raw, used_ids=used_ids, require_valid_id=remote)
        for raw in raw_commands
    ]


def load_repository(path: Path) -> dict[str, Any]:
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        fail(f"cannot read {path}: {exc}")
    if not isinstance(document, dict):
        fail("repository root must be a JSON object")
    if document.get("kind") != REPOSITORY_KIND:
        fail(f"unexpected repository kind (expected {REPOSITORY_KIND})")
    schema_version = document.get("schema_version")
    revision = document.get("revision")
    if not isinstance(schema_version, int) or isinstance(schema_version, bool) or schema_version < 1:
        fail("repository schema_version must be a positive integer")
    if not isinstance(revision, int) or isinstance(revision, bool) or revision < 0:
        fail("repository revision must be a non-negative integer")
    normalized = dict(document)
    normalized["commands"] = normalize_commands(document.get("commands"), remote=True)
    return normalized


def load_local(path: Path) -> list[dict[str, Any]]:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        fail(f"cannot read local commands {path}: {exc}")
    return normalize_commands(raw, remote=False)


def editable_signature(command: dict[str, Any]) -> str:
    return canonical_json({key: command.get(key) for key in ("name", "command", "tags")})


def merge_entry(shared: dict[str, Any], incoming: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    shared_updated = shared.get("updated", 0)
    incoming_updated = incoming.get("updated", 0)
    if incoming_updated > shared_updated:
        winner, loser = incoming, shared
    elif incoming_updated < shared_updated:
        winner, loser = shared, incoming
    elif editable_signature(incoming) > editable_signature(shared):
        winner, loser = incoming, shared
    else:
        winner, loser = shared, incoming

    merged = dict(loser)
    merged.update(winner)
    merged["id"] = shared["id"]
    created_values = [value for value in (shared.get("created", 0), incoming.get("created", 0)) if value > 0]
    merged["created"] = min(created_values) if created_values else 0
    merged["updated"] = max(shared_updated, incoming_updated)
    return merged, editable_signature(shared) != editable_signature(incoming)


def merge_collections(
    remote_commands: list[dict[str, Any]], local_commands: list[dict[str, Any]]
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    stats = {"added_local": 0, "added_remote": 0, "updated": 0, "deduplicated": 0}
    merged: list[dict[str, Any]] = []
    by_id: dict[str, int] = {}
    by_name: dict[str, int] = {}
    for command in remote_commands:
        name_key = normalized_name(command["name"])
        index = by_name.get(name_key)
        if index is None:
            index = len(merged)
            merged.append(dict(command))
            by_id[command["id"]] = index
            by_name[name_key] = index
            continue
        shared = merged[index]
        combined, fields_differ = merge_entry(shared, command)
        merged[index] = combined
        by_id[combined["id"]] = index
        by_name[normalized_name(combined["name"])] = index
        stats["deduplicated"] += 1
        if fields_differ:
            stats["updated"] += 1

    remote_ids = set(by_id)
    local_match_ids: set[str] = set()

    for incoming in local_commands:
        name_key = normalized_name(incoming["name"])
        index = by_id.get(incoming["id"])
        name_matched = False
        if index is None:
            index = by_name.get(name_key)
            name_matched = index is not None
        if index is None:
            command = dict(incoming)
            if command["id"] in by_id:
                command["id"] = generated_id(command, set(by_id))
            index = len(merged)
            merged.append(command)
            by_id[command["id"]] = index
            by_name[name_key] = index
            stats["added_remote"] += 1
            local_match_ids.add(command["id"])
            continue

        shared = merged[index]
        if name_matched and shared["id"] != incoming["id"]:
            stats["deduplicated"] += 1
        combined, fields_differ = merge_entry(shared, incoming)
        old_name_key = normalized_name(shared["name"])
        merged[index] = combined
        by_id[combined["id"]] = index
        if by_name.get(old_name_key) == index and old_name_key != normalized_name(combined["name"]):
            del by_name[old_name_key]
        by_name[normalized_name(combined["name"])] = index
        local_match_ids.add(combined["id"])
        if fields_differ:
            stats["updated"] += 1

    stats["added_local"] = len(remote_ids - local_match_ids)
    unique: list[dict[str, Any]] = []
    unique_by_name: dict[str, int] = {}
    for command in merged:
        name_key = normalized_name(command["name"])
        index = unique_by_name.get(name_key)
        if index is None:
            unique_by_name[name_key] = len(unique)
            unique.append(command)
            continue
        combined, fields_differ = merge_entry(unique[index], command)
        unique[index] = combined
        stats["deduplicated"] += 1
        if fields_differ:
            stats["updated"] += 1

    merged = unique
    merged.sort(key=lambda command: (normalized_name(command["name"]), command["id"]))
    return merged, stats


def write_json(path: Path, value: Any) -> None:
    try:
        path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    except OSError as exc:
        fail(f"cannot write {path}: {exc}")


def command_init(args: argparse.Namespace) -> None:
    document = {
        "kind": REPOSITORY_KIND,
        "schema_version": 1,
        "revision": 0,
        "updated_at": utc_now(),
        "commands": [],
    }
    write_json(args.output, document)
    print(canonical_json({"ok": True, "revision": 0, "total": 0}))


def command_show(args: argparse.Namespace) -> None:
    document = load_repository(args.input)
    print(f"Kind:      {document['kind']}")
    print(f"Schema:    {document['schema_version']}")
    print(f"Revision:  {document['revision']}")
    print(f"Commands:  {len(document['commands'])}")
    if document["commands"]:
        print()
        print(f"  {'ID':<12}  {'NAME':<32} TAGS")
        print(f"  {'-' * 12}  {'-' * 32} {'-' * 24}")
        for command in document["commands"]:
            print(f"  {command['id']:<12}  {command['name'][:32]:<32} {command['tags']}")


def command_merge(args: argparse.Namespace) -> None:
    document = load_repository(args.remote)
    local_commands = load_local(args.local)
    merged, stats = merge_collections(document["commands"], local_commands)

    remote_changed = canonical_json(merged) != canonical_json(document["commands"])
    local_changed = canonical_json(merged) != canonical_json(local_commands)
    output_document = dict(document)
    output_document["commands"] = merged
    if remote_changed:
        output_document["schema_version"] = max(1, document["schema_version"])
        output_document["revision"] = document["revision"] + 1
        output_document["updated_at"] = utc_now()

    write_json(args.remote_output, output_document)
    write_json(args.local_output, merged)
    metadata = {
        "ok": True,
        "mode": "merge",
        **stats,
        "total": len(merged),
        "revision": output_document["revision"],
        "remote_changed": remote_changed,
        "local_changed": local_changed,
        "changed": remote_changed or local_changed,
    }
    print(canonical_json(metadata))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    init_parser = subparsers.add_parser("init", help="create an empty commands repository")
    init_parser.add_argument("output", type=Path)
    init_parser.set_defaults(handler=command_init)

    show_parser = subparsers.add_parser("show", help="display a commands repository")
    show_parser.add_argument("input", type=Path)
    show_parser.set_defaults(handler=command_show)

    merge_parser = subparsers.add_parser("merge", help="merge remote and local commands")
    merge_parser.add_argument("remote", type=Path)
    merge_parser.add_argument("local", type=Path)
    merge_parser.add_argument("remote_output", type=Path)
    merge_parser.add_argument("local_output", type=Path)
    merge_parser.set_defaults(handler=command_merge)
    return parser


def main() -> None:
    args = build_parser().parse_args()
    args.handler(args)


if __name__ == "__main__":
    main()
COMMANDSREPOEOF
  chmod +x "${auth_dir}/commands-repo.py"

  # Replace the ttyd path placeholder with the resolved path
  if is_macos; then
    sed -i '' "s|TTYD_PATH_PLACEHOLDER|${ttyd_path}|g" "${auth_dir}/auth.py"
  else
    sed -i "s|TTYD_PATH_PLACEHOLDER|${ttyd_path}|g" "${auth_dir}/auth.py"
  fi

  chmod +x "${auth_dir}/auth.py"
  say "Deployed auth service: ${auth_dir}/auth.py"
  say "  ttyd path baked in: ${ttyd_path}"
}

start_auth_service() {
  local auth_port="$1"

  say ""
  say "=== Starting auth service ==="

  # Kill any existing process on the auth port
  local pids
  pids="$(lsof -ti:"${auth_port}" 2>/dev/null || true)"
  if [ -n "$pids" ]; then
    say "Killing existing process on port ${auth_port}..."
    echo "$pids" | xargs kill -9 2>/dev/null || true
    sleep 1
  fi

  local log_file
  if is_macos; then
    mkdir -p "$HOME/Library/Logs"
    log_file="$HOME/Library/Logs/ttyd-auth.log"
  else
    log_file="$AUTH_DIR/auth.log"
  fi

  env AUTH_PORT="$auth_port" \
    ${WT_TTYD_START_PORT:+TTYD_START_PORT="$WT_TTYD_START_PORT"} \
    ${WT_TMUX_SESSION:+TMUX_SESSION="$WT_TMUX_SESSION"} \
    python3 "$AUTH_DIR/auth.py" > "$log_file" 2>&1 &
  local pid=$!
  sleep 2

  if kill -0 "$pid" 2>/dev/null; then
    say "Auth service started (PID: $pid) on port ${auth_port}"
    say "  Log: $log_file"
  else
    err "Auth service failed to start. Check log: $log_file"
    return 1
  fi
}

install_auth_plist() {
  local auth_port="$1"

  say "Installing auth service as macOS LaunchAgent..."
  local plist="$HOME/Library/LaunchAgents/com.ttyd-auth.plist"
  local log_dir="$HOME/Library/Logs"
  mkdir -p "$log_dir"

  cat > "$plist" <<PLISTEOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.ttyd-auth</string>
    <key>ProgramArguments</key>
    <array>
        <string>$(command -v python3)</string>
        <string>$AUTH_DIR/auth.py</string>
    </array>
    <key>EnvironmentVariables</key>
    <dict>
        <key>AUTH_PORT</key>
        <string>${auth_port}</string>${WT_TTYD_START_PORT:+
        <key>TTYD_START_PORT</key>
        <string>${WT_TTYD_START_PORT}</string>}${WT_TMUX_SESSION:+
        <key>TMUX_SESSION</key>
        <string>${WT_TMUX_SESSION}</string>}
    </dict>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>${log_dir}/ttyd-auth.log</string>
    <key>StandardErrorPath</key>
    <string>${log_dir}/ttyd-auth.log</string>
</dict>
</plist>
PLISTEOF

  launchctl unload "$plist" 2>/dev/null || true
  launchctl load "$plist"
  say "Auth service LaunchAgent installed: $plist"
}

install_auth_systemd() {
  local auth_port="$1"

  # Optional isolation env (set when a co-located webterminal was detected or
  # the user passed --tmux-session / --ttyd-start-port).
  local extra_env=""
  [ -n "${WT_TTYD_START_PORT:-}" ] && extra_env="${extra_env}Environment=TTYD_START_PORT=${WT_TTYD_START_PORT}"$'\n'
  [ -n "${WT_TMUX_SESSION:-}" ] && extra_env="${extra_env}Environment=TMUX_SESSION=${WT_TMUX_SESSION}"$'\n'

  if pidof systemd >/dev/null 2>&1; then
    say "Installing auth service as systemd user service..."
    local svc_dir="$HOME/.config/systemd/user"
    mkdir -p "$svc_dir"

    cat > "${svc_dir}/ttyd-auth.service" <<SVCEOF
[Unit]
Description=ttyd web terminal auth service
After=network.target

[Service]
Type=simple
Environment=AUTH_PORT=${auth_port}
${extra_env}ExecStart=$(command -v python3) $AUTH_DIR/auth.py
Restart=on-failure
RestartSec=5

[Install]
WantedBy=default.target
SVCEOF

    systemctl --user daemon-reload
    systemctl --user enable --now ttyd-auth.service
    say "Auth service systemd unit installed: ${svc_dir}/ttyd-auth.service"
  else
    # WSL2 or non-systemd: start auth directly in background
    say "Starting auth service in background (no systemd)..."
    local auth_py="$AUTH_DIR/auth.py"
    local auth_log="$AUTH_DIR/auth.log"
    env AUTH_PORT="$auth_port" \
      ${WT_TTYD_START_PORT:+TTYD_START_PORT="$WT_TTYD_START_PORT"} \
      ${WT_TMUX_SESSION:+TMUX_SESSION="$WT_TMUX_SESSION"} \
      nohup python3 "$auth_py" >> "$auth_log" 2>&1 &
    say "Auth service started (pid: $!), log: $auth_log"
  fi
}

# ─── Existing-webterminal detection ─────────────────────────────────────────────

# Chosen isolation settings for this install (empty = use auth.py defaults).
# Populated from --tmux-session/--ttyd-start-port or auto-picked on detection.
WT_TMUX_SESSION=""
WT_TTYD_START_PORT=""

# Detect webterminals already running on this host — INCLUDING ones inside Docker
# containers. A containerized webterminal SSHes into the host and spawns its ttyd
# on the host, so both host and container deployments appear as host ttyd
# processes carrying this project's signature (ttyd ... -i 127.0.0.1 ... tmux).
# Crucially it distinguishes a FOREIGN deployment (another directory, or a
# container) from a previous install of THIS directory: re-running the installer
# to upgrade in place must not auto-isolate, or the user's tabs would move to a
# fresh tmux session and their running windows would appear to vanish.
# Sets globals: WT_DETECTED, WT_FOREIGN, WT_USED_PORTS, WT_USED_SESSIONS,
# WT_DETECT_REPORT, WT_OWN_TMUX_SESSION, WT_OWN_TTYD_START_PORT.
detect_existing_webterminals() {
  WT_DETECTED=false
  WT_FOREIGN=false
  WT_USED_PORTS=""
  WT_USED_SESSIONS=""
  WT_DETECT_REPORT=""
  WT_OWN_TMUX_SESSION=""
  WT_OWN_TTYD_START_PORT=""

  local own_dir own_found=false
  own_dir="$(readlink -f "$AUTH_DIR" 2>/dev/null || printf '%s' "$AUTH_DIR")"

  # 1. Running auth.py processes on the host. One whose script lives outside this
  #    install dir is a genuinely different deployment; one inside it is just the
  #    copy we are about to replace.
  if command -v pgrep >/dev/null 2>&1; then
    local apid acmd apath
    while read -r apid acmd; do
      [ -n "$acmd" ] || continue
      apath="$(printf '%s' "$acmd" | grep -oE '[^ ]*auth\.py' | head -1)"
      [ -n "$apath" ] || continue
      case "$apath" in
        /*) ;;
        *) apath="$(readlink -f "/proc/${apid}/cwd" 2>/dev/null)/${apath}" ;;
      esac
      apath="$(readlink -f "$apath" 2>/dev/null || printf '%s' "$apath")"
      WT_DETECTED=true
      case "$apath" in
        "$own_dir"/*)
          own_found=true
          WT_DETECT_REPORT="${WT_DETECT_REPORT}  - a previous install of THIS deployment (${apath})\n" ;;
        *)
          WT_FOREIGN=true
          WT_DETECT_REPORT="${WT_DETECT_REPORT}  - a different auth.py deployment (${apath})\n" ;;
      esac
    done < <(pgrep -af 'auth\.py' 2>/dev/null)
  fi

  # 2. An existing auth systemd unit (system or --user). If it points at this same
  #    directory it is ours — inherit its isolation settings rather than resetting
  #    them to the defaults on reinstall.
  local unit_file
  for unit_file in "/etc/systemd/system/ttyd-auth.service" "${HOME}/.config/systemd/user/ttyd-auth.service"; do
    [ -f "$unit_file" ] || continue
    WT_DETECTED=true
    if grep -qF "${own_dir}/auth.py" "$unit_file" 2>/dev/null; then
      own_found=true
      WT_DETECT_REPORT="${WT_DETECT_REPORT}  - previous unit for THIS deployment (${unit_file})\n"
      [ -n "$WT_OWN_TMUX_SESSION" ] || WT_OWN_TMUX_SESSION="$(sed -n 's/^Environment=TMUX_SESSION=//p' "$unit_file" | head -1)"
      [ -n "$WT_OWN_TTYD_START_PORT" ] || WT_OWN_TTYD_START_PORT="$(sed -n 's/^Environment=TTYD_START_PORT=//p' "$unit_file" | head -1)"
    else
      WT_FOREIGN=true
      WT_DETECT_REPORT="${WT_DETECT_REPORT}  - ttyd-auth.service from a different deployment (${unit_file})\n"
    fi
  done

  # Our own tmux session name, now that the unit (if any) has been read. Any ttyd
  # on a DIFFERENT session belongs to someone else — even if that deployment's
  # auth.py is currently stopped, its ttyd processes and ports are still live and
  # would collide with ours.
  local own_sess="$WT_OWN_TMUX_SESSION"
  [ -n "$own_sess" ] || { [ "$own_found" = true ] && own_sess="main"; }

  # 3. Host ttyd processes matching the webterminal signature (covers host AND
  #    containerized deployments, since the latter spawn ttyd on the host).
  if command -v pgrep >/dev/null 2>&1; then
    local line port sess foreign_sess=""
    while IFS= read -r line; do
      [ -n "$line" ] || continue
      port="$(printf '%s' "$line" | grep -oE -- '-p [0-9]+' | head -1 | awk '{print $2}')"
      # session name: new code embeds 'S=NAME;'; older code uses '-t NAME'/'-s NAME'
      sess="$(printf '%s' "$line" | grep -oE 'S=[A-Za-z0-9_.-]+' | head -1 | cut -d= -f2)"
      [ -n "$sess" ] || sess="$(printf '%s' "$line" | grep -oE -- '-[ts] [A-Za-z0-9_.-]+' | head -1 | awk '{print $2}')"
      [ -n "$port" ] && WT_USED_PORTS="$WT_USED_PORTS $port"
      [ -n "$sess" ] && WT_USED_SESSIONS="$WT_USED_SESSIONS $sess"
      if [ -n "$sess" ] && [ "$sess" != "$own_sess" ]; then
        WT_FOREIGN=true
        foreign_sess="$foreign_sess $sess"
      fi
      WT_DETECTED=true
    done < <(pgrep -af 'ttyd' 2>/dev/null | grep -- '-i 127.0.0.1' | grep -F 'tmux')
    if [ -n "$WT_USED_PORTS" ] || [ -n "$WT_USED_SESSIONS" ]; then
      local _rports _rsess
      _rports="$(echo $WT_USED_PORTS | tr ' ' '\n' | sort -un | paste -sd, -)"
      _rsess="$(echo $WT_USED_SESSIONS | tr ' ' '\n' | sort -u | paste -sd, -)"
      WT_DETECT_REPORT="${WT_DETECT_REPORT}  - host ttyd processes (ports: ${_rports:-none}; tmux sessions: ${_rsess:-none})\n"
    fi
    if [ -n "$foreign_sess" ]; then
      WT_DETECT_REPORT="${WT_DETECT_REPORT}    -> not ours: tmux session(s)$(echo $foreign_sess | tr ' ' '\n' | sort -u | paste -sd, - | sed 's/^/ /')\n"
    fi
  fi

  # 4. Webterminals running inside Docker containers. `docker top` reads the
  #    process list from the host side, so it works without exec'ing inside.
  #    A container is always a separate deployment, so this is always foreign.
  if command -v docker >/dev/null 2>&1; then
    local cid cname
    for cid in $(docker ps -q 2>/dev/null); do
      if docker top "$cid" 2>/dev/null | grep -q '[a]uth\.py'; then
        cname="$(docker inspect -f '{{.Name}}' "$cid" 2>/dev/null | sed 's#^/##')"
        WT_DETECTED=true
        WT_FOREIGN=true
        WT_DETECT_REPORT="${WT_DETECT_REPORT}  - docker container '${cname:-$cid}' running auth.py (webterminal)\n"
      fi
    done
  fi
}

# ─── Main ──────────────────────────────────────────────────────────────────────

main() {
  local name="" hostname="" service=""
  local cfg="$HOME/.cloudflared/config.yml"
  local creds=""
  local replace_config=false no_dns=false run_fg=false install_service=false yes=false
  local web_terminal=false ssh_tunnel=false ssh_hostname=""
  local nginx_port="7680" auth_port="7682"

  while [ "$#" -gt 0 ]; do
    case "$1" in
      --name) name="$2"; shift 2;;
      --hostname) hostname="$2"; shift 2;;
      --service) service="$2"; shift 2;;
      --credentials) creds="$2"; shift 2;;
      --config) cfg="$2"; shift 2;;
      --replace-config) replace_config=true; shift;;
      --no-dns) no_dns=true; shift;;
      --run-foreground) run_fg=true; shift;;
      --install-service) install_service=true; shift;;
      --web-terminal) web_terminal=true; shift;;
      --ssh-tunnel) ssh_tunnel=true; shift;;
      --nginx-port) nginx_port="$2"; shift 2;;
      --auth-port) auth_port="$2"; shift 2;;
      --tmux-session) WT_TMUX_SESSION="$2"; shift 2;;
      --ttyd-start-port) WT_TTYD_START_PORT="$2"; shift 2;;
      --yes) yes=true; shift;;
      -h|--help) usage; exit 0;;
      *) err "Unknown option: $1"; usage; exit 2;;
    esac
  done

  # When --web-terminal, service defaults to nginx port and is not required from CLI
  if [ "$web_terminal" = true ]; then
    service="http://localhost:${nginx_port}"
  fi

  if [ -z "$name" ] || [ -z "$hostname" ]; then
    err "Missing required args. --name and --hostname are required."
    usage
    exit 2
  fi
  if [ -z "$service" ]; then
    err "Missing --service. Provide a local service URL or use --web-terminal."
    usage
    exit 2
  fi

  validate_hostname "$hostname"

  if [ "$ssh_tunnel" = true ]; then
    ssh_hostname="$(derive_ssh_hostname "$name" "$hostname")"
    say "Derived SSH tunnel hostname: $ssh_hostname"
  fi

  need_cmd curl
  install_cloudflared
  cloudflared --version

  ensure_auth

  say "Checking existing tunnels..."
  cloudflared tunnel list || true

  if cloudflared tunnel list 2>/dev/null | awk '{print $2}' | grep -qx "$name"; then
    say "Tunnel already exists: $name (will reuse)"
  else
    say "Creating tunnel: $name"
    cloudflared tunnel create "$name"
  fi

  if [ -z "$creds" ]; then
    tid="$(cloudflared tunnel list 2>/dev/null | awk -v n="$name" '$2==n {print $1}' | head -n1 || true)"
    if [ -n "$tid" ] && [ -f "$HOME/.cloudflared/${tid}.json" ]; then
      creds="$HOME/.cloudflared/${tid}.json"
    fi
  fi

  if [ -z "$creds" ] || [ ! -f "$creds" ]; then
    err "Could not auto-detect credentials JSON."
    err "Look for ~/.cloudflared/<TUNNEL_ID>.json and re-run with --credentials <file>"
    exit 1
  fi

  write_or_merge_config "$name" "$hostname" "$service" "$cfg" "$creds" "$replace_config"

  if [ "$ssh_tunnel" = true ]; then
    write_or_merge_config "$name" "$ssh_hostname" "ssh://localhost:22" "$cfg" "$creds" false
  fi

  if [ "$no_dns" = false ]; then
    local route_tunnel="$name"
    [ -n "${tid:-}" ] && route_tunnel="$tid"
    say "Creating DNS route (CNAME) in Cloudflare: $hostname -> tunnel $name"
    ensure_dns_route "$route_tunnel" "$hostname"
    if [ "$ssh_tunnel" = true ]; then
      say "Creating SSH DNS route (CNAME) in Cloudflare: $ssh_hostname -> tunnel $name"
      ensure_dns_route "$route_tunnel" "$ssh_hostname" true
    fi
  else
    say "Skipping DNS routes (--no-dns)."
  fi

  # ── Web Terminal Setup ──
  if [ "$web_terminal" = true ]; then
    # Detect any existing webterminal (host or in a Docker container) that would
    # share this host's tmux session / ttyd port range, and auto-pick disjoint
    # values so the two don't clobber each other's windows or ports.
    detect_existing_webterminals
    if [ "$WT_DETECTED" = true ]; then
      say ""
      say "[detect] Found existing webterminal(s) on this host:"
      printf "%b" "$WT_DETECT_REPORT"
    fi
    if [ "$WT_DETECTED" = true ] && [ "$WT_FOREIGN" = false ]; then
      # Only a previous install of THIS deployment — an in-place upgrade. Do NOT
      # auto-isolate: moving the tmux session would orphan the user's windows.
      # Carry forward whatever isolation the existing unit already had.
      [ -n "$WT_TMUX_SESSION" ] || WT_TMUX_SESSION="$WT_OWN_TMUX_SESSION"
      [ -n "$WT_TTYD_START_PORT" ] || WT_TTYD_START_PORT="$WT_OWN_TTYD_START_PORT"
      say "[keep]  In-place upgrade of this deployment — keeping TMUX_SESSION=${WT_TMUX_SESSION:-main(default)}  TTYD_START_PORT=${WT_TTYD_START_PORT:-7700(default)}"
      say ""
    elif [ "$WT_FOREIGN" = true ]; then
      # A different deployment shares this host. Isolate — but if THIS deployment
      # already had isolation settings, keep them: they are already disjoint, and
      # changing them would orphan the user's existing tmux windows.
      [ -n "$WT_TMUX_SESSION" ] || WT_TMUX_SESSION="$WT_OWN_TMUX_SESSION"
      [ -n "$WT_TTYD_START_PORT" ] || WT_TTYD_START_PORT="$WT_OWN_TTYD_START_PORT"
      if [ -z "$WT_TMUX_SESSION" ]; then
        WT_TMUX_SESSION="main-$(printf '%s' "$name" | tr -c 'A-Za-z0-9_-' '-')"
      fi
      if [ -z "$WT_TTYD_START_PORT" ]; then
        local _maxp=7699 _p
        for _p in $WT_USED_PORTS; do
          [ "$_p" -gt "$_maxp" ] 2>/dev/null && _maxp="$_p"
        done
        WT_TTYD_START_PORT=$(( (_maxp / 100 + 1) * 100 ))
        [ "$WT_TTYD_START_PORT" -lt 7900 ] && WT_TTYD_START_PORT=7900
      fi
      say "[auto]  Using TMUX_SESSION=${WT_TMUX_SESSION}  TTYD_START_PORT=${WT_TTYD_START_PORT}"
      say "        (override with --tmux-session / --ttyd-start-port)"
      say ""
    elif [ -n "$WT_TMUX_SESSION" ] || [ -n "$WT_TTYD_START_PORT" ]; then
      say "[config] TMUX_SESSION=${WT_TMUX_SESSION:-main(default)}  TTYD_START_PORT=${WT_TTYD_START_PORT:-7700(default)}"
    fi

    install_web_terminal_deps
    enable_ssh_server
    deploy_auth_service "$auth_port"
    configure_nginx "$hostname" "$nginx_port" "$auth_port"
    start_auth_service "$auth_port"
  elif [ "$ssh_tunnel" = true ]; then
    enable_ssh_server
  fi

  if [ "$run_fg" = true ]; then
    say "Running tunnel in foreground for testing. Visit: https://$hostname"
    say "Press Ctrl+C to stop when verified."
    cloudflared tunnel --config "$cfg" run "$name"
  fi

  if [ "$install_service" = true ]; then
    say ""
    say "=== Installing persistent services ==="

    # --- cloudflared service ---
    say "Installing cloudflared as a service..."
    if is_macos; then
      cloudflared --config "$cfg" service install

      # macOS: fix broken plist missing "tunnel run" arguments
      local plist="$HOME/Library/LaunchAgents/com.cloudflare.cloudflared.plist"
      if [ -f "$plist" ]; then
        if ! /usr/libexec/PlistBuddy -c "Print :ProgramArguments" "$plist" 2>/dev/null | grep -q "tunnel"; then
          say "Fixing plist: adding 'tunnel run' to ProgramArguments..."
          /usr/libexec/PlistBuddy -c "Add :ProgramArguments:1 string tunnel" "$plist"
          /usr/libexec/PlistBuddy -c "Add :ProgramArguments:2 string run" "$plist"
          launchctl unload "$plist" 2>/dev/null || true
          launchctl load "$plist"
          say "Plist fixed and service reloaded: $plist"
        else
          say "Plist already has 'tunnel run' arguments. No fix needed."
        fi
      else
        say "Warning: expected plist not found at $plist"
      fi
    else
      if pidof systemd >/dev/null 2>&1; then
        install_cloudflared_systemd_service "$name" "$cfg"
      else
        say "No systemd detected (WSL2?). Starting cloudflared in background..."
        local cf_log="${AUTH_DIR}/cloudflared.log"
        sudo nohup cloudflared tunnel --config "$cfg" run "$name" >> "$cf_log" 2>&1 &
        say "Linux: cloudflared started (pid: $!), log: $cf_log"
      fi
    fi

    # --- auth service (only with --web-terminal) ---
    if [ "$web_terminal" = true ]; then
      if is_macos; then
        install_auth_plist "$auth_port"
      else
        install_auth_systemd "$auth_port"
      fi
    fi
  fi

  # ── Summary ──
  cat <<EOF

=======================================
Cloudflare Tunnel Setup Complete
  Tunnel name:   $name
  Local service: $service
  Public URL:    https://$hostname
  Config file:   $cfg
  Credentials:   $creds
EOF

  if [ "$ssh_tunnel" = true ]; then
    cat <<EOF

SSH Tunnel Setup
  SSH hostname:  ${ssh_hostname}
  SSH origin:    ssh://localhost:22
  Client alias:  ssh ${hostname}
  Server-list fields:
    "hostname": "${hostname}"
    "web_hostname": "${hostname}"
    "ssh_hostname": "${ssh_hostname}"
EOF
  fi

  if [ "$web_terminal" = true ]; then
    local conf_dir
    conf_dir="$(get_nginx_conf_dir)"
    cat <<EOF

Web Terminal Setup
  Auth service:  http://127.0.0.1:${auth_port} (${AUTH_DIR}/auth.py)
  nginx config:  ${conf_dir}/${hostname}.conf
  nginx port:    ${nginx_port}
  ttyd ports:    ${WT_TTYD_START_PORT:-7700}+ (per-user, dynamic)
  tmux session:  ${WT_TMUX_SESSION:-main}
  Login URL:     https://${hostname}
=======================================
EOF
  else
    say "======================================="
  fi

  # ── Ensure tunnel is running ──
  # If neither --run-foreground nor --install-service was used, the tunnel
  # won't be running. Start it in a tmux session so the user doesn't hit
  # error 1033 (tunnel not connected).
  if [ "$run_fg" = false ] && [ "$install_service" = false ]; then
    if ! tunnel_has_active_connections "$name"; then
      say ""
      say "Starting tunnel in tmux session 'cloudflared'..."
      need_cmd tmux
      local cf_log="${AUTH_DIR}/cloudflared.log"
      if tmux has-session -t cloudflared 2>/dev/null; then
        tmux kill-session -t cloudflared 2>/dev/null || true
        sleep 1
      fi
      local q_cfg q_name q_log
      printf -v q_cfg '%q' "$cfg"
      printf -v q_name '%q' "$name"
      printf -v q_log '%q' "$cf_log"
      tmux new-session -d -s cloudflared \
        "cloudflared tunnel --config ${q_cfg} run ${q_name} 2>&1 | tee -a ${q_log}"

      # Wait for tunnel to connect (up to 15s).
      say "Waiting for tunnel to connect..."
      local _i _connected=false
      for _i in $(seq 1 30); do
        if tunnel_has_active_connections "$name"; then
          _connected=true
          break
        fi
        sleep 0.5
      done

      if $_connected; then
        say "Tunnel '${name}' is connected and serving https://${hostname}"
      else
        err "Tunnel '${name}' did not connect. Check log: ${cf_log}"
      fi
    else
      say ""
      say "Tunnel '${name}' already has an active connector."
    fi
  fi
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
