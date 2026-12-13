# Web Terminal User Manual

A browser-based multi-tenant terminal with file management, split panes, themes, and remote desktop access.

---

## Login

Enter your username and password to sign in. Each user gets an isolated shell session running under their own system account.

![Login Page](images/login.png)

---

## Main Interface

After login you land on the terminal with a toolbar at the top and a tab bar below it.

![Main Terminal](images/main-terminal.png)

### Toolbar

The toolbar provides quick access to all features:

![Toolbar](images/toolbar.png)

| Button | Description |
|--------|-------------|
| **+ New Tab** | Open a local terminal tab |
| **New Tab ▾** | Choose **Web Terminal** or **SSH Session** for a configured remote server |
| **Split Right / Split Down** | Split the view into side-by-side or stacked panes |
| **A- / A+** | Decrease / increase font size (current size shown between them) |
| **Commands** | Open the quick commands library |
| **☰ Sessions** | List every live session, attach/tile them, or send a command to them |
| **Files** | Toggle the file browser sidebar |
| **Settings** | Terminal settings (font, cursor, scrollback) |
| **Themes** | Color theme picker |
| **Fullscreen** | Enter browser fullscreen mode |
| **Desktop** | Open a remote desktop (VNC) tab |
| **Reconnect** | Reconnect the current terminal session |
| **Logout** | Sign out and return to the login page |

On mobile devices, overflow buttons collapse into a hamburger menu.

---

## Tabs

Each tab is an independent terminal session backed by a tmux window. Your tabs persist across page reloads.

![Multiple Tabs](images/multi-tabs.png)

- **Local tab** -- click **+ New Tab** or press `Ctrl+Shift+T`
- **Remote Web Terminal** -- click the arrow beside **+ New Tab**, then choose
  a server's **Web Terminal** item to open it inside an application tab
- **Remote SSH session** -- choose the same server's **SSH Session** item to
  run SSH in a tmux-backed terminal tab
- **Switch Tab** -- click a tab name
- **Rename Tab** -- double-click the tab name and type a new name
- **Close Tab** -- click the **x** button or press `Ctrl+Shift+W`

Each registered server can provide two separate items. **Web Terminal** opens
the server's HTTPS terminal inside the current application; **SSH Session**
runs SSH inside the current server's tmux-backed terminal environment. A direct
SSH server uses regular SSH, while a tunnel server connects through Cloudflare.
The first SSH connection may ask you to verify the remote host fingerprint,
and SSH may ask for a password if you have not configured a key. The web
application does not save that password.

### Enabling remote servers

Remote servers are disabled until the deployment has a valid protected
repository configuration. Run this on the web-terminal server:

```bash
./deploy.sh --remote-setup
```

Enter the TNAS/Droppy URL and passcode when prompted. The command validates the
server list, saves it in
`~/.config/micsapp-webterminal/server-repo.conf`, installs the local SSH tools,
deploys the API routes, and restarts the auth service. If that file is absent,
the remote-server menu remains empty, even if environment variables are set.

Each destination must still be registered with direct or tunnel SSH and the
web-terminal user must have a matching remote account and SSH credentials.

### Registering and checking a tunnel server

Run the server-side tunnel utility on each destination that will provide SSH
through Cloudflare:

```bash
./ssh-tunnel-tui.sh server
```

Use **Full SSH setup wizard** for a new destination. It checks the local SSH
service, installs or verifies `cloudflared`, adds the `ssh://localhost:22`
ingress, updates the public DNS route to the configured tunnel, reloads the
connector, and performs a public SSH protocol handshake. The wizard stops and
reports setup as incomplete if that public check cannot reach the SSH origin.

Use **Tunnel status** at any time to see how the connector is actually running
(PID file, matching process, systemd, tmux, or launchd) and to test every public
SSH hostname in `~/.cloudflared/config.yml`. **Start tunnel** and **Stop tunnel**
use the same built-in runtime detection; no separate start/stop helper scripts
are required.

Before **Register/update this server in repository** uploads a tunnel-mode
entry, the TUI repeats the public SSH check. This prevents a locally correct
ingress file with stale Cloudflare DNS from being published as a working
server. Cloudflare error `1033` usually means DNS points at a tunnel without an
active connector; `websocket: bad handshake` or an SSH key-exchange failure
means the public route still did not reach the SSH origin. Fix the tunnel/DNS
mapping, restart or reload the connector, and rerun **Tunnel status**.

Tabs are backed by tmux grouped sessions. Closing a tab detaches the tmux client but the underlying tmux window and its processes keep running. Reopening or reconnecting reattaches to the same window.

---

## Split Panes

On desktop (1024 pixels wide or more), drag a tab into the terminal area with the mouse. Move toward the left, right, top, or bottom of a pane. The blue preview shows where the tab will land. Release to split, or press **Esc** to cancel.

Drag a tab that's already visible onto another pane to move it. If you have only one tab, dropping it opens a new shell alongside it. When space is tight, the preview switches to the direction that fits.

![Split Panes](images/split-panes.png)

| Action | Button | Shortcut |
|--------|--------|----------|
| Split horizontally | **Split Right** | `Ctrl+Shift+\` |
| Split vertically | **Split Down** | `Ctrl+Shift+-` |
| Close split | **Unsplit** | `Ctrl+Shift+U` |

The status bar at the bottom of each pane shows the same number and name as its tab at the top. Terminal panes also show the tmux window number on the right. This can differ from the tab number because each browser arranges its own tabs.

Click a pane or its status bar to focus it, then use the tab bar to change which session is displayed. You can drag the divider to resize panes.

---

## Sessions

Click **☰ Sessions** to see every live session on your account, including ones
opened from another device. Each row shows the session name, its slot number,
the running command, when it was last active, and the pane count. A session
already attached in this browser is marked **open here**; a session that is a
remote SSH tab is marked **remote**.

![Sessions](images/sessions.png)

| Action | How |
|--------|-----|
| **Attach / focus** | Click **Open** (or **Focus** if it is already a tab here) |
| **Kill** | Click **✕** — this closes the session on every device |
| **Tile all** | Lay every session out in a grid of split panes |
| **Tile selected** | Check the sessions you want, then tile only those |
| **Refresh** | Click **↻** to reload the list |

Attaching is a live attach, not a copy: the same session stays mirrored on
every device that has it open. Renaming a tab (double-click its name) renames
the session everywhere.

### Sending a command to sessions

The bar at the bottom of the Sessions dialog runs a command in several sessions
at once, without having to switch to each tab.

1. Type the command in the input, or click **⚡** to pick one from your
   [Quick Commands](#quick-commands) library — a searchable list pops up and the
   command you click is placed in the input so you can edit it first.
2. With no sessions checked, click **Send to active** to target the currently
   focused terminal tab. Checking session rows changes that primary action to
   **Send to selected (N)**. Use **Send to all** to target every local session;
   sending to all asks for confirmation first.

![Quick command picker in the send bar](images/sessions-send.png)

### Composing with Notes

Click **📝** beside the Quick Commands button to open a larger, mobile-friendly
text area. Autocorrect, auto-capitalization, and spellcheck are disabled in the
editor so command text stays exactly as entered.

- **Save note** stores a new note; select a saved note to modify or delete it.
- **Voice** uses the browser's live dictation on desktop. On mobile, it listens
  continuously and automatically transcribes each phrase after about 0.9
  seconds of silence; you only tap **Stop** when dictation is finished. Mobile
  audio is processed locally on the Web Terminal server and each temporary
  batch is deleted afterward.
- **Send to active** is the default. If session rows are checked, it changes to
  **Send to selected (N)**; **Send to all** remains available separately.
- Every note send saves the latest edits first, then sends the note directly to
  the resolved terminal sessions.
- Notes are stored per user on the server, so they survive refreshes and are
  available from the user's other devices.

Nothing reaches a terminal while a note is being edited. Send submits the text
with Enter; remote SSH and desktop tabs are skipped just like the command bar.

Keyboard: `Enter` uses the adaptive default (active tab, or checked sessions if
any are selected). `Ctrl+Enter` (`Cmd+Enter` on macOS) sends to all.

The command is delivered server-side and submitted with Enter, so it also runs
in sessions that are not currently attached in this browser. Remote SSH tabs and
remote desktop tabs are always skipped — the toast tells you how many were
skipped.

---

## Settings

Click **Settings** in the toolbar to configure the terminal.

![Settings Panel](images/settings.png)

| Setting | Options | Default |
|---------|---------|---------|
| **Font Size** | 8 -- 36 px | 15 px |
| **Font Family** | Courier, Menlo, Monaco, Consolas, Ubuntu Mono, and more | Courier |
| **Cursor Style** | Block, Underline, Bar | Block |
| **Cursor Blink** | On / Off | On |
| **Scrollback Lines** | 100 -- 100,000 | 10,000 |
| **Disable Leave Alert** | On / Off | Off |
| **Browser Tab Title** | Template string (see below) | `{tab} — Web Terminal` |

Click **Apply to All Tabs** to push changes to every open terminal. Settings are saved in your browser and restored on next visit.

The **A-** and **A+** buttons in the toolbar provide quick font size adjustment without opening the settings panel.

### Browser Tab Title

Customize the title shown in the browser tab / OS window title bar. The value is a template with placeholders that get expanded live as you switch tabs, rename a tab, or open/close tabs. Changes apply immediately as you type — no Apply needed.

| Placeholder | Expands to |
|-------------|------------|
| `{tab}` | Name of the currently active terminal tab (e.g. `Shell 1`, or whatever you renamed it to) |
| `{user}` | Logged-in username |
| `{host}` | Current hostname (e.g. `dev-ssh.wetigu.com`) |
| `{count}` | Total number of open tabs |

Examples:

| Template | Result |
|----------|--------|
| `{tab} — Web Terminal` | `Shell 1 — Web Terminal` (default) |
| `{tab}` | `Shell 1` |
| `{user}@{host}` | `mli@dev-ssh.wetigu.com` |
| `[{count}] {tab} — {user}` | `[3] Shell 2 — mli` |

Leave the field empty to fall back to the default.

---

## Themes

Click **Themes** to choose a color scheme.

![Theme Panel](images/themes.png)

### Preset Themes

Default Dark, Light, Monokai, Solarized Dark, Dracula, Nord, Gruvbox, Tokyo Night

### Custom Colors

Use the color pickers to override individual colors:
- **Background** -- terminal background
- **Foreground** -- default text color
- **Cursor** -- cursor color
- **Selection** -- text selection highlight

Click **Apply to All Tabs** to apply your theme everywhere.

---

## Quick Commands

Click **Commands** to open a library of saved terminal commands you can run with one click.

![Commands Panel](images/commands.png)

- **Search** -- type to filter commands by name, text, or tag
- **Tags** -- click a tag chip to filter by category
- **Run** -- click any command to send it to the active terminal
- **Add** -- create a new command with a name, command text, and tags
- **Edit / Delete** -- manage existing commands
- **Sync** -- merge local commands with the protected shared Droppy repository

Commands are stored in `~/ttyd_quick_command.json` for the authenticated user,
so they are shared across that user's browser sessions on one server. **Sync**
adds and updates commands in both the local file and the shared
`commands.json` without duplicating commands that have the same normalized
name.

Sync is additive in the first repository version. If you delete a command
locally while it still exists in the shared repository, it returns on the next
sync. The server administrator initializes the repository once from
`./ssh-tunnel-tui.sh server`.

---

## File Browser

Click **Files** to open the file browser sidebar on the left.

![File Browser](images/file-browser.png)

### Navigation

- Click a folder to enter it
- Click **..** to go up one level
- Click the breadcrumb path segments at the top to jump to a parent directory
- Double-click the breadcrumb bar to type a path directly

### File Operations

| Action | How |
|--------|-----|
| **Upload** | Click **+ Upload** or drag-and-drop files onto the sidebar |
| **Paste Image** | Click **Paste Img** to paste an image from clipboard |
| **New Folder** | Click **+ Folder** |
| **Download** | Click a file to preview, then use the download button |
| **Rename** | Right-click or use the context action on a file |
| **Delete** | Right-click or use the context action (with confirmation) |

### File Preview

Clicking a file opens a preview modal:
- **Text files** -- displayed with syntax highlighting; editable inline
- **Markdown** (`.md`) -- rendered as formatted HTML with a toggle to view source
- **Images** -- displayed in the modal
- **Video / Audio** -- embedded player
- **PDF** -- embedded viewer

### Sorting

Click the column headers (**Name**, **Date**, **Size**) to sort the file listing.

---

## Remote Desktop (VNC)

Click **Desktop** in the toolbar to open a graphical desktop session via noVNC.

![Desktop VNC](images/desktop-vnc.png)

The desktop runs in a dedicated tab. It connects to the server's VNC display through a websocket proxy. Use the noVNC controls on the left edge to toggle the sidebar, enter fullscreen, or adjust settings.

---

## Keyboard Shortcuts

| Shortcut | Action |
|----------|--------|
| `Ctrl+Shift+T` | New Tab |
| `Ctrl+Shift+W` | Close Tab |
| `Ctrl+Shift+]` | Next Tab |
| `Ctrl+Shift+[` | Previous Tab |
| `Ctrl+Shift+E` | Toggle File Browser |
| `Ctrl+Shift+\` | Split Right |
| `Ctrl+Shift+-` | Split Down |
| `Ctrl+Shift+U` | Unsplit |

---

## Mobile Support

On smaller screens the interface adapts automatically:

- Toolbar buttons collapse into a **hamburger menu** (three-line icon)
- A **special keys bar** appears at the bottom with touch-friendly buttons for Ctrl, Shift, Alt, Tab, Enter, Delete, and arrow keys
- Long-press to select terminal text; a copy modal provides reliable clipboard access
- Split panes are disabled below 768px width

---

## API Tokens

The Settings panel includes an **API Tokens** section at the bottom for creating bearer tokens that allow programmatic (non-browser) access to the HTTP API.

### Creating a Token

1. Open **Settings** in the toolbar
2. Scroll to the **API Tokens** section
3. Click **+ New Token** and enter a descriptive name (e.g. "ci-bot", "laptop")
4. Copy the token immediately -- it is shown only once

### Using a Token

Pass the token in an `Authorization` header:

```
Authorization: Bearer <your-token>
```

Tokens authenticate the same API endpoints as a browser session (file operations, quick commands, etc.) but cannot access terminal WebSocket connections (`/ut/...`).

### Revoking a Token

Click **Revoke** next to any token in the Settings panel to permanently delete it.

---

## Command-Line Client (`mics_cli`)

A Node.js CLI distributed alongside the server in the `cli/` directory. It wraps the HTTP API so you can interact with the webterminal from any machine that has Node 18+ — or as a single packaged binary built with `./build_cli.sh`.

The CLI keeps zero runtime dependencies and works entirely over the same HTTPS path the SPA uses, so it goes straight through cloudflared without needing SSH or any extra firewall rules.

### Setup

```sh
cd cli
npm link                                            # installs the `mics_cli` binary
mics_cli login --url https://your-host              # mints a bearer token
```

The token is saved to `~/.mics-webterminal/auth.json` (mode 0600). You can also point at an existing token via a `.env` file:

```
MICS_TOKEN=agt_xxxxxxxxxxxxxxxx
MICS_URL=https://your-host
```

### Commands

```text
mics_cli exec <command>                  Run a shell command (one-shot)
mics_cli shell                           Open an interactive shell (WebSocket)
mics_cli ls [path]                       List files in a directory
mics_cli cat <path>                      Print a text file
mics_cli download <path> [-o file]       Download a file
mics_cli upload <local> <remote-dir>     Upload a local file
mics_cli mkdir <path>                    Create a directory
mics_cli rm <path>                       Delete a file or directory
mics_cli tokens list                     List your bearer tokens
mics_cli tokens revoke <name>            Revoke a token
mics_cli quick-commands list/sync/export/import
mics_cli login / logout / whoami / help [cmd]
```

### Examples

```sh
mics_cli exec "uname -a"                            # one-shot command
mics_cli exec "wc -l" --stdin-file ./access.log     # pipe stdin to remote
mics_cli shell                                      # full interactive shell
mics_cli ls ~                                       # browse files
mics_cli upload ./build.tar.gz ~/uploads
mics_cli download ~/notes.md -o ./notes.md
```

`exec` exits with the remote command's exit code, so it composes naturally with shell pipelines. See [`cli/README.md`](https://github.com/micsapp/micsapp-webterminal/blob/main/cli/README.md) for full per-command flags and options.

### Building a standalone binary

```sh
./build_cli.sh           # current OS/arch  → cli/dist/mics_cli (~57MB)
./build_cli.sh linux     # Linux x64 + arm64
./build_cli.sh mac       # macOS x64 + arm64
./build_cli.sh win       # Windows x64
```

The resulting binary bundles Node and runs on machines that don't have Node installed.

---

## Shell Command Execution (`/api/exec`)

The `/api/exec` endpoint lets you run shell commands remotely and receive structured output. Requires a session cookie or bearer token. The CLI's `mics_cli exec` is a thin wrapper over this endpoint.

### Request

```bash
curl -X POST https://host/api/exec \
  -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/json" \
  -d '{"command": "ls -la /tmp"}'
```

| Field | Required | Default | Description |
|-------|----------|---------|-------------|
| `command` | Yes | -- | Shell command to run (via `bash -c`) |
| `timeout` | No | 30 | Max seconds to wait (1--300) |
| `cwd` | No | User's home | Working directory |
| `stdin` | No | -- | String piped to stdin |

Request body is limited to 64 KB.

### Response

```json
{
  "stdout": "...",
  "stderr": "...",
  "exit_code": 0
}
```

Stdout and stderr are each capped at 512 KB. Commands that exceed the timeout return HTTP 408.

---

## Interactive Shell (`/api/shell`)

`/api/shell` upgrades the connection to a **WebSocket** and pumps bytes between the client and a fresh `sudo -u <user> -i` login shell on a PTY. Bearer-token auth, same as `/api/exec`. This is the endpoint behind `mics_cli shell`.

Because the session rides on the existing HTTPS tunnel, it works through cloudflared with no extra SSH route — you don't need port 22 open anywhere.

### Query parameters

| Param | Default | Description |
|-------|---------|-------------|
| `cols` | 80 | Initial terminal width |
| `rows` | 24 | Initial terminal height |

### WebSocket protocol

| Direction | Frame type | Meaning |
|-----------|------------|---------|
| Server → Client | Binary | Raw PTY output bytes |
| Client → Server | Binary | Raw input bytes (keystrokes) |
| Client → Server | Text | JSON control messages |

The only control message defined today is window resize:

```json
{"type": "resize", "cols": 120, "rows": 40}
```

### Quickest way to use it

```sh
mics_cli shell
```

The CLI handles raw stdin mode, forwards `SIGWINCH`, echoes binary output to stdout, and tears down cleanly when the remote shell exits. Type `exit` (or `Ctrl+D`) to end the session.

---

## Tips

- **Session persistence** -- your shell processes run inside tmux. Even if you close the browser, processes keep running. Reopen the same tabs to reconnect.
- **Clipboard** -- iframes have clipboard API access. Copy/paste should work natively. On mobile, use the copy modal for reliable results.
- **Reconnect** -- if a terminal goes blank or disconnects, click **Reconnect** to reattach without losing your tmux session.
- **Fullscreen** -- press the **Fullscreen** button for a distraction-free terminal experience.
