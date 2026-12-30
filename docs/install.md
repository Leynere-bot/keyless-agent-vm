# Install, and make a first sandbox

For Windows 11, Home included. macOS and Linux are meant to work, but nobody has tried them: the ideas are the same, the commands of steps 1 to 3 are not.

**What you need**: the [host requirements](../README.md#what-it-needs), administrator rights for steps 1 and 2, a paid Claude plan, and a free [Docker account](https://app.docker.com/signup) made for this use. GitHub is optional, and comes [after the first sandbox](#give-it-github).

**Two Windows accounts.** The CLI and its proxy read what an agent writes, so they run under an account of their own, which holds none of your files or keys. Below, **your account** is the one you work in, and **`kavm`** the new one. Switch between them from the Start menu or with Ctrl+Alt+Del, never with `runas`: programs of the same desktop can read each other's keyboard and clipboard.

**Steps 1 to 3 are three scripts**, because a long block pasted in a terminal can stop halfway without a word. For each one: `notepad "$HOME\step1.ps1"` (then `step2`, `step3`) in PowerShell, paste the block, save, and run the file with the line given under it. A script that ends with anything else than the word it announces can be run again.

## 1. Prepare the machine

In your account, install [GitHub's CLI](https://cli.github.com), which checks the release in step 2: `winget install GitHub.cli`. No login is needed.

Then `step1.ps1`, with your account's name in its first line. If the name has an accent, save the file with the encoding "UTF-8 with BOM" (Save as): PowerShell reads it wrong otherwise.

```powershell
$me = 'YOUR-ACCOUNT'   # what whoami prints, after the \
$cli = 'kavm'
$ErrorActionPreference = 'Stop'
$who = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $who.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Not an administrator window: nothing was done' }
if ($me -eq 'YOUR-ACCOUNT') { throw 'Put the name of your account in the first line: nothing was done' }
function Set-Rights { icacls.exe @args; if ($LASTEXITCODE -ne 0) { throw "icacls failed on $($args[0])" } }

# The VMs' hypervisor. Windows may ask to restart: do it once step 2 is done.
$hypervisor = Enable-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform -All -NoRestart

# The CLI's account: a standard one, in the group of the machine's users.
if (-not (Get-LocalUser $cli -ErrorAction SilentlyContinue)) {
  New-LocalUser $cli -Password (Read-Host -AsSecureString "A password for $cli") -PasswordNeverExpires
}
if (-not (Get-LocalGroupMember -SID 'S-1-5-32-545' | Where-Object Name -like "*\$cli")) {
  Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $cli
}

# The four folders that the two accounts share, each one way.
$root = 'C:\kavm'
'configs', 'inbox', 'handover', 'quarantine' | ForEach-Object { New-Item -ItemType Directory -Force "$root\$_" } | Out-Null
Set-Rights $root /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' "${me}:(RX)" "${cli}:(RX)"
Set-Rights "$root\configs" /grant:r "${me}:(OI)(CI)M" "${cli}:(OI)(CI)RX"
foreach ($folder in 'inbox', 'handover') {
  Set-Rights "$root\$folder" /grant:r "${me}:(OI)(CI)M" "${cli}:(RX)"
  Set-Rights "$root\$folder" /grant "${cli}:(OI)(IO)(GR,DE)"
}
Set-Rights "$root\quarantine" /grant:r "${me}:(OI)(CI)RX" "${cli}:(OI)(CI)M"
"DONE. Restart needed: $($hypervisor.RestartNeeded)"
```

Run it as an administrator, with no profile: Windows+R, paste this line, then Ctrl+Shift+Enter. Its path is the one that `"$HOME\step1.ps1"` had: `echo $HOME` prints the folder. It asks for the new account's password, and must end with `DONE`.

```text
powershell -NoProfile -NoExit -ExecutionPolicy Bypass -File "C:\Users\YOUR-ACCOUNT\step1.ps1"
```

| Folder | You | `kavm` | What goes there |
|---|---|---|---|
| `configs` | write | read | the settings, a file per sandbox, the forbidden values |
| `inbox` | write | read, delete | files for `cp in` |
| `handover` | write | read, delete | a GitHub token or a sign-in code, one at a time |
| `quarantine` | read | write | what leaves a sandbox: files, transcripts. **Written by an agent: never run it** |

Keep the account's name short. With a long profile path, `sbx` goes through a link in the temporary folder, and once that link is gone, its sandboxes do not start any more ([ADR 0001](adr/0001-runtime.md)).

**What `kavm` can still reach.** Windows opens some places to every account of the machine: often the other drives, the folders made at the root of `C:`, and `C:\Users\Public`. If a flaw in the CLI is used against you, these are what it reaches. Sign in as `kavm` once, and try to open the places where you keep your files, then to save a file in the folders of your programs. Close a folder of yours that opens: in Properties, Security, first give your own account full control of it, then take away what `Users` and `Authenticated Users` have there. Leave the folders of Windows and `Program Files` as they are.

## 2. Install the CLI

`step2.ps1`, run with the same line and its own name. The program is checked where it will stay, in a folder that `kavm` cannot change:

```powershell
$tag = 'v0.1.0'
$dir = 'C:\Program Files\keyless-agent-vm'
$from = "https://github.com/Leynere/keyless-agent-vm/releases/download/$tag"
New-Item -ItemType Directory -Force $dir | Out-Null
curl.exe -fsSL -o "$dir\new.exe" "$from/keyless-agent-vm_windows_amd64.exe"
curl.exe -fsSL -o "$dir\attestation.jsonl" "$from/attestation.jsonl"
$global:LASTEXITCODE = 1   # so that a check that does not run is no success
gh attestation verify "$dir\new.exe" --bundle "$dir\attestation.jsonl" --repo Leynere/keyless-agent-vm `
  --signer-workflow Leynere/keyless-agent-vm/.github/workflows/release.yml `
  --source-ref "refs/tags/$tag" --deny-self-hosted-runners
if ($LASTEXITCODE -eq 0) { Move-Item -Force -ErrorAction Stop "$dir\new.exe" "$dir\keyless-agent-vm.exe"; 'INSTALLED' }
else { Remove-Item "$dir\new.exe"; 'REFUSED: nothing is installed' }
```

It must end with `INSTALLED`. If `gh` is not found, run it again in a new window. Restart the machine if step 1 asked for it.

## 3. Prepare Docker Sandboxes

Sign in to Windows as **`kavm`**, open this page there, and make `step3.ps1` in an ordinary PowerShell window:

```powershell
if ($env:USERNAME -ne 'kavm') { 'Sign in as kavm first: nothing was done'; return }
function Use-NewPath { $env:Path = [Environment]::GetEnvironmentVariable('Path', 'Machine') + ';' + [Environment]::GetEnvironmentVariable('Path', 'User') }

# In a new account, winget can take a few minutes to be there.
while (-not (Get-Command winget -ErrorAction SilentlyContinue)) { 'Waiting for winget'; Start-Sleep 10; Use-NewPath }
Use-NewPath
if (-not (Get-Command sbx -ErrorAction SilentlyContinue)) {
  winget install -h Docker.sbx --version 0.57.0
  # When another account of the machine has it, winget takes it for installed here too, and looks for an update.
  if ($LASTEXITCODE -in -1978335189, -1978335135) { winget install -h Docker.sbx --version 0.57.0 --force }
  winget pin add Docker.sbx
  Use-NewPath
}
if (-not (Get-Command sbx -ErrorAction SilentlyContinue)) { 'FAILED: sbx is not installed'; return }
if ("$(& sbx version)" -notlike '*v0.57.0*') { 'FAILED: this is another version of sbx'; return }

[Environment]::SetEnvironmentVariable('KEYLESS_AGENT_VM_CONFIGS', 'C:\kavm\configs', 'User')
$path = [Environment]::GetEnvironmentVariable('Path', 'User')
if ("$path" -notlike '*\keyless-agent-vm*') { [Environment]::SetEnvironmentVariable('Path', "$path;C:\Program Files\keyless-agent-vm", 'User') }

$steps = @(
  @('login'),                          # with the Docker account made for this
  @('policy', 'init', 'deny-all'),     # a VM reaches nothing by default
  @('settings', 'set', 'browser.enabled', 'false'),
  @('settings', 'set', 'model.server.enabled', 'false'),
  @('settings', 'set', 'skills.defaultMode', 'off'),
  @('settings', 'set', 'ssh.agentForwardingEnabled', 'false'),
  @('settings', 'set', 'telemetry.disabled', 'true'),
  @('daemon', 'restart')
)
foreach ($s in $steps) {
  "== sbx $s"
  & sbx @s
  # The policy is set once: a second time, sbx may refuse. The CLI checks it at each start.
  if ($LASTEXITCODE -ne 0 -and $s[0] -ne 'policy') { "FAILED at sbx $s"; return }
}
'DONE'
```

It must end with `DONE`:

```powershell
powershell -ExecutionPolicy Bypass -File "$HOME\step3.ps1"
```

The version is fixed on purpose: `sbx` changes often, and each new version can open a new way to your machine. The CLI refuses another one. It also checks other settings, which are right when `sbx` is installed: if one was changed, it names it.

## 4. Write the settings

In **your account**. First, `notepad C:\kavm\configs\settings.yaml`, which asks to make the file (saved from Notepad's own window, it can get `.txt` at the end of its name):

```yaml
version: 1
ageRecipient: PASTE-THE-PUBLIC-KEY-HERE
valuesList: C:/kavm/configs/values.txt
folders:
  configs: C:/kavm/configs
  inbox: C:/kavm/inbox
  handover: C:/kavm/handover
  quarantine: C:/kavm/quarantine
```

Then the key that encrypts what the agents wrote before a sandbox is destroyed, made with [age](https://age-encryption.org) 1.4 or later:

```powershell
winget install FiloSottile.age
```

It must say that it is installed. In a new window, so that it is found:

```powershell
age-keygen -o "$HOME\kavm-age-key.txt"
age-keygen -y "$HOME\kavm-age-key.txt" | Set-Clipboard   # the public key, about 2000 characters
```

Paste the public key in `settings.yaml`, in place of the capitals. Move the private key, `kavm-age-key.txt`, to your password manager: `kavm` never needs it.

`notepad C:\kavm\configs\values.txt` holds the **forbidden values**, one on each line: what must never leave a sandbox, such as your domain, a server's address or a client's name. At least one, of 4 characters or more, with no space in it. When a sandbox sends one, its network stops until you run `resume`. What it says to Claude is not searched.

## 5. Make the sandbox

Still in your account, `notepad C:\kavm\configs\dev.yaml`:

```yaml
version: 1
name: dev
runtime: docker-sandboxes
resources:
  cpus: 2
  memory: 3G    # 6G and a disk of 30G if it runs k3d or kind
  disk: 21G     # 11G with a line system: 10G below: enough for a short run, longer work not tried
agents:
  claude-code: {}
lifetime: 30d
network:
  mode: restricted
```

A folder of your own setup for the agent, or a file of instructions, can be added later (`agents.claude-code.config`, `instructions`). Keep both in `C:\kavm\configs`, never in the quarantine: the CLI copies them into the sandbox at each start, wherever they are.

Then, as **`kavm`**, in a new window:

```powershell
keyless-agent-vm check C:\kavm\configs\settings.yaml C:\kavm\configs\dev.yaml
keyless-agent-vm create dev
```

`create` makes the VM, tries to get out of it without the proxy, installs Claude Code, then asks for a sign-in to Claude. Do this part in **your account**, so that `kavm` never holds a session of claude.ai:

1. Open the link that is in `C:\kavm\quarantine\sign-in-dev.txt`.
2. Sign in, and copy the code that the page gives.
3. Save it alone in `C:\kavm\handover\sign-in-dev.txt`. The CLI takes it from there, and deletes the file.

`create` ends with `dev: created`. The sandbox is now in the Claude app, on the web and on the phone, in its Code part and under its name, `dev`: give it a task there. If you do not see it, check that the app uses the Claude account that you signed in with.

## 6. Use it, then end it

As `kavm`:

```powershell
keyless-agent-vm attach dev     # the agent's own terminal. Ctrl-b, then d, to leave it at work
keyless-agent-vm shell dev      # a terminal of yours in the VM
keyless-agent-vm stop dev       # its disk is kept. start dev brings it back
keyless-agent-vm destroy dev    # signs it out of Claude, then deletes it
```

- **Leave the `kavm` session open** while a sandbox works: switch user, never sign out. The proxy runs in it.
- **`destroy` refuses** while a git repo in `~/work` holds work that is not pushed. A file outside a repo, or one that git ignores, is deleted without a word: take it out first, with `cp out`. It then collects the transcripts, encrypted, in the quarantine. To read one, take the private key back for a moment, run `age -d -i kavm-age-key.txt -o transcript.txt <file>`, and open the result in Notepad. Never print it in a terminal: an agent wrote it, and some characters are orders there.
- **After a restart of the machine**, `start dev`.
- **When something fails**, the message says what to do. `list` shows what is left, and `destroy` can always be run again.

## Give it GitHub

The agent works as a **bot**: a GitHub account of its own, with no role on your repos. It pushes to its fork, and opens pull requests that you review.

1. **Make the bot's account** once, in your own session: GitHub allows one free machine account beside yours. Turn on its two-factor authentication.
2. **Protect the repo**: a rule on `main` that asks for a pull request and your review, dismissed by a new push, and Actions set to ask for your approval for all external contributors.
3. **Fork the repo**, signed in as the bot. When a workflow changes on your `main`, sync the fork by hand: until then, GitHub refuses the bot's pushes.
4. **Add this to `dev.yaml`**, then run `start dev`, or `create dev` for a new one:

   ```yaml
   identities:
     github:
       account: bot
       repos: []
       upstreams:
         - OWNER/REPO
   ```

5. It asks for a token, with the link to make it and the file to save it in. The proxy keeps it, and the VM never sees it. At the end, `destroy` waits until you have revoked it.

For a private repo, [its owner sets up more](private-repos.md). For one of your personal account, there is [another way](own-account.md). Every key of a config is in the [example](../examples/dev.yaml) and the [schema](../schema/sandbox.schema.json).

## Remove it all

Destroy the sandboxes first: `keyless-agent-vm list` must be empty. Then, as `kavm`, `winget uninstall Docker.sbx`, and sign out. In an administrator window of your account, `Remove-LocalUser kavm`, then delete `C:\kavm`, `C:\Program Files\keyless-agent-vm` and the profile `C:\Users\kavm`. If nothing else uses the hypervisor: `Disable-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform`.
