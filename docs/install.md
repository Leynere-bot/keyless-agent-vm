# Install, and make a first sandbox

For Windows 11, Home included. macOS and Linux are meant to work, but nobody has tried them: the ideas are the same, the commands of steps 1 to 3 are not.

**What you need**: the [host requirements](../README.md#what-it-needs), administrator rights for steps 1 and 2, a paid Claude plan, and a free [Docker account](https://app.docker.com/signup) made for this use. GitHub is optional, and comes [after the first sandbox](#give-it-github).

**Two Windows accounts.** The CLI and its proxy read what an agent writes, so they run under an account of their own, which holds none of your files or keys. Below, **your account** is the one you work in, and **`kavm`** the new one. Switch between them from the Start menu or with Ctrl+Alt+Del, never with `runas`: programs of the same desktop can read each other's keyboard and clipboard.

## 1. Prepare the machine

In your account, install [GitHub's CLI](https://cli.github.com), which checks the release in step 2: `winget install GitHub.cli`. No login is needed.

Then open a PowerShell window as an administrator, with no profile: Windows+R, `powershell -NoProfile`, then Ctrl+Shift+Enter. First, the new account's password, alone, so that nothing else is pasted in it:

```powershell
$password = Read-Host -AsSecureString 'A password for kavm'
```

Then the rest. Put your account's name in the first line (`whoami` gives it, after the `\`):

```powershell
$me = 'YOUR-ACCOUNT'
$cli = 'kavm'

# The VMs' hypervisor. Windows may ask to restart: do it once step 2 is done.
Enable-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform -All -NoRestart

# The CLI's account: a standard one, in the group of the machine's users.
New-LocalUser $cli -Password $password -PasswordNeverExpires
Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $cli

# The four folders that the two accounts share, each one way.
$root = 'C:\kavm'
'configs', 'inbox', 'handover', 'quarantine' | ForEach-Object { New-Item -ItemType Directory "$root\$_" } | Out-Null
icacls $root /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' "${me}:(RX)" "${cli}:(RX)"
icacls "$root\configs" /grant:r "${me}:(OI)(CI)M" "${cli}:(OI)(CI)RX"
foreach ($folder in 'inbox', 'handover') {
  icacls "$root\$folder" /grant:r "${me}:(OI)(CI)M" "${cli}:(RX)"
  icacls "$root\$folder" /grant "${cli}:(OI)(IO)(GR,DE)"
}
icacls "$root\quarantine" /grant:r "${me}:(OI)(CI)RX" "${cli}:(OI)(CI)M"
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

In the same window. The file is checked where it will stay, in a folder that `kavm` cannot change:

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
if ($LASTEXITCODE -eq 0) { Move-Item -Force "$dir\new.exe" "$dir\keyless-agent-vm.exe"; 'INSTALLED' }
else { Remove-Item "$dir\new.exe"; 'REFUSED: nothing is installed' }
```

It must end with `INSTALLED`. If `gh` is not found, open a new administrator window and run this step again. Restart the machine if step 1 asked for it.

## 3. Prepare Docker Sandboxes

Sign in to Windows as **`kavm`**, and open an ordinary PowerShell window. In a new account, `winget` can take a few minutes to be there.

```powershell
winget install -h Docker.sbx --version 0.57.0
winget pin add Docker.sbx
[Environment]::SetEnvironmentVariable('KEYLESS_AGENT_VM_CONFIGS', 'C:\kavm\configs', 'User')
$path = [Environment]::GetEnvironmentVariable('Path', 'User')
[Environment]::SetEnvironmentVariable('Path', "$path;C:\Program Files\keyless-agent-vm", 'User')
```

Close the window, open another one, then:

```powershell
sbx login                                           # with the Docker account made for this
sbx policy init deny-all                            # a VM reaches nothing by default
sbx settings set browser.enabled false
sbx settings set model.server.enabled false
sbx settings set skills.defaultMode off
sbx settings set ssh.agentForwardingEnabled false
sbx settings set telemetry.disabled true
sbx daemon restart
```

The version is fixed on purpose: `sbx` changes often, and each new version can open a new way to your machine. The CLI refuses another one. It also checks other settings, which are right when `sbx` is installed: if one was changed, it names it.

## 4. Write the settings

In **your account**. First, the key that encrypts what the agents wrote before a sandbox is destroyed, made with [age](https://age-encryption.org) 1.4 or later:

```powershell
winget install FiloSottile.age
```

In another window, so that it is found:

```powershell
age-keygen -o "$HOME\kavm-age-key.txt"
age-keygen -y "$HOME\kavm-age-key.txt" | Set-Clipboard   # the public key, about 2000 characters
```

Move the private key, `kavm-age-key.txt`, to your password manager: `kavm` never needs it.

Then two files. Make them with `notepad C:\kavm\configs\settings.yaml`, and so on: saved from Notepad's own window, a file can get `.txt` at the end of its name. `C:\kavm\configs\settings.yaml`:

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

`C:\kavm\configs\values.txt` holds the **forbidden values**, one on each line: what must never leave a sandbox, such as your domain, a server's address or a client's name. At least one, of 4 characters or more, with no space in it. When a sandbox sends one, its network stops until you run `resume`. What it says to Claude is not searched.

## 5. Make the sandbox

Still in your account, `C:\kavm\configs\dev.yaml`:

```yaml
version: 1
name: dev
runtime: docker-sandboxes
resources:
  cpus: 2
  memory: 3G    # 6G and a disk of 30G if it runs k3d or kind
  disk: 21G
agents:
  claude-code: {}
lifetime: 30d
network:
  mode: restricted
```

A folder of your own setup for the agent, or a file of instructions, can be added later (`agents.claude-code.config`, `instructions`). Keep both in `C:\kavm\configs`, never in the quarantine: the CLI copies them into the sandbox at each start, wherever they are.

Then, as **`kavm`**:

```powershell
keyless-agent-vm check C:\kavm\configs\settings.yaml C:\kavm\configs\dev.yaml
keyless-agent-vm create dev
```

`create` makes the VM, tries to get out of it without the proxy, installs Claude Code, then asks for a sign-in to Claude. Do this part in **your account**, so that `kavm` never holds a session of claude.ai:

1. Open the link that is in `C:\kavm\quarantine\sign-in-dev.txt`.
2. Sign in, and copy the code that the page gives.
3. Save it alone in `C:\kavm\handover\sign-in-dev.txt`. The CLI takes it from there, and deletes the file.

`create` ends with `dev: created`. The sandbox is now in the Claude app, on the web and on the phone: give it a task there.

## 6. Use it, then end it

As `kavm`:

```powershell
keyless-agent-vm attach dev     # the agent's own terminal. Ctrl-b, then d, to leave it at work
keyless-agent-vm shell dev      # a terminal of yours in the VM
keyless-agent-vm stop dev       # its disk is kept. start dev brings it back
keyless-agent-vm destroy dev    # signs it out of Claude, then deletes it
```

- **Leave the `kavm` session open** while a sandbox works: switch user, never sign out. The proxy runs in it.
- **`destroy` refuses** while work in `~/work` is not pushed. It then collects the transcripts, encrypted, in the quarantine. To read one, take the private key back for a moment, run `age -d -i kavm-age-key.txt -o transcript.txt <file>`, and open the result in Notepad. Never print it in a terminal: an agent wrote it, and some characters are orders there.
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

For a private repo, [its owner sets up more](private-repos.md). Every key of a config is in the [example](../examples/dev.yaml) and the [schema](../schema/sandbox.schema.json).

## Remove it all

Destroy the sandboxes first: `keyless-agent-vm list` must be empty. Then, as `kavm`, `winget uninstall Docker.sbx`, and sign out. In an administrator window of your account, `Remove-LocalUser kavm`, then delete `C:\kavm`, `C:\Program Files\keyless-agent-vm` and the profile `C:\Users\kavm`. If nothing else uses the hypervisor: `Disable-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform`.
