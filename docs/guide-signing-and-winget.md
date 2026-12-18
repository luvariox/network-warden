# Beginner's guide: code signing (SignPath) and winget

This guide is for the project owner. It explains, step by step and assuming no prior experience, how to:

1. **Get the exe code-signed for free** through the SignPath Foundation, so Windows shows a real publisher instead of "Unknown publisher".
2. **List Network Warden on winget**, so anyone can install it with one command: `winget install luvariox.NetworkWarden`.

Do part 1 first if you can: winget's automatic checks (Microsoft Defender and SmartScreen) are kinder to signed files. Neither part is urgent for the beta. Both are worth doing before the final 2.0.0.

---

## Part 1: free code signing with SignPath

### What signing actually does (and doesn't)

When Windows runs a downloaded exe, it checks two things:

- **Who made it.** An unsigned exe shows "Unknown publisher" and the blue *Windows protected your PC* screen. A signed exe shows a named publisher and proves the file wasn't changed after it was built.
- **Its reputation.** SmartScreen also checks how many people have downloaded and run that file or publisher without problems.

> **Be realistic:** signing does **not** make the SmartScreen warning vanish on day one. The certificate is new, so the first releases may still show a warning until enough people have run them. What signing does is let reputation **build up and carry over** between versions. Unsigned files start from zero every release.

With SignPath's free program the publisher shown is **"SignPath Foundation"**, not your name. That's how the free program works: the Foundation holds the certificate and vouches for open-source projects it has checked.

### What you need first (checklist)

| Requirement | Network Warden |
|---|---|
| An OSI-approved open-source license, with no closed-source parts | ✅ MIT, all code open |
| Public source code | ✅ github.com/luvariox/network-warden |
| Release files built automatically from the source (not on your PC) | ✅ GitHub Actions builds the exe |
| Two-factor login (2FA) on every account that can release | ⚠️ turn it on (step 1) |
| A "code signing policy" published on the project page | ⚠️ add it (step 2; I can write it) |
| The project is real and maintained, with a release people use | ✅ beta 1 is out |

Approval is **not automatic**. SignPath reviews each project by hand, and it can take a few weeks.

### Step 1: turn on two-factor login on GitHub

1. On github.com, click your profile picture (top right) → **Settings**.
2. In the left menu: **Password and authentication**.
3. Under *Two-factor authentication*, click **Enable two-factor authentication**.
4. Choose **Authenticator app** (Microsoft Authenticator, Google Authenticator or similar). Scan the QR code with the app and type the 6-digit code it shows.
5. **Download the recovery codes** and store them somewhere safe, such as a password manager or a printed copy. Without them, losing your phone means losing the account.

### Step 2: add a code signing policy to the project

SignPath requires a short section on the project page. I can add it to the README for you; it will look roughly like this:

> **Code signing policy**
> Free code signing provided by SignPath.io, certificate by SignPath Foundation.
> - Committers and reviewers: luvariox
> - Approvers (who approve each signed release): luvariox
>
> **Privacy:** this program doesn't send information to other networked systems unless the user asks for it, apart from the measurements described in [Privacy](#privacy) and the optional update check.

The first line must stay word for word. The Privacy line must match what the app really does; ours lists every server it contacts.

### Step 3: apply

1. Go to **signpath.org** and open the page for open-source projects (the link is usually named *Apply* or *Open Source*).
2. Fill in the form. Useful answers:
   - **Project name:** Network Warden
   - **Repository:** https://github.com/luvariox/network-warden
   - **License:** MIT
   - **What gets signed:** `NetworkWarden.exe`, a Windows app built by GitHub Actions from this repository
   - **Build system:** GitHub Actions (`.github/workflows/release.yml`)
   - **Description:** Windows tray app that monitors internet connection quality and helps users prove problems to their ISP
3. Submit, then watch your email for their questions. Answer them honestly and briefly.

### Step 4: after approval, connect it to GitHub

SignPath will set up the project and give you some names and a secret. You'll need four things:

- your **organization ID** (a long code),
- the **project slug** (e.g. `network-warden`),
- the **signing policy slug** (usually `release-signing`),
- an **API token** (a secret password for the build robot).

Then:

1. In the GitHub repository: **Settings** → **Secrets and variables** → **Actions** → **New repository secret**.
2. Name it `SIGNPATH_API_TOKEN` and paste the token as the value. **Never paste the token in chat, an issue or a file**: secrets are hidden even from people who can read the repository.
3. Tell me the other three values (they're not secret). I'll change the release workflow so it builds the exe, sends it to SignPath to sign, waits, and then publishes the signed file.

### Step 5: every release from then on

1. Push a new tag as usual (I can do this when you say so).
2. SignPath emails you a **signing request**. Open it, check that it comes from the right version and commit, and click **Approve**. This manual approval is part of the deal: nothing is signed without you.
3. The release appears on GitHub with the signed exe.

To check a signed file: right-click `NetworkWarden.exe` → **Properties** → **Digital Signatures** tab. You should see *SignPath Foundation*.

### If SignPath says no

Alternatives, roughly from cheapest:

- **Azure Artifact Signing** (Microsoft's service, formerly *Trusted Signing*): about US $10 a month, but who can sign up (which countries, individuals vs companies) has been limited. Check the current rules before counting on it.
- **A regular code-signing certificate** from a certificate seller: usually US $200–400 a year, with identity checks and a hardware key or cloud signing.
- **Stay unsigned:** fine for a free beta, as long as the README explains the SmartScreen warning (it already does).

---

## Part 2: listing on winget

### What winget is

winget is the app installer built into Windows 10 and 11. Microsoft keeps a public list of apps (the **winget-pkgs** repository on GitHub). Anyone can propose adding an app by sending a small description file called a **manifest**. A robot checks it, and a volunteer moderator approves it.

Once listed, people can install and update with:

```powershell
winget install luvariox.NetworkWarden
winget upgrade luvariox.NetworkWarden
```

### When to do it

**Wait for the final 2.0.0.** People who install with winget expect a stable app, and every new version needs a new manifest. Starting with the stable release keeps things simple.

### Step 1: install the manifest maker

Open **PowerShell** (Start menu → type *PowerShell* → Enter) and run:

```powershell
winget install Microsoft.WingetCreate
```

Close and reopen PowerShell afterwards so the new command is found.

### Step 2: create the manifest

Run this, with the link to the **released** exe (this is the 2.0.0 link that will exist after the final release):

```powershell
wingetcreate new https://github.com/luvariox/network-warden/releases/download/v2.0.0/NetworkWarden.exe
```

It downloads the file, works some things out by itself, and asks the rest. Suggested answers:

| Question | Answer |
|---|---|
| PackageIdentifier | `luvariox.NetworkWarden` (Publisher.App; it can never change later) |
| PackageVersion | `2.0.0` |
| Publisher | `luvariox` |
| PackageName | `Network Warden` |
| License | `MIT` |
| ShortDescription | `Monitors your internet connection and shows where problems are, with reports for your ISP` |
| InstallerType | `portable` (a single exe with no installer) |
| Commands / alias | `networkwarden` (lets people start it by typing that name) |
| PackageUrl / homepage | `https://github.com/luvariox/network-warden` |

For anything else, press Enter to skip it.

### Step 3: submit

At the end, wingetcreate asks whether to submit. Say **yes**. The first time, it asks you to **sign in to GitHub**: it shows a short code, opens a browser page, you enter the code and click **Authorize**. It then creates a pull request on `microsoft/winget-pkgs` from your account.

Then wait:

- A robot runs checks within an hour or so: it downloads the file, scans it with Microsoft Defender and test-installs it. Labels on the pull request show the result.
- If a label says something failed, the pull request has a comment explaining why. Paste it to me and I'll help.
- A moderator reviews and merges it, usually within a few days. **Single-exe ("portable") apps sometimes get extra questions**, so answer them plainly (for example: "it's a tray app; it stores its data in %LOCALAPPDATA%\NetworkWarden").

After the merge it can take a few hours before `winget search NetworkWarden` finds it.

### Step 4: future versions

For each new release, after GitHub has published it:

```powershell
wingetcreate update luvariox.NetworkWarden --version 2.0.1 --urls https://github.com/luvariox/network-warden/releases/download/v2.0.1/NetworkWarden.exe --submit
```

Later I can automate this: the release workflow can send the winget update by itself. It needs one more GitHub secret (a token that can open pull requests from your account), which I'll walk you through when we get there.

### Things to know

- **Every version is permanent.** Once merged, version 2.0.0's manifest stays public. Fixes go in a new version.
- **The exe at the release link must never change.** winget stores the file's fingerprint (SHA256). If the file at that link changes, installs fail, so never re-upload a different exe under the same release.
- **Updates aren't automatic for users:** they run `winget upgrade`, or the app's own update notice tells them.

---

## Sources

- SignPath Foundation terms and requirements: https://signpath.org/terms.html
- Microsoft: creating a winget manifest: https://learn.microsoft.com/windows/package-manager/package/manifest
- Microsoft: submitting to the winget repository: https://learn.microsoft.com/windows/package-manager/package/repository
- winget-create tool: https://github.com/microsoft/winget-create
