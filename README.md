# sudo hire kunal

Portfolio site for Kunal Yawatkar: security engineering, full-stack, AI and IoT.

Plain HTML, CSS and JavaScript modules. No framework, no build step, no cookies, and no third-party requests: scripts, styles and fonts are all served from this site.

## What's on the page

- **Case files.** Four projects (MandatePay, Aegis V2, PolicyGuard, the virtual flow meter) written up as incident reports: summary, findings, architecture, remediation, lessons.
- **The lab.** Four demos that run the real project logic in the browser:
  - Tamper with a SHA-256 hash-chained audit log, then try to hide it (PolicyGuard's `hash_chain.py` format, byte for byte)
  - Sign a mandate with Ed25519 and run carts through a deterministic guard, including a prompt-injection case (MandatePay)
  - Wear out a pump and watch a two-sided CUSUM fire (`vfm/slowloop.py`)
  - Contextual risk score from CVSS, EPSS, KEV, criticality and exposure (Aegis `risk_engine.py`)
- **Attack-path map.** BFS blast radius on a skills graph and on a small lab network, with ranked attack chains up to 5 hops.
- **Site security posture.** A header self-audit your browser runs on the live response, a signed CV you can verify, an XSS sandbox guarded by the page's CSP, a STRIDE threat model and a hash-chained build log.
- **Terminal mode** (press `` ` ``), **Recruiter mode** (plain one-page view, or link to `/?recruiter`) and a **three-part CTF**.

## Run it locally

```sh
node tools/serve.mjs
```

Open http://localhost:8080. The local server sends the same security headers as `vercel.json`, so the header audit shows the real grade.

## Deploy

Import this repo into Vercel. `vercel.json` sets the CSP, HSTS and other headers. GitHub Pages works too, but it can't send custom headers, so the page falls back to its `<meta>` CSP and the audit grade drops.

## Update the CV

```sh
node tools/sign-cv.mjs path/to/new-cv.pdf
node tools/log-build.mjs "Update CV"
```

The private key is created on first run in `.keys/`, which is git-ignored and vercel-ignored. Back it up. Publish the key fingerprint on your GitHub profile README so visitors can check the key through a second channel.

## Log a site update

```sh
node tools/log-build.mjs "what changed"
```

Each entry hashes the previous one plus a digest of every published file. The page re-verifies the chain on every visit. The format matches PolicyGuard, so its Python `verify_chain()` accepts `build-log.json` as is.

## Layout

```
index.html            the page
css/main.css          all styles (no inline styles: the CSP forbids them)
js/                   one module per feature, loaded independently
cv/                   signed CV, detached signature, public key
vault/                CTF flag check
assets/fonts/         self-hosted fonts (SIL OFL 1.1, licenses alongside)
.well-known/          security.txt
tools/                local server, CV signer, build logger
vercel.json           security headers
```

## Design notes

The visual pass follows [unslop](https://github.com/heydamir/unslop) by Damir (CC BY 4.0): one neutral ink ramp, a single gold accent taken from the CV, weights 400 to 500, sentence case, one easing curve and a single entrance on load.
