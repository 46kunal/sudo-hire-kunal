# sudo hire kunal

Portfolio site for Kunal Yawatkar. Security engineering, full-stack, AI and IoT.

**Status: work in progress.** The page markup is in. Styles, scripts and the interactive demos come next.

## What's planned

- **Case files.** Each project is written up as an incident report: summary, findings, architecture, remediation, lessons.
- **The lab.** Four in-browser demos built on the real project logic:
  - Tamper with a SHA-256 hash-chained audit log (PolicyGuard)
  - Sign a mandate with Ed25519 and run it through a deterministic cart guard (MandatePay)
  - Wear out a pump and watch a two-sided CUSUM detector fire (virtual flow meter)
  - Contextual risk scoring with CVSS, EPSS, KEV, criticality and exposure (Aegis V2)
- **Attack-path map.** BFS blast radius on a skills graph and on a small lab network.
- **Site security posture.** A header self-audit, a signed CV you can verify in the browser, an XSS sandbox protected by the page's CSP, and a hash-chained build log.
- **Terminal mode.** Press `` ` ``. Recruiter mode turns it all off.
- **A CTF flag** in three parts.

## Stack

Plain HTML, CSS and JavaScript modules. No framework, no build step, no third-party scripts. Built to deploy on Vercel so it can send strict security headers.
