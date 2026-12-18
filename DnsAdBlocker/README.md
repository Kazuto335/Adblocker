# DNS Ad Blocker

A system-wide ad blocker for Android. Blocks ads and trackers in **every app**, not
just the browser, by filtering DNS on the device. No root. Nothing leaves your phone
except ordinary DNS lookups.

## How it works

Android has no extension layer that other apps run inside, so a port of Adblock Plus
is not possible. The only hook available to a normal app is the network layer:

1. The app registers a `VpnService`. This is a "VPN" in name only — it establishes a
   local tunnel interface and nothing is sent to a remote server.
2. The tunnel advertises a fake DNS server (`10.111.222.1`) and **routes only that one
   address**. Every other packet on the device takes its normal path, untouched.
3. Apps send their DNS queries to that address. The service reads the raw IPv4/UDP
   packets, parses the queried domain, and either:
   - answers `NXDOMAIN` if the domain is on a blocklist, or
   - forwards the query to `1.1.1.1` over a `protect()`ed socket and relays the reply.

Because only DNS is routed through the process, battery cost is negligible and a crash
cannot break normal connectivity.

```
app ──DNS──> 10.111.222.1 (tunnel) ──> AdBlockVpnService
                                         ├── on blocklist? ──> NXDOMAIN
                                         └── otherwise ──────> 1.1.1.1 ──> reply
app ──everything else──────────────────> normal route, never seen by this app
```

## What it cannot do

This is the honest part, and it matters before you invest time:

- **Only domain-level blocking.** Ads served from the same host as the content they sit
  in are invisible to DNS filtering. YouTube pre-rolls, Instagram and Facebook feed ads,
  and most in-app banner SDKs that proxy through the app's own API all get through.
  Expect roughly 60–70% of ads gone, not all of them.
- **No cosmetic filtering.** Desktop Adblock Plus hides leftover empty ad containers by
  rewriting the page. Nothing outside a browser can do that on Android.
- **One VPN slot.** Android allows a single active `VpnService`. Running this means no
  real VPN at the same time.
- **Not shippable on Google Play.** The Device and Network Abuse policy explicitly bars
  "apps that block or interfere with another app displaying ads", and a 2022 update
  extended this to VPN apps that filter traffic locally. Distribute by APK, F-Droid or
  IzzyOnDroid. (This is exactly why AdGuard is not on Play.)

## Build

### Option A — in the cloud, nothing installed locally

`.github/workflows/build-apk.yml` builds the APK on GitHub's runners.

1. Create a repository on GitHub and push this folder to it.
2. Actions tab → **Build APK** → **Run workflow**.
3. When it finishes (3–5 minutes), download **dns-ad-blocker-apk** from the run
   summary. GitHub wraps artifacts in a zip, so unzip it to get the `.apk`.

To skip the zip entirely, push a tag instead and the workflow attaches the APK to
a GitHub Release as a direct download — one tap to install from the phone's browser:

```bash
git tag v1.0 && git push origin v1.0
```

### Option B — locally

You do **not** need to install Kotlin, Gradle or the SDK separately. Android Studio
bundles all three. Install it, open this folder, let it sync, press Run.

From a terminal, with JDK 17 available:

```bash
gradle wrapper --gradle-version 8.9   # once; Android Studio does this for you
./gradlew assembleDebug
```

The APK lands in `app/build/outputs/apk/debug/`. Install it with:

```bash
adb install -r app/build/outputs/apk/debug/app-debug.apk
```

Both options produce a **debug-signed** APK. That installs and runs fine — Android
only objects to an *unsigned* one. You will still need to allow installation from
unknown sources the first time.

## First run

1. Open the app and tap **Update blocklist**. This downloads StevenBlack's unified
   hosts file and AdAway's list — roughly 150,000 domains, a few seconds on Wi-Fi.
   The merged list is cached to internal storage so it survives reboots.
2. Flip **Protection on**. Android shows its connection-request dialog; accept it.
   A key icon appears in the status bar, which is the system telling you a VPN is
   active — that is expected and cannot be hidden.
3. Watch the **Blocked** counter climb.

## Layout

```
app/src/main/java/com/example/dnsadblocker/
├── MainActivity.kt                 Compose UI, VPN consent flow
├── vpn/
│   ├── AdBlockVpnService.kt        Tunnel setup, read loop, upstream forwarding
│   └── PacketUtils.kt              IPv4/UDP parse + build, header checksum
├── dns/
│   └── DnsMessage.kt               Question-name extraction, NXDOMAIN synthesis
└── data/
    ├── BlocklistRepository.kt      Download, parse, cache, subdomain matching
    └── Stats.kt                    Live counters for the UI
```

## Things worth changing

- **Upstream resolver.** `UPSTREAM_DNS` in `AdBlockVpnService`. Plain UDP to `1.1.1.1`
  today; moving to DNS-over-HTTPS would stop your ISP seeing the queries.
- **Blocking answer.** `DnsMessage.nxDomainResponse` returns NXDOMAIN. Some apps retry
  hard on it; synthesising an A record pointing at `0.0.0.0` is the usual alternative.
- **Blocklists.** `BlocklistRepository.DEFAULT_SOURCES`. The parser handles hosts format
  and bare domain lists. AdGuard's `||domain^` syntax needs a separate parser.
- **Memory.** The blocklist is a `HashSet<String>`, roughly 15–20 MB at 150k domains.
  A sorted byte array with binary search, or a trie, would cut that substantially.
- **IPv6.** Only IPv4 DNS is tunnelled. Apps resolving over IPv6 DNS bypass filtering
  on networks that offer it. Adding an IPv6 address and route to the builder, plus
  IPv6 header parsing in `PacketUtils`, closes that gap.
- **Per-app bypass.** `Builder.addDisallowedApplication` already excludes this app;
  the same call lets you exempt banking apps or anything that dislikes a VPN.

## No-code alternative

If you only want the result and not the project: Settings → Network & Internet →
Private DNS → "Private DNS provider hostname" → `dns.adguard-dns.com`. Same DNS-level
blocking, no VPN slot used, no battery cost. The app above exists for when you want
control over the lists and visibility into what is being blocked.
