# Threat Intel Import to NG-SIEM sample Foundry app

This app has a Python function that downloads threat intelligence from multiple public sources:

- _botvrij.eu_: Collects malicious domains, SHA1 file hashes, and IP addresses
- _Emerging Threats_: Gathers compromised IP addresses
- _dan.me.uk_: Downloads Tor exit node IP addresses
- _urlhaus.abuse.ch_: Retrieves malicious URLs

The function then converts this data to CSV files by:

- Parsing various file formats and structures
- Validating entries (especially IP addresses)
- Organizing the data into appropriate fields for SIEM ingestion:
    - IP addresses: destination.ip
    - Domains: dns.domain.name
    - File hashes: file.hash.sha1
    - URLs: url.original

Finally, it uploads lookup files to NG-SIEM using FalconPy:

- Uploads CSVs to the specified NG-SIEM repository (default: "search-all")
- Returns status information for each processed file

## Prerequisites

- **Falcon Foundry, Falcon Insight, Falcon Next-Gen SIEM, or Charlotte Agentic SOAR.** Any one of these [lets you install Foundry apps](https://docs.crowdstrike.com/access?ft:originId=y3b1305d). The base [execution entitlement tier](https://docs.crowdstrike.com/access?ft:originId=oe5fed33) includes 10,000 action executions a month.
- **Falcon Next-Gen SIEM.** The app uploads its CSV files as Falcon Next-Gen SIEM lookup files, so your CID needs it to store and use them.
- **Threat intel feeds.** The function downloads from public feeds at botvrij.eu, rules.emergingthreats.net, dan.me.uk, and urlhaus.abuse.ch. None of them needs an account or API key.
- **Scopes.** The app asks for `humio-auth-proxy:write` so its function can upload lookup files to Falcon Next-Gen SIEM. It needs no API client.
- **Roles.** Installing needs App User, App Developer, or Falcon Administrator. The app defines no roles of its own, so anyone in your CID can run its workflow.

After installing this app, you can find its workflow in **Fusion SOAR** > **Workflows**. This workflow:

- Runs automatically at 3:00 AM Eastern Time (America/New_York) every day
- Can also be triggered manually through the CrowdStrike platform

The source code for this app can be found on GitHub: <https://github.com/CrowdStrike/foundry-sample-ngsiem-importer>. 
