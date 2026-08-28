# Inside a Fresh Multi-Architecture Linux DDoS Bot Build

By Bobbeh Rhino  
Published: 2026-08-27  
Updated: 2026-08-27

## Summary

On August 27, 2026, my Cowrie honeypot captured an infection script distributing six Linux ELF payloads for ARM and MIPS devices. The files were newly uploaded that morning and were still live when I collected them.

Static reverse engineering found a Linux DDoS bot with:

- Six architecture-specific builds
- A custom encrypted configuration table
- A newly registered controller domain
- A fallback controller IP that also hosted the payloads
- Eleven controller-selected attack handlers
- Game and protocol-specific flood traffic
- Process inspection and competitor-killing logic
- QEMU and VMware checks
- No ClamAV detection across the six captured builds

The payload host already had a history in URLhaus, so I am treating this as a fresh, previously unindexed build set behind known infrastructure. I am not claiming a newly discovered malware family.

No payload was executed during this research.

## Initial capture

The shell script tried several common writable directories, downloaded a payload into a short hidden filename, marked it executable, and launched it with the argument `telnet.wget`. It repeated this for each supported architecture:

| File | Architecture | SHA-256 |
|---|---|---|
| `lul.arm` | ARM | `c681b78a2922dae0d3c49919b80d23b34343ba9463303d5f53ec16ec4e2cf24f` |
| `lul.arm5` | ARMv5 | `9bb9171ef0c05583e8c432e46a217912722abf8e344913f25bc36bb9a4a94802` |
| `lul.arm6` | ARMv6 | `53ad3b3ba81cfb1b96d8c1e2c92fb3ee7fb693d92144c786ad29df41e8298a88` |
| `lul.arm7` | ARMv7 | `56c2e73c1f6e68d3ab347f46c9db1ebf948bd0891cf3fd28ebf04479cec0796c` |
| `lul.mips` | MIPS big-endian | `3c877d369e9c087edcc49a932daa12bc0c72a4ccda9395d74cd2d51402146d50` |
| `lul.mpsl` | MIPS little-endian | `339285484b60a51ae06e6e8d59cf177d5fda512f49eb38aaf8ef9b10e3b55703` |

The server returned `Last-Modified` timestamps between 08:14:07 and 08:14:13 UTC on August 27 for the first three checked builds. This was not a stale sample sitting in an old archive. It was an active deployment set.

## The configuration was encrypted

Normal string extraction revealed attack-related words and protocol banners, but no controller address. Ghidra analysis identified a table initializer followed by a custom stream decoder.

The decoder derives a 16-byte key from the table index, four embedded seed arrays, and a 256-byte substitution table. It then builds and shuffles a 256-byte state array before XOR-decoding each table entry. The design resembles an RC4-style state machine, but the key schedule and output mixing are custom.

Reimplementing that routine recovered the hidden configuration:

| Entry | Decoded value |
|---|---|
| Controller | `con[.]indianboatparty[.]st` |
| Fallback controller | `2[.]26[.]136[.]128` |
| Marker or route | `/carrier` |
| VM checks | `qemu`, `vmware` |
| Download tools | `wget`, `curl`, `tftp`, `ftpget`, `nc` |
| Self path | `/proc/self/exe` |
| OOM controls | `/proc/self/oom_adj`, `/proc/self/oom_score_adj` |

The connection routine resolves the hostname, falls back to the embedded IP, and selects one of eight high-numbered ports:

`25991, 27103, 28337, 29447, 30123, 31999, 32789, 33445`

The controller hostname had no A or AAAA response during analysis. The parent domain was created on August 10, 2026 and used Cloudflare authoritative DNS.

## Attack capabilities

The bot registers eleven attack handlers that the controller can select by numeric command. The static code supports raw UDP and TCP packet generation together with application-shaped traffic.

Readable artifacts include:

- `TSource Engine`
- `fortnite`
- `siege`
- `rainbow`
- `discord`
- `voice`
- `raknet`
- `handshake`

The bot also contains SSH identification strings for OpenSSH 7.4, 8.9, and 9.6, libssh 0.10.6, and PuTTY 0.81. These are used to make traffic resemble protocol handshakes rather than ordinary random-byte floods.

The process-management code walks `/proc`, checks command lines and executable paths, detects deleted executables, forks worker processes, and kills selected processes. It also reads network-interface state and touches reverse-path filtering settings. That combination is consistent with an IoT bot that removes competing malware and keeps its attack workers alive.

## Detection gap

I scanned all six current payloads with ClamAV 1.4.5 using 3,628,033 known signatures. None were detected. A separate known Mirai/Gafgyt control sample was detected during the same session, which confirmed the scanner was functioning.

I wrote a YARA rule from the shared protocol strings and Linux paths. It matched all six architecture builds, did not match the unrelated control, and returned zero matches across `/usr/bin` on the analysis host.

- [YARA rule](./yara/carrier-lul-bot.yar)
- [Machine-readable IOC list](./iocs/carrier-lul-iocs.csv)

## How new is it?

The six hashes, controller hostname, and parent domain returned no indexed results in searches performed on August 27. Public URLscan search also returned no records for the domain.

The delivery infrastructure itself was already known. URLhaus had tracked the exact `lul.arm` URL since July and recorded other hashes previously served from it. The current August 27 hash was not present in the indexed record during my check. The host also had many other malicious URL records.

The accurate description is:

> A fresh, unindexed, multi-architecture Linux DDoS bot build set and controller update distributed through previously known malware infrastructure.

Calling it a new family or zero-day would go beyond the evidence.

## Indicators

Network indicators are defanged here:

- Payload and fallback controller: `2[.]26[.]136[.]128`
- Controller hostname: `con[.]indianboatparty[.]st`
- Parent domain: `indianboatparty[.]st`
- Payload paths: `/lul.arm`, `/lul.arm5`, `/lul.arm6`, `/lul.arm7`, `/lul.mips`, `/lul.mpsl`
- Marker: `/carrier`
- Launch argument: `telnet.wget`

The full hashes are listed above and in the accompanying CSV.

## Defensive actions

- Block the IP, domain, and controller ports where policy permits.
- Hunt for the `/carrier` marker, `telnet.wget` argument, and `lul.*` download names.
- Search shell and web-proxy logs for the six payload paths.
- Check IoT and embedded Linux devices for unknown static ELF processes and deleted executables still running from `/proc`.
- Use the YARA rule against quarantined Linux ELF collections.
- Do not execute the samples on an analyst workstation. Use an isolated malware lab if runtime confirmation is required.

## Research limits

This report is based on honeypot telemetry and static analysis. I did not execute the payloads, contact the controller ports, or observe live attack commands. The controller hostname was not resolving during the check. Absence from public search does not prove that private feeds or vendors have never seen these files.

## Disclosure status

At publication time, the evidence package was prepared for the hosting abuse contact, URLhaus, MalwareBazaar, the domain registrar, and Cloudflare. Publication does not mean those parties have acknowledged or acted on the reports.

## References

- [Existing URLhaus record for the ARM delivery URL](https://urlhaus.abuse.ch/url/3891888/)
- [URLhaus record for the payload host](https://urlhaus.abuse.ch/host/2.26.136.128/)
- [URLhaus submission policy](https://urlhaus.abuse.ch/api/#submit)
- [MalwareBazaar submission page](https://bazaar.abuse.ch/upload/)
