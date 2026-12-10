# Network changes

Compared **scan-2026-11-02.xml** (first) with **scan-2026-11-06.xml** (last).

## New (2)

- `mac-b04f136a02d9-2` lt-fin-07 (workstation, 10.20.0.104)
- `mac-1866da7c4030` lt-new-hire (workstation, 10.20.0.108)

## Disappeared (2)

_Scans run at 02:00 and are TCP-only: a device that is switched off at night or has no open TCP port looks gone without being gone._

- `mac-b04f136a02d9` mbp-ops-03 (workstation, 10.20.0.104)
- `mac-0080772c9d31` (printer, 10.20.0.31)

## Changed (2)

- `mac-0050569a1212` web01 (server, 10.20.0.12): OS: Linux 5.0 - 5.14 -> Linux 6.1 - 6.8
- `mac-0050569a1313` db01 (server, 10.20.0.13): ports opened: 6379

## IP changes (3)

- `host-jamie-iphone` jamie-iphone (phone, 10.20.0.137): 10.20.0.112 -> 10.20.0.137
- `mac-1866da445c24` lt-sales-01 (workstation, 10.20.0.71): 10.20.0.70 -> 10.20.0.71
- `mac-3cd92b52a825` lt-sales-02 (workstation, 10.20.0.70): 10.20.0.73 -> 10.20.0.70

## Skipped files (1)

- scan-2026-11-04-rerun.xml: invalid XML at line 2796: Attributes for 'port' have open quote.

## Notes

- scan-2026-11-03.xml is a timestamp-shifted copy of scan-2026-11-02.xml; its sightings are kept but it is not used as a diff endpoint.
- scan-2026-11-07.xml is a timestamp-shifted copy of scan-2026-11-06.xml; its sightings are kept but it is not used as a diff endpoint.
- Shared MAC (dock/adapter used by more than one machine): `mac-b04f136a02d9` mbp-ops-03 (workstation, 10.20.0.104), `mac-b04f136a02d9-2` lt-fin-07 (workstation, 10.20.0.104).
- 3 device(s) left `unknown` (not enough evidence): `mac-dca6325f0b37` (unknown, 10.20.0.120), `mac-8c79f53ea060` (unknown, 10.20.0.60), `ip-10-20-0-141-scan-2026-11-04` (unknown, 10.20.0.141).
