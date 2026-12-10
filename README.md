# Network device inventory from nmap scans

Reads every nmap XML scan in `scans/input` and writes `output/inventory.json` (one record per physical device, with type, confidence, evidence and sightings) and `output/changes.md` (what changed between the first and last scan).

## Install and run

Requires Node 20+.


```bash
npm install
export ANTHROPIC_API_KEY=sk-ant-... 
npm start
```
Set `ANTHROPIC_API_KEY` to turn on the LLM fallback; without it (or with `--no-llm`) the run uses rules only. `npm test` runs the tests, with no network calls.

## Decisions

- **The IP address is never identity.** A device is identified by a stable (globally administered) MAC. Randomized MACs or a missing MAC join an existing device only when the **hostname and the profile** (open ports or OS family) both match. If one MAC shows a different hostname **and** a different OS, it is treated as a shared dock or adapter: the device is split and flagged `shared_mac`. Every merge decision is recorded in `merge_notes`.
- **Rules first, LLM only for the leftovers.** A weighted signal table ([signals.ts](src/classification/signals.ts)) scores probes, reliable OS, ports, vendor and hostname. When the top two types score close together, confidence is reduced. Only devices below 0.6 confidence that have some evidence go to the LLM. Devices with no open ports and no hostname become `unknown` and are never sent.
- **Data that can't be trusted is not used.** The following are all ignored: hosts that answer on every port (a firewall), OS guesses made with no open port, nmap's guessed service names, low-confidence probes, version strings, and vendors that make many kinds of device (Dell, HP, Cisco).
- **A bounded, cheap LLM step (Bonus 1).** Devices are sent in batches as summarized facts, never raw XML. Answers are checked against a zod schema, LLM confidence is capped at 0.75, and answers are cached per device, so re-running on the same scans makes no LLM calls. Rate-limit and server errors are retried with backoff. If the LLM fails, its devices become `unknown` and the run still completes.
- **Bad input never stops the run.** Broken or non-nmap files are skipped with a reason. A scan that is a timestamp-shifted copy of another is marked `duplicate` and not used to compute changes. Anything that is not XML is ignored.
- **No framework.** It is a batch job, so it is built from small pure modules (parse, merge, classify, diff) plus a single reader and a single writer, with dependencies passed in so each part can be tested on its own.

## With more time

- **Persistence:** keep a device and sighting store so history carries over between runs, not only between the first and last scan.
- **Stronger identity:** use SSH host keys and TLS certificates to merge devices, and add a UDP scan to find IoT devices and phones that have no open TCP ports.
- **Human review queue** for `shared_mac`, `unknown` and LLM-classified devices.
- **Measure LLM cost and accuracy** on a labelled set, and tune the signal weights against it.
