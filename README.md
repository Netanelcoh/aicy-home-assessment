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

## With more time

- **Fine-tune the rules with deeper data analysis:** the current merge and classification rules come from analysing the provided scans. With more time I would take that analysis further. I would hand-label the true device behind each sighting and measure which XML fields stay stable for each device across scans, and how reliable each one is. Then I would fine-tune the thresholds (port similarity, when a hostname alone is enough, the shared-MAC split) and the signal weights against those labels, and track how many merges come out wrong or are missed.
- **Persistence:** keep a device and sighting store so history carries over between runs, not only between the first and last scan.
- **Scale to millions of hosts:** today everything runs in memory in one process. The parts that break first are:
  - **Merging** compares each sighting against every device, which is quadratic. Indexes by MAC and by hostname would make it linear.
  - **Loading** parses each XML file whole and keeps every scan in memory. Fix: stream the XML and process scans incrementally against a database (this ties in with Persistence).
  - **The LLM cache** is a single JSON file that is rewritten on every write. Fix: move it to a key-value store or SQLite.
  - **Parsing** runs on one thread, one file at a time. Fix: use a worker pool, sharded by subnet or site.
- **Human review queue** for `shared_mac`, `unknown` and LLM-classified devices.
- **Measure LLM cost and accuracy** on the same labelled set.
