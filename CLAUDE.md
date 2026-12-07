# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project

`vt-scan.sh` is a single, self-contained Bash script that checks files and directories for malware via the
VirusTotal API v3 (`/api/v3/files`, `/api/v3/analyses`). Runtime dependencies: `bash`, `curl`, `jq`, `sha256sum`,
`find`, GNU `date`. There is no build step and no test suite in the repository.

## Commands

```bash
bash -n vt-scan.sh          # syntax check
shellcheck vt-scan.sh       # must pass without warnings
./vt-scan.sh -h             # print usage
./vt-scan.sh -a ./apikey.txt -vv ./somedir/   # real run (needs a VirusTotal API key file, hits the live API)
```

A real run consumes the API quota (free accounts: 4 requests/minute, 500/day); use `-t` to throttle.

## Architecture

The script runs top to bottom in four stages:

1. **Argument parsing** (`while`/`case` loop): numeric options are validated with `validateIntegerRange`
   against the `MAX_*` constants and normalized with `$((10#...))` so leading zeros are not read as octal.
2. **Init**: `umask 077`, check for `jq`, read the API key from the first matching line of the key file
   (all whitespace incl. `\r` is stripped), then collect files with `find -maxdepth "$P_MAXDEPTH" -type f`.
3. **Scan loop**: per file, `scanFile` is called repeatedly while it returns `1` (report pending), sleeping
   `P_GRACE_DELAY` seconds up to `P_GRACE_ATTEMPTS` times; then optional throttle sleep before the next file.
4. **Summary**: counters and the lists of malicious/suspicious files are printed.

### Scan state machine (`scanFile`)

- Return codes: `0` success, `1` report queued (retry), `2` failed/skipped, `3` match with `--stop-on-match`.
- Looks up the report by SHA-256 (`GET /files/{sha256}`). On `NotFoundError` the file is uploaded once
  (`uploadFile`, which stores `UPLOADED_ANALYSIS_ID`); subsequent retries first poll the analysis via
  `checkUploadedAnalysis` until its status is `completed` (`ANALYSIS_COMPLETED=Y`), then fetch the report again.
- `UPLOADED_ANALYSIS_ID` and `ANALYSIS_COMPLETED` are global per-file state and are reset at the start of each
  file in the main loop.
- `QuotaExceededError` / `429` terminates the whole script via `exitOnQuotaExceeded`.
- Overall verdict: any malicious engine hit → `malicious`; else any suspicious → `suspicious`; else
  `undetected`/`harmless`. This logic is documented in the README "Output" section and must stay in sync.

### Output and logging

- `logMessage LEVEL MSG`: level `0` = result line (always stdout), `1` = debug (`-v`), `2` = trace (`-vv`).
  Levels 1/2 go to the `-l` log file instead of stdout when one is set.
- The result line is pipe-separated: `"verdict"|malicious|suspicious|undetected|harmless|"path"`. Its format
  is a public interface described in the README.
- The API key is passed to `curl` via `--header @-` on stdin so it never appears in the process list. Keep it
  that way and never log the key.
- Upload file paths are escaped for curl's form syntax (`file=@"..."`) so `;`, `,`, `"` and `\` in names work.

## Conventions

- Version and history are duplicated in three places that must be updated together: the script header
  comment, the version line in `showHelp`, and the README (ASCII banner, "What's new", "History").
- Every option change must be reflected in both `showHelp` and the README "Usage" section.
- License is CC BY-NC-ND 4.0.
