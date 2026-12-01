<img src="https://raw.githubusercontent.com/RyanDFIR/hindsight/main/documentation/clearer-in-hindsight.jpg" alt="Browser history is clearer in Hindsight" width="100%"/>

Hindsight
=========

Internet history forensics for Google Chrome/Chromium and Mozilla Firefox

Hindsight is a free tool for analyzing web artifacts. It started with the browsing history of the Google Chrome web browser, has expanded to support other Chromium-based applications, and now also parses Mozilla Firefox profiles. Hindsight can parse a number of different types of web artifacts, including URLs, download history, cache records, bookmarks, autofill records, saved passwords, preferences, browser extensions, HTTP cookies, and Local Storage records (HTML5 cookies). Once the data is extracted from each file, it is correlated with data from other history files and placed in a timeline.

It has a simple web UI - to start it, run "hindsight_gui.py" (or on Windows, the packaged "hindsight_gui.exe") and visit http://localhost:8080 in a browser:  

<img src="https://raw.githubusercontent.com/RyanDFIR/hindsight/main/documentation/interface-v2.gif"/>

The only field you are required to complete is "Profile Path". This is the location of the browser profile you want to analyze (the default profile paths for different OSes are listed at the bottom of this page). Click "Run" and you'll be taken to the results page in where you can save the results to a spreadsheet (or other formats). 

## Manual Installation

Hindsight needs Python 3.11 or newer. To install it (both the command line tool and the web interface), do:
```sh
pip install pyhindsight
```

The "View SQLite DB in Browser" feature in the Hindsight web interface is not part of that install. It is only available when running Hindsight from a clone of this repository, and it needs Node.js and npm to build. From the root of the clone, run:
```sh
sh install-js.sh
```

## Command Line

There also is a command line version of Hindsight - hindsight.py or hindsight.exe. After a pip install it is also available as `hindsight`, and the web interface as `hindsight-gui`. The user guide in the documentation folder covers many topics, but the info below should get you started with the command line version:

Example usage:  \> hindsight.py -i "C:\Users\Ryan\AppData\Local\Google\Chrome\User Data\Default" -o test_case

Command Line Options:

| Option         | Description                                             |
| -------------- | ------------------------------------------------------- |
| -i or --input  | Path to a browser profile, or a parent directory to search recursively for profiles |
| -o or --output | Name of the output file (without extension) |
| -f or --format | Output format (default is XLSX; other options are SQLite, JSONL and `correlation`) |
| -c or --cache  | Path to the cache directory; only needed if the directory is outside the given "input" directory. Mac systems are setup this way by default. |
| -b or --browser_type | Force one browser for every profile: Chrome, Edge, Brave, Vivaldi, Firefox or Tor (case-insensitive; Chromium is an alias for Chrome). Omit to auto-detect each profile. |
| -l or --log	 | Location Hindsight should log to (will append if exists) |
| --log-level | How much detail to write to the log: debug, info (the default), warning or error. Use debug when reporting a bug |
| -h or --help   | Shows these options and the default Chrome data locations |
| -t or --timezone | Display timezone for the timestamps in the output (all formats): an IANA name such as `Asia/Kolkata` or `America/New_York`, or an offset from UTC such as `UTC+05:30` |
| --only or --artifacts | Only parse these artifacts (comma-separated; repeatable) |
| --skip or --exclude | Parse everything except these artifacts (comma-separated; repeatable) |
| --list-artifacts | Print the artifact names accepted by `--only` and `--skip`, then exit |

When the input contains profiles from several browsers, omit `--browser_type` to
let Hindsight detect each profile separately. Use the override only when you intend
to treat every discovered profile as the specified browser.

## Selecting Which Artifacts to Parse

By default, Hindsight parses every artifact it finds. `--only` and `--skip` narrow that
down, which is useful for quick triage and for skipping the cache when it is large and
not relevant to the question at hand.

```
hindsight.py -i <profile> --only history,downloads
hindsight.py -i <profile> --skip cache
hindsight.py -i <profile> --only user-activity --skip sessions
```

Artifact names are browser-neutral: `history` selects Chrome's `History` URL records and
Firefox's `places.sqlite` URL records, so the same command works on either. Names are
case-insensitive, and spaces, underscores, and hyphens are interchangeable
(`local-storage`, `local_storage`, and `"Local Storage"` are the same name).

Group names can be used anywhere an artifact name can, and select everything under them:
`user-activity`, `website-storage`, `browser-extensions`, `configuration`, plus `caches`
(every cache artifact) and `all`. `--only` and `--skip` can be combined, with `--skip`
further narrowing `--only`.

Run `hindsight.py --list-artifacts` for the full list with descriptions and aliases.

An artifact excluded by a filter is reported as `[ skipped ]` during the run and noted in
the log, so a report that omits an artifact stays distinguishable from a profile that
never had it. An unrecognized name is an error rather than being ignored, so a typo can't
quietly produce a report covering the wrong artifacts.

Note that version detection still reads the profile's database schemas, so filtering does
not change the detected browser version.

## Download-chain Correlation Export

The same download link can appear in several data sources (Chrome's History SQLite
`downloads` table and the `shared_proto_db` DownloadMetadata LevelDB, for example), and
the same URL can also be downloaded twice as two separate tasks. The correlation export
answers "one download leaving multiple traces, or a second download?" without merging on
URL alone:

- traces are joined only on shared stable download identifiers (the browser GUID, within
  the same profile);
- every trace keeps its source's own fields and the raw timestamp integers with their
  unit, epoch and precision;
- each trace carries a locator back to the original record (`History` -> `downloads` row
  id, or `shared_proto_db` -> LevelDB key `21_<guid>` and sequence);
- a source that could not be read fully still contributes its recovered traces, and the
  affected link groups and events are marked `pending_verification` with the exact
  unparsed file and reason.

Run the focused exporter (downloads-only parse, JSON + Markdown):

```
python -m pyhindsight.download_correlation -i <profile> -o investigation
# writes investigation.correlation.json and investigation.correlation.md
```

Or produce the same report from the main CLI alongside the normal run:

```
hindsight.py -i <profile> -o case -f correlation
# writes case.correlation.json and case.correlation.md
```

A small deterministic browser-profile stand-in that arranges the two-download scenario
(one download spanning History and shared_proto_db, with a damaged proto log tail) lives
in `tests/fixtures/chrome_download_correlation/`; its `make_fixture.py` regenerates the
profile and `tests/test_download_correlation.py` verifies the evidence chain end to end.

## Default Profile Paths

The Chrome default profile folder default locations are:
* WinXP:   \[userdir\]\Local Settings\Application Data\Google\Chrome\User Data\Default
* Windows Vista and later: \[userdir\]\AppData\Local\Google\Chrome\User Data\Default
* Linux:   \[userdir\]/.config/google-chrome/Default
* macOS:   \[userdir\]/Library/Application Support/Google/Chrome/Default
* iOS:   \Applications\com.google.chrome.ios\Library\Application Support\Google\Chrome\Default
* Android: /userdata/data/com.android.chrome/app_chrome/Default
* CrOS: \home\user\\<GUID\>

Firefox keeps each profile in its own folder, named with a random prefix (for example `ab12cd34.default-release`). The default locations of those folders are:
* Windows: \[userdir\]\AppData\Roaming\Mozilla\Firefox\Profiles\\<profile\>
* Linux:   \[userdir\]/.mozilla/firefox/\<profile\>
* macOS:   \[userdir\]/Library/Application Support/Firefox/Profiles/\<profile\>

## Feature Requests

Please [file an issue](https://github.com/RyanDFIR/hindsight/issues/new/choose) if you have an idea for a new feature (or spotted something broken).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for how to set up, run the two test suites, and get
the browser profile corpus the end-to-end tests parse.
