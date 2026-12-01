# Executable-bit audit for `installer` deployments

## Permission pipeline (real write entry points)

- Source flag: `WheelFile.get_contents` reads the ZIP Unix mode (`external_attr >> 16`) and sets `is_executable = S_ISREG(mode) and mode & 0o111`.
- Core dispatch: `install()` passes that flag to `destination.write_file`; entry points from `entry_points.txt` go through `destination.write_script`.
- Destination policy: regular files are opened with the umask in effect and only chmod-ed when `is_executable` is true (`make_file_executable`: `0o777 & ~umask | 0o111`). Generated POSIX entry points are always made executable and then mirror read bits onto the exec bits.

## Wheel input declarations

| Wheel member | Declared mode | WheelFile is_executable |
| --- | --- | --- |
| `auditsmall-1.0.0.data/data/auditsmall/payload.bin` | 0o0644 | False |
| `auditsmall-1.0.0.data/data/auditsmall/runnable.bin` | 0o0755 | True |
| `auditsmall-1.0.0.data/headers/auditsmall.h` | 0o0644 | False |
| `auditsmall-1.0.0.data/scripts/declared-tool` | 0o0755 | True |
| `auditsmall-1.0.0.data/scripts/plain-script` | 0o0644 | False |
| `auditsmall-1.0.0.dist-info/METADATA` | 0o0644 | False |
| `auditsmall-1.0.0.dist-info/RECORD` | 0o0644 | False |
| `auditsmall-1.0.0.dist-info/WHEEL` | 0o0644 | False |
| `auditsmall-1.0.0.dist-info/entry_points.txt` | 0o0644 | False |
| `auditsmall-1.0.0.dist-info/top_level.txt` | 0o0644 | False |
| `auditsmall/__init__.py` | 0o0644 | False |
| `auditsmall/_run_marker.py` | 0o0644 | False |
| `auditsmall/cli.py` | 0o0644 | False |

## Install under umask 0o022

Shared directory `data` configured as 0o2775; after install 0o0775 (setgid retained: `False`).

### Directory modes

| Directory | Mode | setgid |
| --- | --- | --- |
| `data` | 0o0775 | False |
| `data/auditsmall` | 0o0700 | False |
| `headers` | 0o0700 | False |
| `platlib` | 0o0700 | False |
| `purelib` | 0o0700 | False |
| `purelib/auditsmall` | 0o0755 | False |
| `purelib/auditsmall-1.0.0.dist-info` | 0o0755 | False |
| `scripts` | 0o0700 | False |

### File modes

| Scheme | Deployed path | Role | Entry says exec | Final mode | Final exec bit |
| --- | --- | --- | --- | --- | --- |
| data | `auditsmall/payload.bin` | wheel member | False | 0o0755 | True |
| data | `auditsmall/runnable.bin` | wheel member | True | 0o0755 | True |
| headers | `auditsmall.h` | wheel member | False | 0o0644 | False |
| purelib | `auditsmall-1.0.0.dist-info/METADATA` | wheel member | False | 0o0644 | False |
| purelib | `auditsmall-1.0.0.dist-info/RECORD` | generated RECORD (finalize_installation) | None | 0o0644 | False |
| purelib | `auditsmall-1.0.0.dist-info/WHEEL` | wheel member | False | 0o0644 | False |
| purelib | `auditsmall-1.0.0.dist-info/entry_points.txt` | wheel member | False | 0o0644 | False |
| purelib | `auditsmall-1.0.0.dist-info/top_level.txt` | wheel member | False | 0o0644 | False |
| purelib | `auditsmall/__init__.py` | wheel member | False | 0o0644 | False |
| purelib | `auditsmall/_run_marker.py` | wheel member | False | 0o0644 | False |
| purelib | `auditsmall/cli.py` | wheel member | False | 0o0644 | False |
| scripts | `auditsmall-cli` | generated console entry point -> auditsmall.cli:main | True | 0o0755 | True |
| scripts | `auditsmall-gui` | generated gui entry point -> auditsmall.gui:launch | True | 0o0755 | True |
| scripts | `declared-tool` | wheel member | True | 0o0755 | True |
| scripts | `plain-script` | wheel member | False | 0o0644 | False |

Safety and inheritance checks:

- Package code executed: `False` (sentinel imported: `False`, __pycache__: none).
- Preseeded `data/auditsmall/payload.bin`: 0o0755 -> 0o0755; unexplained exec bit retained without a declaration: `True`.

## Install under umask 0o027

Shared directory `data` configured as 0o2775; after install 0o0775 (setgid retained: `False`).

### Directory modes

| Directory | Mode | setgid |
| --- | --- | --- |
| `data` | 0o0775 | False |
| `data/auditsmall` | 0o0700 | False |
| `headers` | 0o0700 | False |
| `platlib` | 0o0700 | False |
| `purelib` | 0o0700 | False |
| `purelib/auditsmall` | 0o0750 | False |
| `purelib/auditsmall-1.0.0.dist-info` | 0o0750 | False |
| `scripts` | 0o0700 | False |

### File modes

| Scheme | Deployed path | Role | Entry says exec | Final mode | Final exec bit |
| --- | --- | --- | --- | --- | --- |
| data | `auditsmall/payload.bin` | wheel member | False | 0o0755 | True |
| data | `auditsmall/runnable.bin` | wheel member | True | 0o0751 | True |
| headers | `auditsmall.h` | wheel member | False | 0o0640 | False |
| purelib | `auditsmall-1.0.0.dist-info/METADATA` | wheel member | False | 0o0640 | False |
| purelib | `auditsmall-1.0.0.dist-info/RECORD` | generated RECORD (finalize_installation) | None | 0o0640 | False |
| purelib | `auditsmall-1.0.0.dist-info/WHEEL` | wheel member | False | 0o0640 | False |
| purelib | `auditsmall-1.0.0.dist-info/entry_points.txt` | wheel member | False | 0o0640 | False |
| purelib | `auditsmall-1.0.0.dist-info/top_level.txt` | wheel member | False | 0o0640 | False |
| purelib | `auditsmall/__init__.py` | wheel member | False | 0o0640 | False |
| purelib | `auditsmall/_run_marker.py` | wheel member | False | 0o0640 | False |
| purelib | `auditsmall/cli.py` | wheel member | False | 0o0640 | False |
| scripts | `auditsmall-cli` | generated console entry point -> auditsmall.cli:main | True | 0o0751 | True |
| scripts | `auditsmall-gui` | generated gui entry point -> auditsmall.gui:launch | True | 0o0751 | True |
| scripts | `declared-tool` | wheel member | True | 0o0751 | True |
| scripts | `plain-script` | wheel member | False | 0o0640 | False |

Safety and inheritance checks:

- Package code executed: `False` (sentinel imported: `False`, __pycache__: none).
- Preseeded `data/auditsmall/payload.bin`: 0o0755 -> 0o0755; unexplained exec bit retained without a declaration: `True`.

## Install under umask 0o077

Shared directory `data` configured as 0o2775; after install 0o0775 (setgid retained: `False`).

### Directory modes

| Directory | Mode | setgid |
| --- | --- | --- |
| `data` | 0o0775 | False |
| `data/auditsmall` | 0o0700 | False |
| `headers` | 0o0700 | False |
| `platlib` | 0o0700 | False |
| `purelib` | 0o0700 | False |
| `purelib/auditsmall` | 0o0700 | False |
| `purelib/auditsmall-1.0.0.dist-info` | 0o0700 | False |
| `scripts` | 0o0700 | False |

### File modes

| Scheme | Deployed path | Role | Entry says exec | Final mode | Final exec bit |
| --- | --- | --- | --- | --- | --- |
| data | `auditsmall/payload.bin` | wheel member | False | 0o0755 | True |
| data | `auditsmall/runnable.bin` | wheel member | True | 0o0711 | True |
| headers | `auditsmall.h` | wheel member | False | 0o0600 | False |
| purelib | `auditsmall-1.0.0.dist-info/METADATA` | wheel member | False | 0o0600 | False |
| purelib | `auditsmall-1.0.0.dist-info/RECORD` | generated RECORD (finalize_installation) | None | 0o0600 | False |
| purelib | `auditsmall-1.0.0.dist-info/WHEEL` | wheel member | False | 0o0600 | False |
| purelib | `auditsmall-1.0.0.dist-info/entry_points.txt` | wheel member | False | 0o0600 | False |
| purelib | `auditsmall-1.0.0.dist-info/top_level.txt` | wheel member | False | 0o0600 | False |
| purelib | `auditsmall/__init__.py` | wheel member | False | 0o0600 | False |
| purelib | `auditsmall/_run_marker.py` | wheel member | False | 0o0600 | False |
| purelib | `auditsmall/cli.py` | wheel member | False | 0o0600 | False |
| scripts | `auditsmall-cli` | generated console entry point -> auditsmall.cli:main | True | 0o0711 | True |
| scripts | `auditsmall-gui` | generated gui entry point -> auditsmall.gui:launch | True | 0o0711 | True |
| scripts | `declared-tool` | wheel member | True | 0o0711 | True |
| scripts | `plain-script` | wheel member | False | 0o0600 | False |

Safety and inheritance checks:

- Package code executed: `False` (sentinel imported: `False`, __pycache__: none).
- Preseeded `data/auditsmall/payload.bin`: 0o0755 -> 0o0755; unexplained exec bit retained without a declaration: `True`.
