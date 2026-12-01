import json
import logging
import os
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import quote, urlparse

from pipenv import pep508checker
from pipenv.utils import Confirm, console, err
from pipenv.utils.internet import _strip_credentials_from_url
from pipenv.utils.processes import run_command
from pipenv.utils.project import ensure_project
from pipenv.utils.requirements import redact_auth_from_url
from pipenv.utils.shell import project_python
from pipenv.vendor import plette


# ---------------------------------------------------------------------------
# Authenticated-index credential plumbing
#
# Package indexes may carry HTTP basic-auth credentials in their URL.  Those
# credentials have to survive *inside* pipenv — in the argv we build, the
# temporary requirements file we write, and the scanner result object — while
# everything surfaced to a shared CI log (public command line, error text and
# summaries) is reduced to the configured index *names*.  See
# tests/unit/test_scan_index_credentials.py for the boundary contract.
# ---------------------------------------------------------------------------


@dataclass
class IndexCredential:
    """In-process view of one authenticated package index."""

    name: str
    url: str
    host: str
    username: str
    password: str


@dataclass
class SafetyScanResult:
    """Raw, in-process result of invoking the Safety scanner.

    This object intentionally retains the full (credential-bearing) command
    and output.  It must never be printed directly; route any externally
    visible text through :func:`redact_text` /
    :meth:`ScanDiagnostics.public_summary`.
    """

    command: list
    launched: bool
    returncode: object = None
    stdout: str = ""
    stderr: str = ""
    launch_error: str = ""


@dataclass
class ScanDiagnostics:
    """Diagnostics operators need, with the public view redacted."""

    raw_result: SafetyScanResult
    index_credentials: list
    temp_files: list = field(default_factory=list)
    extra_secrets: list = field(default_factory=list)

    @property
    def scan_started(self) -> bool:
        return self.raw_result.launched

    @property
    def failed_index_names(self) -> list:
        return [entry.name for entry in self.index_credentials]

    def public_summary(self) -> str:
        """Human-readable, credential-free summary for shared CI output."""
        lines = []
        if self.failed_index_names:
            lines.append(
                "Configured indexes: " + ", ".join(self.failed_index_names)
            )
        lines.append(f"Scan started: {self.scan_started}")
        if self.raw_result.returncode is not None:
            lines.append(f"Exit code: {self.raw_result.returncode}")
        if self.temp_files:
            lines.append("Temporary files: " + ", ".join(self.temp_files))
        public_command = build_redacted_command(
            self.raw_result.command,
            self.index_credentials,
            extra_secrets=self.extra_secrets,
        )
        lines.append("Command: " + " ".join(public_command))
        return redact_text(
            "\n".join(lines),
            self._all_secrets(),
            index_credentials=self.index_credentials,
        )

    def _all_secrets(self) -> list:
        secrets = list(self.extra_secrets)
        for entry in self.index_credentials:
            secrets.extend([entry.password, entry.username])
        return secrets


def collect_index_credentials(project):
    """Extract authenticated indexes from the project's Pipfile sources.

    Returns :class:`IndexCredential` objects retaining the real credentials
    for in-process use.  Sources without embedded credentials are skipped.
    """
    try:
        sources = project.sources.pipfile_sources()
    except Exception:
        return []

    if not isinstance(sources, (list, tuple)):
        return []

    credentials = []
    for source in sources:
        if not isinstance(source, dict):
            continue
        url = source.get("url")
        if not url:
            continue
        stripped, creds = _strip_credentials_from_url(url)
        if creds is None:
            continue
        username, password = creds
        host = urlparse(stripped).hostname or ""
        credentials.append(
            IndexCredential(
                name=source.get("name") or host or stripped,
                url=url,
                host=host,
                username=username,
                password=password,
            )
        )
    return credentials


def _index_requirement_lines(index_credentials):
    """Render authenticated indexes as pip requirements-file index directives.

    The full credentialed URLs are written to the temporary requirements file
    so Safety/pip can authenticate; this file is deleted on exit.
    """
    lines = []
    for position, entry in enumerate(index_credentials):
        prefix = "-i" if position == 0 else "--extra-index-url"
        lines.append(f"# index: {entry.name}")
        lines.append(f"{prefix} {entry.url}")
    return lines


def _collect_secret_literals(index_credentials, extra_secrets=None):
    """Secret substrings that must never appear in public output.

    Only passwords/tokens are included as standalone literals.  Usernames are
    deliberately excluded: they are short and collide with ordinary words
    (e.g. a user named ``u`` inside ``--url``), and credentials always travel
    inside an authenticated URL which :func:`_redact_urls_in_text` neutralises
    wholesale.  Both the decoded and percent-encoded password forms are
    collected because index URLs encode special characters in userinfo.
    """
    secrets = list(extra_secrets or [])
    for entry in index_credentials:
        secrets.extend([entry.password, quote(entry.password, safe="")])
    # Longest first so a compound secret is never partially replaced.
    return sorted(
        {secret for secret in secrets if isinstance(secret, str) and secret},
        key=len,
        reverse=True,
    )


_URL_PATTERN = re.compile(r"[a-zA-Z][a-zA-Z0-9+.\-]*://[^\s'\"<>]+")


def _redact_urls_in_text(text, index_credentials):
    """Neutralise every URL in ``text``.

    A URL matching one of the configured indexes is replaced by that index's
    name (so two indexes on the same host stay distinguishable); any other URL
    has its embedded userinfo stripped.  This handles percent-encoded
    credentials regardless of whether the decoded form is present elsewhere.
    """

    def _replace(match):
        url = match.group(0)
        for entry in index_credentials:
            if entry.url and (url == entry.url or entry.url in url):
                return f"<index:{entry.name}>"
        # Unknown URL: drop the entire userinfo (username *and* password),
        # not just the password, since usernames are also credentials here.
        stripped, _ = _strip_credentials_from_url(url)
        return stripped

    return _URL_PATTERN.sub(_replace, text)


def redact_text(text, secrets, index_credentials=None):
    """Return ``text`` safe for shared CI output.

    URLs are neutralised first (preserving index names), then any remaining
    standalone secret literals (passwords/tokens) are replaced.
    """
    if not text:
        return text
    if index_credentials:
        text = _redact_urls_in_text(text, index_credentials)
    for secret in _collect_secret_literals(index_credentials or [], secrets):
        text = text.replace(secret, "****")
    return text


def build_redacted_command(command, index_credentials, extra_secrets=None):
    """Return a copy of ``command`` safe to display publicly.

    Credentialed index URLs are replaced by their configured index names and
    any remaining embedded auth / secret literals are stripped, while the
    argv shape (number and ordering of tokens) is preserved.
    """
    return [
        redact_text(token, extra_secrets, index_credentials) for token in command
    ]


def build_scan_diagnostics(result, index_credentials, temp_files, extra_secrets=None):
    return ScanDiagnostics(
        raw_result=result,
        index_credentials=index_credentials,
        temp_files=list(temp_files or []),
        extra_secrets=list(extra_secrets or []),
    )



def build_safety_check_options(
    audit_and_monitor=True,
    exit_code=True,
    output="screen",
    save_json="",
    policy_file="",
    safety_project=None,
    temp_requirements_path="",
    ignore=None,
    key=None,
    db=None,
    project=None,
):
    """Build command line options for the safety check command."""
    options = []

    # Add exit code option
    if exit_code:
        options.append("--exit-code")
    else:
        options.append("--continue-on-error")

    # Add audit and monitor option
    if audit_and_monitor:
        options.append("--audit-and-monitor")
    else:
        options.append("--disable-audit-and-monitor")

    # Map output formats to safety CLI options
    # "minimal" maps to --short-report for concise output
    if output == "full-report":
        options.append("--full-report")
    elif output == "json":
        options.append("--json")
    elif output == "minimal":
        options.append("--short-report")
    elif output not in ["screen", "default"]:
        options.append(f"--output={output}")

    if save_json:
        options.append(f"--save-json={save_json}")

    if policy_file:
        options.append(f"--policy-file={policy_file}")

    if safety_project:
        options.append(f"--project={safety_project}")

    # Make sure we're using the absolute path to the requirements file
    if temp_requirements_path:
        options.extend(["--file", temp_requirements_path])
        console.print(f"[dim]Using requirements file: {temp_requirements_path}[/dim]")

    # Add database options
    if db:
        options.append(f"--db={db}")
    elif key or (project and project.s.PIPENV_PYUP_API_KEY):
        api_key = key or project.s.PIPENV_PYUP_API_KEY
        options.append(f"--key={api_key}")
    else:
        PIPENV_SAFETY_DB = "https://pyup.io/aws/safety/free/2.0.0/"
        os.environ["SAFETY_ANNOUNCEMENTS_URL"] = f"{PIPENV_SAFETY_DB}announcements.json"
        options.append(f"--db={PIPENV_SAFETY_DB}")

    # Add ignore options
    if ignore:
        for cve in ignore:
            options.extend(["--ignore", cve])

    return options


def build_safety_scan_options(
    output="screen",
    save_json="",
    policy_file="",
    temp_requirements_path="",
    key=None,
    db=None,
    project=None,
):
    """Build command line options for the safety scan command."""
    options = []
    global_options = []

    # Set output format
    if output not in ["screen", "default"]:
        options.append(f"--output={output}")

    # Add detailed output for screen format
    if output in ["screen", "default"]:
        options.append("--detailed-output")

    # Save results to file if requested
    if save_json:
        options.extend(["--save-as", "json", save_json])

    # Add policy file if specified
    if policy_file:
        options.append(f"--policy-file={policy_file}")

    # Add target directory (current directory by default)
    options.append("--target=.")

    # Add global options

    # Set stage to ci to avoid authentication prompt
    global_options.append("--stage=cicd")

    if key or (project and project.s.PIPENV_PYUP_API_KEY):
        api_key = key or project.s.PIPENV_PYUP_API_KEY
        global_options.append(f"--key={api_key}")
    else:
        # For CI stage, we need to provide a key
        # Use a dummy key to avoid authentication prompt
        global_options.append("--key=dummy-key")

    # Note: The --db option is not supported by the scan command
    # We'll set the SAFETY_API_URL environment variable instead
    if db:
        os.environ["SAFETY_API_URL"] = db
    else:
        PIPENV_SAFETY_DB = "https://pyup.io/aws/safety/free/2.0.0/"
        os.environ["SAFETY_ANNOUNCEMENTS_URL"] = f"{PIPENV_SAFETY_DB}announcements.json"

    return global_options, options


def run_pep508_check(project, system, python):
    """Run PEP 508 environment marker checks."""
    pep508checker_path = pep508checker.__file__.rstrip("cdo")
    cmd = [project_python(project, system=system), Path(pep508checker_path).as_posix()]
    c = run_command(cmd, is_verbose=project.s.is_verbose())

    if c.returncode is not None:
        try:
            return json.loads(c.stdout.strip())
        except json.JSONDecodeError:
            err.print(
                f"Failed parsing pep508 results:\n{c.stdout.strip()}\n{c.stderr.strip()}"
            )
            sys.exit(1)
    return {}


def check_pep508_requirements(project, results, quiet):
    """Verify PEP 508 environment markers in Pipfile match the current environment."""
    with open(project.pipfile.location, encoding="utf-8-sig") as pipfile:
        p = plette.Pipfile.load(pipfile)
    p = plette.Lockfile.with_meta_from(p)
    failed = False

    for marker, specifier in p._data["_meta"]["requires"].items():
        if marker in results:
            if results[marker] != specifier:
                failed = True
                err.print(
                    f"Specifier [green]{marker}[/green] does not match [cyan]{specifier}[/cyan] "
                    f"([yellow]{results[marker]}[/yellow])."
                )

    if failed:
        err.print("[red]Failed![/red]")
        sys.exit(1)
    elif not quiet and not project.s.is_quiet():
        console.print("[green]Passed![/green]")


def get_requirements(project, use_installed, categories):
    """Get package requirements from either installed packages or Pipfile.lock."""
    _cmd = [project_python(project, system=False)]
    if use_installed:
        return run_command(
            _cmd + ["-m", "pip", "list", "--format=freeze"],
            is_verbose=project.s.is_verbose(),
        )
    # Use sys.executable -m pipenv to ensure pipenv is found even if not on PATH
    # See: https://github.com/pypa/pipenv/issues/6042
    elif categories:
        return run_command(
            [sys.executable, "-m", "pipenv", "requirements", "--categories", categories],
            is_verbose=project.s.is_verbose(),
        )
    else:
        return run_command(
            [sys.executable, "-m", "pipenv", "requirements"],
            is_verbose=project.s.is_verbose(),
        )


def create_temp_requirements_file(requirements_content, index_credentials=None):
    """Create a temporary requirements file for safety to scan.

    Authenticated index directives (with credentials intact) are written to
    the file so the scanner can reach private indexes.  The file is created
    with the tempfile module and deleted by the caller on exit, so the
    embedded credentials never persist on disk.
    """
    fd, temp_path = tempfile.mkstemp(prefix="pipenv_safety_", suffix=".txt")
    try:
        with os.fdopen(fd, "w") as temp_file:
            index_lines = _index_requirement_lines(index_credentials or [])
            if index_lines:
                temp_file.write("\n".join(index_lines) + "\n")
            temp_file.write(requirements_content)

        console.print(f"[dim]Created temporary requirements file: {temp_path}[/dim]")
        return temp_path
    except Exception as e:
        err.print(f"[red]Failed to create temporary requirements file: {e}[/red]")
        os.unlink(temp_path)
        sys.exit(1)


def is_safety_installed(project=None, system=False):
    """Check if safety is installed by trying to run it."""
    import subprocess

    if project:
        python = project_python(project, system=system)
    else:
        python = sys.executable

    try:
        # Try to run safety --help to check if it's installed
        result = subprocess.run(
            [python, "-m", "safety", "--help"],
            capture_output=True,
            text=True,
            check=False,
        )
        return result.returncode == 0
    except Exception:
        return False


def install_safety(project, system=False, auto_install=False):
    """Install safety and its dependencies."""
    python = project_python(project, system=system)

    console.print(
        "[yellow bold]Safety package is required for vulnerability scanning but not installed.[/yellow bold]"
    )

    install = auto_install
    if not auto_install:
        install = Confirm.ask(
            "Would you like to install safety? This will not modify your Pipfile/lockfile.",
            default=True,
        )

    if not install:
        console.print(
            "[yellow]Vulnerability scanning skipped. Install safety with 'pip install pipenv[safety]'[/yellow]"
        )
        return False

    console.print("[green]Installing safety...[/green]")
    # Install safety directly rather than as an extra to ensure it works in development mode
    cmd = [python, "-m", "pip", "install", "safety>=3.0.0", "typer>=0.9.0", "--quiet"]
    c = run_command(cmd)

    if c.returncode != 0:
        err.print(
            "[red]Failed to install safety. Please install it manually with 'pip install pipenv[safety]'[/red]"
        )
        sys.exit(1)

    console.print("[green]Safety installed successfully![/green]")
    return True


def run_safety_process(cmd):
    """Invoke the Safety scanner and capture its raw, in-process result.

    A failure to even start the process (missing executable, bad path) is
    reported via :attr:`SafetyScanResult.launched` rather than raised, so the
    caller can emit redacted diagnostics.  Partial output (a non-zero exit
    together with usable stdout/stderr) is captured verbatim here and only
    redacted at the public-output boundary.
    """
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        return SafetyScanResult(
            command=list(cmd),
            launched=False,
            launch_error=str(exc),
        )
    return SafetyScanResult(
        command=list(cmd),
        launched=True,
        returncode=result.returncode,
        stdout=result.stdout,
        stderr=result.stderr,
    )


def run_safety_scan(cmd, quiet):
    """Backward-compatible ``(stdout, stderr, returncode)`` wrapper.

    Prefer :func:`run_safety_process` for new code so launch failures and the
    authenticated argv are captured as structured diagnostics.
    """
    result = run_safety_process(cmd)
    if not result.launched:
        err.print(
            "[red]Error running safety: "
            f"{redact_auth_from_url(result.launch_error)}[/red]"
        )
        sys.exit(1)
    return result.stdout, result.stderr, result.returncode


def parse_safety_output(output, quiet):
    """Parse and display safety scan output in a user-friendly format."""
    try:
        json_report = json.loads(output)
        meta = json_report.get("report_meta", {})
        vulnerabilities_found = meta.get("vulnerabilities_found", 0)
        db_type = "commercial" if meta.get("api_key", False) else "free"

        if quiet:
            color = "red" if vulnerabilities_found else "green"
            console.print(
                f"[{color}]{vulnerabilities_found} vulnerabilities found.[/{color}]"
            )
        else:
            color = "red" if vulnerabilities_found else "green"
            message = f"Scan complete using Safety's {db_type} vulnerability database."
            console.print()
            console.print(
                f"[{color}]{vulnerabilities_found} vulnerabilities found.[/{color}]"
            )
            console.print()

            for vuln in json_report.get("vulnerabilities", []):
                console.print(
                    f"[bold red]{vuln['vulnerability_id']}[/bold red]: "
                    f"[green]{vuln['package_name']}[/green] "
                    f"[yellow bold]{vuln['analyzed_version']}[/yellow bold] "
                    f"open to vulnerability [bold]{vuln['vulnerability_id']}[/bold] "
                    f"([yellow]{vuln['vulnerable_spec']}[/yellow]). "
                    f"More info: [bold]{vuln['more_info_url']}[/bold]"
                )
                console.print(f"{vuln['advisory']}")
                console.print()

            console.print(f"[white bold]{message}[/white bold]")

    except json.JSONDecodeError:
        err.print("Failed to parse Safety output.")


def do_scan(  # noqa: PLR0913
    project,
    python=False,
    system=False,
    db=None,
    ignore=None,
    output="screen",
    key=None,
    quiet=False,
    verbose=False,
    exit_code=True,
    policy_file="",
    save_json="",
    audit_and_monitor=True,
    safety_project=None,
    pypi_mirror=None,
    use_installed=False,
    categories="",
    legacy_mode=False,
    auto_install=False,
):
    """Run a security vulnerability scan on dependencies.

    This is the new, improved version of the check command.
    """
    if not verbose:
        logging.getLogger("pipenv").setLevel(logging.ERROR if quiet else logging.WARN)

    if not system:
        ensure_project(
            project,
            python=python,
            validate=False,
            warn=False,
            pypi_mirror=pypi_mirror,
        )

    if not quiet and not project.s.is_quiet():
        console.print("[bold]Checking PEP 508 requirements...[/bold]")

    results = run_pep508_check(project, system, python)
    check_pep508_requirements(project, results, quiet)

    if not project.lockfile.exists:
        return

    if not quiet and not project.s.is_quiet():
        if use_installed:
            console.print(
                "[bold]Scanning installed packages for vulnerabilities...[/bold]"
            )
        else:
            console.print(
                "[bold]Scanning Pipfile.lock packages for vulnerabilities...[/bold]"
            )

    if ignore:
        ignore = [ignore] if not isinstance(ignore, (tuple, list)) else ignore
        if not quiet and not project.s.is_quiet():
            err.print(
                "Notice: Ignoring Vulnerabilit{} {}".format(
                    "ies" if len(ignore) > 1 else "y",
                    f"[yellow]{', '.join(ignore)}[/yellow]",
                )
            )

    # Authenticated indexes retain their credentials in-process (in the argv
    # and the temporary requirements file) but are reduced to index names in
    # any public output.
    index_credentials = collect_index_credentials(project)

    # Get requirements and create a temporary file
    requirements = get_requirements(project, use_installed, categories)
    temp_requirements_path = create_temp_requirements_file(
        requirements.stdout.strip(), index_credentials=index_credentials
    )
    temp_files = [temp_requirements_path]

    try:
        # Check if safety is installed
        if not is_safety_installed(project, system=system):
            if not install_safety(project, system=system, auto_install=auto_install):
                console.print("[yellow]Vulnerability scanning aborted.[/yellow]")
                return

            # Check again after installation
            if not is_safety_installed(project, system=system):
                # Try to install safety directly using subprocess to ensure it's in the correct environment
                try:
                    python = project_python(project, system=system)
                    subprocess.check_call(
                        [python, "-m", "pip", "install", "safety>=3.0.0", "typer>=0.9.0"],
                        capture_output=True,
                    )
                except Exception:
                    pass  # The explicit availability check below reports failure.

            if not is_safety_installed(project, system=system):
                err.print(
                    "[red]Safety installation was reported successful but module not found. "
                    "Please try again or install manually with 'pip install pipenv[safety]'[/red]"
                )
                sys.exit(1)

        # Set up environment variables for safety
        os.environ["SAFETY_CUSTOM_INTEGRATION"] = "True"
        os.environ["SAFETY_SOURCE"] = "pipenv"
        os.environ["SAFETY_PURE_YAML"] = "True"

        # Build options for safety command based on mode
        if legacy_mode:
            # Use the check command with appropriate options
            options = build_safety_check_options(
                audit_and_monitor=audit_and_monitor,
                exit_code=exit_code,
                output=output,
                save_json=save_json,
                policy_file=policy_file,
                safety_project=safety_project,
                temp_requirements_path=temp_requirements_path,
                ignore=ignore,
                key=key,
                db=db,
                project=project,
            )
            cmd = [
                project_python(project, system=system),
                "-m",
                "safety",
                "check",
            ] + options
        else:
            # Use the scan command with appropriate options
            global_options, scan_options = build_safety_scan_options(
                output=output,
                save_json=save_json,
                policy_file=policy_file,
                temp_requirements_path=temp_requirements_path,
                key=key,
                db=db,
                project=project,
            )

            # For scan command, global options come before the command
            cmd = (
                [project_python(project, system=system), "-m", "safety"]
                + global_options
                + ["scan"]
                + scan_options
            )

            # Note: scan command doesn't support ignore directly, but we can use a policy file
            if ignore and not policy_file:
                console.print(
                    "[yellow]Note: Ignoring vulnerabilities with the scan command requires a policy file.[/yellow]"
                )

        # Secrets that may surface in the scanner argv or its output.  The
        # raw values stay in-process; only the redacted forms reach CI logs.
        extra_secrets = []
        if isinstance(key, str) and key:
            extra_secrets.append(key)
        configured_key = project.s.PIPENV_PYUP_API_KEY
        if isinstance(configured_key, str) and configured_key:
            extra_secrets.append(configured_key)
        if isinstance(db, str) and db:
            extra_secrets.append(db)

        # Run the safety scan, retaining raw credentials in-process.
        result = run_safety_process(cmd)
        diagnostics = build_scan_diagnostics(
            result,
            index_credentials,
            temp_files,
            extra_secrets=extra_secrets,
        )

        if not result.launched:
            # The process never started: report which configured indexes were
            # involved and that no scan ran, without leaking credentials.
            err.print(
                "[red]Failed to start the Safety scan.[/red]\n"
                + diagnostics.public_summary()
            )
            err.print(
                "[red]"
                + redact_text(
                    result.launch_error,
                    diagnostics._all_secrets(),
                    index_credentials=index_credentials,
                )
                + "[/red]"
            )
            sys.exit(1)

        public_stdout = redact_text(
            result.stdout,
            diagnostics._all_secrets(),
            index_credentials=index_credentials,
        )
        public_stderr = redact_text(
            result.stderr,
            diagnostics._all_secrets(),
            index_credentials=index_credentials,
        )

        if quiet:
            parse_safety_output(public_stdout, quiet)
        else:
            sys.stdout.write(public_stdout)
        if not quiet or result.returncode != 0:
            sys.stderr.write(public_stderr)

        sys.exit(result.returncode)
    finally:
        # Always clean up the temporary file
        try:
            os.unlink(temp_requirements_path)
        except Exception as e:
            err.print(
                f"[yellow]Warning: Failed to delete temporary file {temp_requirements_path}: {e}[/yellow]"
            )
