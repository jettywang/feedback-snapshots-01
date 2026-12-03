from __future__ import annotations

import io
import typing as t

from .input_labels import InputIdentity, InputLabelPlan
from .parsers import ParseError, ParserSet
from .transforms import Transform


def _source_name(file: t.BinaryIO) -> tuple[str, bool]:
    """Return the raw source spelling and whether it is standard input."""
    if hasattr(file, "name"):
        name = file.name
        is_stdin = name == "-" or getattr(file, "is_stdin", False) is True
        return name, is_stdin
    # allowing for BytesIO to be special-cased here is useful for
    # simpler test setup, since this is what tests will pass and we naturally
    # support it here
    if isinstance(file, io.BytesIO) or file.fileno() == 0:
        return "<stdin>", True
    raise ValueError(f"File {file} has no name attribute")


def _scrub_string(text: str, identity: InputIdentity) -> str:
    """Replace any physical source spelling with the public label."""
    source_spellings = [identity.source]
    if identity.resolved is not None and identity.resolved != identity.source:
        source_spellings.append(identity.resolved)
    for spelling in source_spellings:
        if spelling and spelling not in ("-", "<stdin>") and spelling in text:
            text = text.replace(spelling, identity.public)
    return text


def _scrub_exception_chain(err: BaseException, identity: InputIdentity) -> None:
    for attr in ("args",):
        try:
            new_args = tuple(
                _scrub_string(arg, identity) if isinstance(arg, str) else arg
                for arg in getattr(err, attr)
            )
        except Exception:
            continue
        if new_args != getattr(err, attr):
            try:
                setattr(err, attr, new_args)
            except (AttributeError, TypeError):
                pass
    cause = err.__cause__
    if isinstance(cause, BaseException):
        _scrub_exception_chain(cause, identity)
    context = err.__context__
    if isinstance(context, BaseException) and context is not cause:
        _scrub_exception_chain(context, identity)


def rebrand_parse_error(err: ParseError, identity: InputIdentity) -> ParseError:
    """Ensure a parse failure's whole message chain uses the public label.

    The parser wrapper already builds messages from the source name, but
    parse exceptions (and their causes/contexts) are free to carry the
    physical path through other code paths.  Rewrite every string argument so
    that a public diagnostic can never fall back to a real absolute name.
    """
    _scrub_exception_chain(err, identity)
    return err


class InstanceLoader:
    def __init__(
        self,
        files: t.Sequence[t.BinaryIO],
        default_filetype: str = "json",
        force_filetype: str | None = None,
        data_transform: Transform | None = None,
        label_plan: InputLabelPlan | None = None,
    ) -> None:
        self._files = files
        self._default_filetype = default_filetype
        self._force_filetype = force_filetype
        self._data_transform = (
            data_transform if data_transform is not None else Transform()
        )
        self._label_plan = label_plan if label_plan is not None else InputLabelPlan()

        self._parsers = ParserSet(
            modify_yaml_implementation=self._data_transform.modify_yaml_implementation
        )

    def _build_identities(self) -> list[InputIdentity]:
        identities: list[InputIdentity] = []
        for index, file in enumerate(self._files):
            raw_name, is_stdin = _source_name(file)
            identities.append(
                self._label_plan.identity_for(raw_name, index, is_stdin=is_stdin)
            )
        self._label_plan.validate_unique(identities)
        return identities

    def iter_files(self) -> t.Iterator[tuple[InputIdentity, ParseError | t.Any]]:
        identities = self._build_identities()
        for identity, file in zip(identities, self._files):
            try:
                try:
                    data: t.Any = self._parsers.parse_data_with_path(
                        file,
                        identity.source,
                        self._default_filetype,
                        self._force_filetype,
                        display_path=identity.public,
                    )
                except ParseError as err:
                    data = rebrand_parse_error(err, identity)
                else:
                    data = self._data_transform(data)
            finally:
                file.close()
            yield (identity, data)
