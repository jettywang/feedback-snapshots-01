from __future__ import annotations

import pathlib

import jsonschema

from .input_labels import InputIdentity
from .parsers import ParseError


class CheckResult:
    def __init__(self) -> None:
        self.validation_errors: dict[str, list[jsonschema.ValidationError]] = {}
        self.parse_errors: dict[str, list[ParseError]] = {}
        self.successes: list[str] = []
        # public report name -> the full input identity (real source included)
        self.identities: dict[str, InputIdentity] = {}

    @staticmethod
    def _public_key(path: pathlib.Path | str | InputIdentity) -> str:
        if isinstance(path, InputIdentity):
            return path.public
        return str(path)

    def _record_identity(
        self, key: str, path: pathlib.Path | str | InputIdentity
    ) -> None:
        if isinstance(path, InputIdentity):
            self.identities[key] = path

    @property
    def success(self) -> bool:
        return not (bool(self.parse_errors) or bool(self.validation_errors))

    def record_validation_success(self, path: pathlib.Path | str | InputIdentity) -> None:
        key = self._public_key(path)
        self._record_identity(key, path)
        self.successes.append(key)

    def record_validation_error(
        self,
        path: pathlib.Path | str | InputIdentity,
        err: jsonschema.ValidationError,
    ) -> None:
        filename = self._public_key(path)
        self._record_identity(filename, path)
        if filename not in self.validation_errors:
            self.validation_errors[filename] = []
        self.validation_errors[filename].append(err)

    def record_parse_error(
        self, path: pathlib.Path | str | InputIdentity, err: ParseError
    ) -> None:
        filename = self._public_key(path)
        self._record_identity(filename, path)
        if filename not in self.parse_errors:
            self.parse_errors[filename] = []
        self.parse_errors[filename].append(err)

    def identity_for(self, public_name: str) -> InputIdentity | None:
        return self.identities.get(public_name)
