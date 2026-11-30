from collections import namedtuple

FilterExplanation = namedtuple(  # noqa: PYI024
    "FilterExplanation", ["allowed", "reason", "module", "levelno"]
)


def filter_none(record):
    return record["name"] is not None


def filter_by_name(record, parent, length):
    name = record["name"]
    if name is None:
        return False
    return (name + ".")[:length] == parent


def filter_by_level(record, level_per_module):
    name = record["name"]

    while True:
        level = level_per_module.get(name, None)
        if level is False:
            return False
        if level is not None:
            return record["level"].no >= level
        if not name:
            return True
        index = name.rfind(".")
        name = name[:index] if index != -1 else ""


def parse_filter_dict(filter_dict, level_name_to_no):
    """Validate a ``dict`` filter and return the normalized ``level_per_module`` mapping.

    This is the exact validation performed by ``Logger.add()`` when a ``dict`` is passed as
    the ``filter`` argument, extracted so that a configuration can be checked (and the
    resolved thresholds inspected) without adding any handler.
    """
    level_per_module = {}
    for module, level_ in filter_dict.items():
        if module is not None and not isinstance(module, str):
            raise TypeError(
                "The filter dict contains an invalid module, "
                "it should be a string (or None), not: '%s'" % type(module).__name__
            )
        if level_ is False:
            levelno_ = False
        elif level_ is True:
            levelno_ = 0
        elif isinstance(level_, str):
            try:
                levelno_ = level_name_to_no(level_)
            except ValueError:
                raise ValueError(
                    "The filter dict contains a module '%s' associated to a level name "
                    "which does not exist: '%s'" % (module, level_)
                ) from None
        elif isinstance(level_, int):
            levelno_ = level_
        else:
            raise TypeError(
                "The filter dict contains a module '%s' associated to an invalid level, "
                "it should be an integer, a string or a boolean, not: '%s'"
                % (module, type(level_).__name__)
            )
        if levelno_ < 0:
            raise ValueError(
                "The filter dict contains a module '%s' associated to an invalid level, "
                "it should be a positive integer, not: '%d'" % (module, levelno_)
            )
        level_per_module[module] = levelno_
    return level_per_module


def explain_filter_by_level(name, level_no, level_per_module):
    """Dry-run ``filter_by_level()`` for one record and explain the dispatch decision.

    This walks the module hierarchy exactly like ``filter_by_level()`` does, but instead
    of a plain boolean it returns a ``FilterExplanation`` describing whether the record
    would pass, which module rule (if any) determined the outcome, and the level required
    by that rule.
    """
    module = name

    while True:
        level = level_per_module.get(module, None)
        if level is False:
            return FilterExplanation(False, "explicitly-disabled", module, None)
        if level is not None:
            return FilterExplanation(level_no >= level, "level-threshold", module, level)
        if not module:
            return FilterExplanation(True, "default-allow", None, None)
        index = module.rfind(".")
        module = module[:index] if index != -1 else ""
