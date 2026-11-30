import builtins

import pytest

from loguru import logger


def make_writer():
    def w(message):
        w.written.append(message)

    w.written = []
    w.read = lambda: "".join(w.written)
    return w


def named(name):
    def patcher(record):
        record["name"] = name

    return patcher


def test_dict_filter_dispatch_matches_preview():
    internal = make_writer()
    external = make_writer()

    internal_id = logger.add(internal, format="{name}|{message}", level=0)
    external_id = logger.add(
        external,
        format="{name}|{message}",
        filter={None: False, "": False, "app": "INFO", "app.secret": False},
    )

    logger.patch(named("app.worker")).info("placeholder")
    logger.patch(named("app.secret")).info("placeholder")
    logger.patch(named("other.service")).info("placeholder")
    logger.patch(named(None)).info("placeholder")

    # The internal handler receives every record, the external sink only the approved scope.
    assert internal.read() == (
        "app.worker|placeholder\n"
        "app.secret|placeholder\n"
        "other.service|placeholder\n"
        "None|placeholder\n"
    )
    assert external.read() == "app.worker|placeholder\n"
    assert "secret" not in external.read()

    # The previewed decisions match the actual dispatching.
    assert logger.preview(internal_id, name="app.secret", level="INFO").allowed is True
    assert logger.preview(internal_id, name=None, level="INFO").reason == "no-filter"

    inherited = logger.preview(external_id, name="app.worker", level="INFO")
    assert inherited.allowed is True
    assert inherited.reason == "level-threshold"
    assert inherited.module == "app"
    assert inherited.levelno == 20

    denied = logger.preview(external_id, name="app.secret", level="INFO")
    assert denied.allowed is False
    assert denied.reason == "explicitly-disabled"
    assert denied.module == "app.secret"

    unknown = logger.preview(external_id, name="other.service", level="INFO")
    assert unknown.allowed is False
    assert unknown.reason == "explicitly-disabled"
    assert unknown.module == ""

    anonymous = logger.preview(external_id, name=None, level="INFO")
    assert anonymous.allowed is False
    assert anonymous.reason == "explicitly-disabled"
    assert anonymous.module is None

    below = logger.preview(external_id, name="app.worker", level="DEBUG")
    assert below.allowed is False
    assert below.reason == "level-threshold"
    assert below.module == "app"


def test_dict_filter_without_root_rule_allows_unknown_sources_by_default():
    external = make_writer()
    external_id = logger.add(external, format="{message}", filter={"app": "INFO"})

    logger.patch(named("other.service")).info("placeholder")

    assert external.read() == "placeholder\n"
    preview = logger.preview(external_id, name="other.service", level="INFO")
    assert preview.allowed is True
    assert preview.reason == "default-allow"
    assert preview.module is None


def test_policy_change_applies_at_logging_time_not_at_write_time():
    external = make_writer()

    handler_id = logger.add(
        external, format="{name}|{message}", filter={"": False, "app": "INFO"}, enqueue=True
    )
    assert logger.preview(handler_id, name="app.jobs", level="INFO").allowed is True

    # This record is evaluated against the current policy when "info()" is called: the
    # filter runs synchronously in "Handler.emit()" before the message is queued, so it
    # is admitted under the old policy even though the policy is replaced afterwards.
    logger.patch(named("app.jobs")).info("queued-before-change")

    # Replacing the policy: "remove()" drains the queue (delivering the record admitted
    # above), then the new handler applies the new policy to subsequently logged records.
    logger.remove(handler_id)
    handler_id = logger.add(
        external, format="{name}|{message}", filter={"": False, "app": False}, enqueue=True
    )
    assert logger.preview(handler_id, name="app.jobs", level="INFO").allowed is False

    logger.patch(named("app.jobs")).info("logged-after-change")
    logger.remove(handler_id)

    assert external.read() == "app.jobs|queued-before-change\n"


def test_preview_reflects_handler_config_not_mutated_source_dict():
    writer = make_writer()
    config = {"app": "INFO"}
    handler_id = logger.add(writer, filter=config, format="{message}")

    config["app"] = False

    preview = logger.preview(handler_id, name="app", level="INFO")
    assert preview.allowed is True
    logger.patch(named("app")).info("placeholder")
    assert writer.read() == "placeholder\n"


def test_preview_no_filter_and_handler_level():
    writer = make_writer()
    handler_id = logger.add(writer, level="WARNING")

    allowed = logger.preview(handler_id, name="app", level="ERROR")
    assert allowed.allowed is True
    assert allowed.reason == "no-filter"

    denied = logger.preview(handler_id, name="app", level="INFO")
    assert denied.allowed is False
    assert denied.reason == "below-handler-level"
    assert denied.levelno == 30


def test_preview_callable_filter():
    writer = make_writer()
    handler_id = logger.add(writer, filter=lambda record: record["name"] == "app")

    allowed = logger.preview(handler_id, name="app", level="INFO")
    assert allowed.allowed is True
    assert allowed.reason == "callable-filter"

    denied = logger.preview(handler_id, name="other", level="INFO")
    assert denied.allowed is False
    assert denied.reason == "callable-filter"


def test_preview_with_level_as_integer():
    writer = make_writer()
    handler_id = logger.add(writer, filter={"app": 20})

    assert logger.preview(handler_id, name="app", level=20).allowed is True
    assert logger.preview(handler_id, name="app", level=10).allowed is False


def test_preview_unknown_handler_id():
    with pytest.raises(ValueError, match="no existing handler"):
        logger.preview(123, name="app", level="INFO")


def test_preview_invalid_handler_id_type():
    with pytest.raises(TypeError, match="Invalid handler id"):
        logger.preview("1", name="app", level="INFO")


def test_preview_invalid_level_type():
    writer = make_writer()
    handler_id = logger.add(writer)
    with pytest.raises(TypeError, match="Invalid level"):
        logger.preview(handler_id, name="app", level=2.5)


def test_validate_filter_dict_normalizes_levels():
    filter = {None: False, "": "WARNING", "app": True, "app.worker": 10}
    assert logger.validate_filter(filter) == {
        None: False,
        "": 30,
        "app": 0,
        "app.worker": 10,
    }


def test_validate_filter_passthrough():
    assert logger.validate_filter(None) is None
    assert logger.validate_filter("") == ""
    assert logger.validate_filter("app") == "app"
    filter_function = lambda record: True  # noqa: E731
    assert logger.validate_filter(filter_function) is filter_function


@pytest.mark.parametrize("filter", [{"foo": None}, {"foo": 2.5}, {"a": "DEBUG", "b": object()}])
def test_validate_filter_dict_invalid_level_types(filter):
    with pytest.raises(TypeError, match="invalid level"):
        logger.validate_filter(filter)


@pytest.mark.parametrize("filter", [{1: "INFO"}, {b"app": "INFO"}])
def test_validate_filter_dict_invalid_module_types(filter):
    with pytest.raises(TypeError, match="invalid module"):
        logger.validate_filter(filter)


def test_validate_filter_dict_unknown_level_name():
    with pytest.raises(ValueError, match="which does not exist"):
        logger.validate_filter({"app": "NOPE"})


def test_validate_filter_dict_negative_level():
    with pytest.raises(ValueError, match="positive integer"):
        logger.validate_filter({"app": -1})


def test_validate_filter_builtin():
    with pytest.raises(ValueError, match="built-in 'filter"):
        logger.validate_filter(builtins.filter)


@pytest.mark.parametrize("filter", [-1, 3.4, object()])
def test_validate_filter_invalid_type(filter):
    with pytest.raises(TypeError, match="Invalid filter"):
        logger.validate_filter(filter)


def test_validate_filter_dict_with_custom_level():
    logger.level("NOTICE", 25)
    assert logger.validate_filter({"app": "NOTICE"}) == {"app": 25}


def test_add_still_validates_dict_filter(writer):
    with pytest.raises(ValueError, match="positive integer"):
        logger.add(writer, filter={"app": -5})
    with pytest.raises(TypeError, match="invalid module"):
        logger.add(writer, filter={1.5: "INFO"})
