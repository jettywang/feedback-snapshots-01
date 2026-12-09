import pickle
import re
import sys
import time

import pytest

from loguru import logger

from .conftest import default_threading_excepthook


class NotPicklable:
    def __getstate__(self):
        raise pickle.PicklingError("You shall not serialize me!")

    def __setstate__(self, state):
        pass


class NotPicklableTypeError:
    def __getstate__(self):
        raise TypeError("You shall not serialize me!")

    def __setstate__(self, state):
        pass


class NotUnpicklable:
    def __getstate__(self):
        return "..."

    def __setstate__(self, state):
        raise pickle.UnpicklingError("You shall not de-serialize me!")


class NotUnpicklableTypeError:
    def __getstate__(self):
        return "..."

    def __setstate__(self, state):
        raise TypeError("You shall not de-serialize me!")


class NotWritable:
    def write(self, message):
        if "fail" in message.record["extra"]:
            raise RuntimeError("You asked me to fail...")
        print(message, end="")


def test_enqueue():
    x = []

    def sink(message):
        time.sleep(0.1)
        x.append(message)

    logger.add(sink, format="{message}", enqueue=True)
    logger.debug("Test")
    assert len(x) == 0
    logger.complete()
    assert len(x) == 1
    assert x[0] == "Test\n"


def test_enqueue_with_exception():
    x = []

    def sink(message):
        time.sleep(0.1)
        x.append(message)

    logger.add(sink, format="{message}", enqueue=True)

    try:
        1 / 0  # noqa: B018
    except ZeroDivisionError:
        logger.exception("Error")

    assert len(x) == 0
    logger.complete()
    assert len(x) == 1
    lines = x[0].splitlines()

    assert lines[0] == "Error"
    assert lines[-1] == "ZeroDivisionError: division by zero"


def test_caught_exception_queue_put(writer, capsys):
    logger.add(writer, enqueue=True, catch=True, format="{message}")

    logger.info("It's fine")
    logger.bind(broken=NotPicklable(), request_id="req-1").info("Bye bye...")
    logger.info("It's fine again")
    logger.remove()

    out, err = capsys.readouterr()

    messages = writer.written
    assert [str(message).strip() for message in messages] == [
        "It's fine",
        "Bye bye...",
        "It's fine again",
    ]

    bad_record = messages[1].record
    assert bad_record["message"] == "Bye bye..."
    assert bad_record["extra"]["request_id"] == "req-1"
    failures = bad_record["extra"]["__loguru_not_picklable__"]
    assert set(failures) == {"broken"}
    assert failures["broken"].type_name == "NotPicklable"
    assert "You shall not serialize me!" in failures["broken"].reason
    assert out == ""
    assert err == ""


def test_caught_exception_queue_get(writer, capsys):
    logger.add(writer, enqueue=True, catch=True, format="{message}")

    logger.info("It's fine")
    logger.bind(broken=NotUnpicklable()).info("Bye bye...")
    logger.info("It's fine again")
    logger.remove()

    out, err = capsys.readouterr()
    lines = err.strip().splitlines()
    assert writer.read() == "It's fine\nIt's fine again\n"
    assert out == ""
    assert lines[0] == "--- Logging error in Loguru Handler #0 ---"
    assert lines[1] == "Record was: None"
    assert "UnpicklingError: You shall not de-serialize me!" in err
    assert lines[-1] == "--- End of logging error ---"


def test_caught_exception_sink_write(capsys):
    logger.add(NotWritable(), enqueue=True, catch=True, format="{message}")

    logger.info("It's fine")
    logger.bind(fail=True).info("Bye bye...")
    logger.info("It's fine again")
    logger.remove()

    out, err = capsys.readouterr()
    lines = err.strip().splitlines()
    assert out == "It's fine\nIt's fine again\n"
    assert lines[0] == "--- Logging error in Loguru Handler #0 ---"
    assert re.match(r"Record was: \{.*Bye bye.*\}", lines[1])
    assert "RuntimeError: You asked me to fail..." in err
    assert lines[-1] == "--- End of logging error ---"


def test_not_caught_exception_queue_put(writer, capsys):
    logger.add(writer, enqueue=True, catch=False, format="{message}")

    logger.info("It's fine")

    with pytest.raises(pickle.PicklingError, match=r"You shall not serialize me!"):
        logger.bind(broken=NotPicklable()).info("Bye bye...")

    logger.remove()

    out, err = capsys.readouterr()
    assert writer.read() == "It's fine\n"
    assert out == ""
    assert err == ""


def test_not_caught_exception_queue_get(writer, capsys):
    logger.add(writer, enqueue=True, catch=False, format="{message}")

    with default_threading_excepthook():
        logger.info("It's fine")
        logger.bind(broken=NotUnpicklable()).info("Bye bye...")
        logger.info("It's fine again")
        logger.remove()

    out, err = capsys.readouterr()
    lines = err.strip().splitlines()
    assert writer.read() == "It's fine\nIt's fine again\n"
    assert out == ""
    assert lines[0] == "--- Logging error in Loguru Handler #0 ---"
    assert lines[1] == "Record was: None"
    assert "UnpicklingError: You shall not de-serialize me!" in err
    assert lines[-1] == "--- End of logging error ---"


def test_not_caught_exception_sink_write(capsys):
    logger.add(NotWritable(), enqueue=True, catch=False, format="{message}")

    with default_threading_excepthook():
        logger.info("It's fine")
        logger.bind(fail=True).info("Bye bye...")
        logger.info("It's fine again")
        logger.remove()

    out, err = capsys.readouterr()
    lines = err.strip().splitlines()
    assert out == "It's fine\nIt's fine again\n"
    assert lines[0] == "--- Logging error in Loguru Handler #0 ---"
    assert re.match(r"Record was: \{.*Bye bye.*\}", lines[1])
    assert "RuntimeError: You asked me to fail..." in err
    assert lines[-1] == "--- End of logging error ---"


def test_not_caught_exception_sink_write_then_complete(capsys):
    logger.add(NotWritable(), enqueue=True, catch=False, format="{message}")

    with default_threading_excepthook():
        logger.bind(fail=True).info("Bye bye...")
        logger.complete()
        logger.complete()  # Called twice to ensure it's re-usable.
        logger.remove()

    out, err = capsys.readouterr()
    lines = err.strip().splitlines()
    assert out == ""
    assert lines[0] == "--- Logging error in Loguru Handler #0 ---"
    assert re.match(r"Record was: \{.*Bye bye.*\}", lines[1])
    assert "RuntimeError: You asked me to fail..." in err
    assert lines[-1] == "--- End of logging error ---"


def test_not_caught_exception_queue_get_then_complete(writer, capsys):
    logger.add(writer, enqueue=True, catch=False, format="{message}")

    with default_threading_excepthook():
        logger.bind(broken=NotUnpicklable()).info("Bye bye...")
        logger.complete()
        logger.complete()
        logger.remove()

    out, err = capsys.readouterr()
    lines = err.strip().splitlines()
    assert writer.read() == ""
    assert out == ""
    assert lines[0] == "--- Logging error in Loguru Handler #0 ---"
    assert lines[1] == "Record was: None"
    assert "UnpicklingError: You shall not de-serialize me!" in err
    assert lines[-1] == "--- End of logging error ---"


def test_wait_for_all_messages_enqueued(capsys):
    def slow_sink(message):
        time.sleep(0.01)
        sys.stderr.write(message)

    logger.add(slow_sink, enqueue=True, catch=False, format="{message}")

    for i in range(10):
        logger.info(i)

    logger.complete()

    out, err = capsys.readouterr()

    assert out == ""
    assert err == "".join("%d\n" % i for i in range(10))


@pytest.mark.parametrize("exception_value", [NotPicklable(), NotPicklableTypeError()])
def test_logging_not_picklable_exception(exception_value):
    exception = None

    def sink(message):
        nonlocal exception
        exception = message.record["exception"]

    logger.add(sink, enqueue=True, catch=False)

    try:
        raise ValueError(exception_value)
    except Exception:
        logger.exception("Oups")

    logger.remove()

    type_, value, traceback_ = exception
    assert type_ is ValueError
    assert value is None
    assert traceback_ is None


@pytest.mark.parametrize("exception_value", [NotUnpicklable(), NotUnpicklableTypeError()])
def test_logging_not_unpicklable_exception(exception_value):
    exception = None

    def sink(message):
        nonlocal exception
        exception = message.record["exception"]

    logger.add(sink, enqueue=True, catch=False)

    try:
        raise ValueError(exception_value)
    except Exception:
        logger.exception("Oups")

    logger.remove()

    type_, value, traceback_ = exception
    assert type_ is ValueError
    assert value is None
    assert traceback_ is None


def test_not_picklable_extra_keeps_order_and_neighbors(writer, capsys):
    logger.add(writer, enqueue=True, catch=True, format="{message}")

    logger.info("one")
    logger.bind(broken=NotPicklable()).warning("two")
    logger.info("three")
    logger.bind(broken=NotPicklableTypeError()).error("four")
    logger.info("five")
    logger.remove()

    out, err = capsys.readouterr()

    assert [str(message).strip() for message in writer.written] == [
        "one",
        "two",
        "three",
        "four",
        "five",
    ]
    assert "__loguru_not_picklable__" not in writer.written[0].record["extra"]
    assert "__loguru_not_picklable__" not in writer.written[2].record["extra"]
    assert set(writer.written[1].record["extra"]["__loguru_not_picklable__"]) == {"broken"}
    assert set(writer.written[3].record["extra"]["__loguru_not_picklable__"]) == {"broken"}
    assert out == ""
    assert err == ""


def test_not_picklable_nested_value_preserves_siblings(writer, capsys):
    payload = {"ok": "kept", "nested": [1, NotPicklable(), 3], "again": {"fine": True}}

    logger.add(writer, enqueue=True, catch=True, format="{message}")
    logger.bind(request_id="req-7", payload=payload).info("structured")
    logger.remove()

    out, err = capsys.readouterr()
    extra = writer.written[0].record["extra"]

    assert extra["request_id"] == "req-7"
    sanitized_payload = extra["payload"]
    assert sanitized_payload["ok"] == "kept"
    assert sanitized_payload["nested"][0] == 1
    assert type(sanitized_payload["nested"][1]).__name__ == "NotPicklableValue"
    assert sanitized_payload["nested"][2] == 3
    assert sanitized_payload["again"] == {"fine": True}
    assert set(extra["__loguru_not_picklable__"]) == {"payload"}
    assert out == ""
    assert err == ""


def test_picklable_extra_values_are_preserved_unchanged(writer, capsys):
    payload = {"a": [1, 2, 3], "b": {"c": "d"}, "e": None}

    logger.add(writer, enqueue=True, catch=True, format="{message}")
    logger.bind(payload=payload).info("healthy")
    logger.remove()

    out, err = capsys.readouterr()
    extra = writer.written[0].record["extra"]

    assert extra["payload"] == payload
    assert "__loguru_not_picklable__" not in extra
    assert out == ""
    assert err == ""


def test_not_picklable_extra_with_catch_false_still_raises(writer, capsys):
    logger.add(writer, enqueue=True, catch=False, format="{message}")

    with pytest.raises(pickle.PicklingError, match=r"You shall not serialize me!"):
        logger.bind(broken=NotPicklable()).info("Bye bye...")

    logger.remove()

    out, err = capsys.readouterr()
    assert writer.read() == ""
    assert out == ""
    assert err == ""


def test_not_picklable_value_placeholder_is_picklable():
    from loguru._handler import NOT_PICKLABLE_KEY, NotPicklableValue

    placeholder = NotPicklableValue("NotPicklable", "reason", "representation")
    restored = pickle.loads(pickle.dumps(placeholder))
    assert restored == placeholder
    assert NOT_PICKLABLE_KEY == "__loguru_not_picklable__"


class UnprintableNotPicklable:
    def __getstate__(self):
        raise pickle.PicklingError("nope")

    def __str__(self):
        raise RuntimeError("str also broken")


def test_not_picklable_value_with_broken_str(writer, capsys):
    logger.add(writer, enqueue=True, catch=True, format="{message}")

    logger.bind(hostile=UnprintableNotPicklable(), request_id="r1").info("edge")
    logger.info("healthy-after")
    logger.remove()

    out, err = capsys.readouterr()
    bad_extra = writer.written[0].record["extra"]
    placeholder = bad_extra["__loguru_not_picklable__"]["hostile"]

    assert placeholder.type_name == "UnprintableNotPicklable"
    assert placeholder.representation == "<unprintable value>"
    assert "nope" in placeholder.reason
    assert bad_extra["request_id"] == "r1"
    assert str(writer.written[1]).strip() == "healthy-after"
    assert out == ""
    assert err == ""
