"""Unit tests for the independent datetime-based serial model."""

import datetime

import pytest

from .time_model import (
    DATEMODE_1900,
    DATEMODE_1904,
    datetime_from_serial,
    is_time_only,
    serial_from_datetime,
)


def test_1904_epoch_origin_is_serial_zero():
    assert serial_from_datetime(datetime.datetime(1904, 1, 1), DATEMODE_1904) == 0.0
    assert datetime_from_serial(0.0, DATEMODE_1904) == datetime.datetime(1904, 1, 1)


def test_1900_epoch_day_one():
    assert datetime_from_serial(1.0, DATEMODE_1900) == datetime.datetime(1900, 1, 1)


def test_1900_fake_leap_day_is_rejected():
    with pytest.raises(ValueError):
        datetime_from_serial(60.0, DATEMODE_1900)


def test_1900_negative_serials_are_rejected():
    with pytest.raises(ValueError):
        datetime_from_serial(-1.0, DATEMODE_1900)


def test_1904_negative_serial_names_pre_epoch_date():
    assert datetime_from_serial(-1.0, DATEMODE_1904) == datetime.datetime(1903, 12, 31)


def test_same_serial_differs_by_1462_days_between_epochs():
    moment_1900 = datetime_from_serial(35064.5, DATEMODE_1900)
    moment_1904 = datetime_from_serial(35064.5, DATEMODE_1904)
    delta = moment_1904 - moment_1900
    assert delta.days == 1462


def test_fractional_serials_round_trip():
    moment = datetime.datetime(2021, 11, 30, 23, 59, 59)
    serial = serial_from_datetime(moment, DATEMODE_1904)
    assert datetime_from_serial(serial, DATEMODE_1904) == moment


def test_time_only_predicate():
    assert is_time_only(0.5)
    assert is_time_only(0.0)
    assert not is_time_only(1.0)
    assert not is_time_only(-0.1)
