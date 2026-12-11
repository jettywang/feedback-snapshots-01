# frozen_string_literal: false
require 'test/unit'
require 'drb/timeridconv'

module DRbTests

class TimerIdConvTest < Test::Unit::TestCase
  def test_usecase_01
    keeping = 0.1
    idconv = DRb::TimerIdConv.new(keeping)

    key = idconv.to_id(self)
    assert_equal(key, self.__id__)

    # Accessing the object before its deadline renews it each time, so it
    # stays reachable even though other objects are registered around it.
    sleep(keeping * 0.5)
    assert_equal(idconv.to_id(false), false.__id__)
    assert_equal(idconv.to_obj(key), self)
    sleep(keeping * 0.5)
    assert_equal(idconv.to_obj(key), self)
    sleep(keeping * 0.5)
    assert_equal(idconv.to_id(true), true.__id__)
    sleep(keeping * 0.7)

    # Last renewal was one keeping-window ago, with no access in between, so
    # the object has now genuinely reached the end of its lifetime.
    assert_raise do
      assert_equal(idconv.to_obj(key), self)
    end

    assert_raise do
      assert_equal(idconv.to_obj(false.__id__), false)
    end

    key = idconv.to_id(self)
    assert_equal(key, self.__id__)
    assert_equal(idconv.to_id(true), true.__id__)
    sleep(keeping)
    GC.start
    sleep(keeping)
    GC.start
    assert_raise do
      assert_equal(idconv.to_obj(key), self)
    end
  end

  def test_usecase_02
    keeping = 0.1
    idconv = DRb::TimerIdConv.new(keeping)

    key = idconv.to_id(self)
    assert_equal(key, self.__id__)
    sleep(keeping)
    GC.start
    sleep(keeping)
    GC.start
    assert_raise do
      assert_equal(idconv.to_obj(key), self)
    end
    GC.start

    key = idconv.to_id(self)
    assert_equal(key, self.__id__)
    sleep(keeping)
    GC.start
    sleep(keeping)
    GC.start
    assert_raise do
      assert_equal(idconv.to_obj(key), self)
    end
  end

  # An object that is still actively referenced and accessed must never be
  # reclaimed, no matter how much unrelated traffic rotates the holder and no
  # matter how long the service keeps running.
  def test_active_reference_survives_churn
    keeping = 0.1
    idconv = DRb::TimerIdConv.new(keeping)

    key = idconv.to_id(self)
    # Keep using the live reference while other objects come and go around it.
    5.times do
      idconv.to_id(Object.new)
      sleep(keeping * 0.6)
      assert_equal(idconv.to_obj(key), self)
    end
  end

  # Each object's lifetime is measured from its own last access, so a freshly
  # exported object stays reachable for a full keeping window even when the
  # holder is already busy with long-lived entries.
  def test_independent_object_lifetimes
    keeping = 0.1
    idconv = DRb::TimerIdConv.new(keeping)

    old_obj = Object.new
    old_key = idconv.to_id(old_obj)
    sleep(keeping * 0.7)

    new_obj = Object.new
    new_key = idconv.to_id(new_obj)
    sleep(keeping * 0.7)

    assert_raise { idconv.to_obj(old_key) }
    assert_equal(idconv.to_obj(new_key), new_obj)
  end

  # Re-adding an object renews its deadline rather than stacking duplicate
  # entries, so references do not accumulate across online/offline toggles.
  def test_readd_does_not_accumulate
    keeping = 0.1
    idconv = DRb::TimerIdConv.new(keeping)
    holder = idconv.instance_variable_get(:@holder)

    obj = Object.new
    key = idconv.to_id(obj)
    idconv.to_id(obj)
    idconv.to_id(obj)
    assert_equal(1, holder.instance_variable_get(:@table).size)

    sleep(keeping * 1.2)
    assert_raise { idconv.to_obj(key) }
    assert_equal(0, holder.instance_variable_get(:@table).size)
  end
end


end

