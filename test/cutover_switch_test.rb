require "test_helper"

require "shrine/cutover/cutover_switch"

require "json"
require "tmpdir"

describe Shrine::Cutover::CutoverSwitch do
  it "defaults to active and persists the initial state" do
    dir = Dir.mktmpdir
    path = File.join(dir, "switch-state.json")
    switch = Shrine::Cutover::CutoverSwitch.new(path: path)

    assert switch.active?
    data = JSON.parse(File.read(path))
    assert_equal "active", data["mode"]
  ensure
    FileUtils.rm_rf(dir)
  end

  it "persists pause, reloads it and freezes writes while paused" do
    dir = Dir.mktmpdir
    path = File.join(dir, "switch-state.json")
    switch = Shrine::Cutover::CutoverSwitch.new(path: path)

    switch.pause!(reason: "drill pause")
    assert switch.paused?
    assert_equal "paused", JSON.parse(File.read(path))["mode"]

    reloaded = Shrine::Cutover::CutoverSwitch.load(path)
    assert reloaded.paused?

    assert_raises Shrine::Cutover::CutoverPausedError do
      switch.assert_writes_allowed!
    end

    switch.resume!(reason: "drill resume")
    assert switch.active?
    switch.assert_writes_allowed!
  ensure
    FileUtils.rm_rf(dir)
  end
end
