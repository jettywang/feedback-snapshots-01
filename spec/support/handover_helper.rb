# frozen_string_literal: true

require 'fileutils'

# A pair of local trees plus helpers for driving a handover without relying
# on wall-clock coincidences.
class HandoverFixture
  attr_reader :root, :old_root, :new_root

  def initialize
    @root = File.realpath(Dir.mktmpdir('listen-handover'))
    @old_root = File.join(@root, 'config-old')
    @new_root = File.join(@root, 'config-new')
    FileUtils.mkdir_p(@old_root)
    FileUtils.mkdir_p(@new_root)
  end

  def relative(path)
    path.sub("#{@root}/", '')
  end

  def write(tree, name, contents)
    File.write(File.join(tree, name), contents)
  end

  def cleanup
    FileUtils.rm_rf(@root)
  end

  # Collects both the public three-array callback and the optional batch
  # observer, so a spec can assert the real delivery order.
  def recorder
    batches = ::Queue.new
    callbacks = []
    observer = lambda do |batch|
      batches << {
        modified: batch[:modified].map { |p| relative(p) },
        added: batch[:added].map { |p| relative(p) },
        removed: batch[:removed].map { |p| relative(p) },
        sources: batch[:sources].map { |s| [relative(s[:root]), s[:generation]] }
      }
    end
    [batches, callbacks, observer]
  end
end
