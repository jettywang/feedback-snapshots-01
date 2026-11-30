# frozen_string_literal: true

require 'listen/error'
require 'listen/filesystem'
require 'listen/record/entry'
require 'listen/record/symlink_detector'
require 'listen/monotonic_time'

module Listen
  class Record
    # TODO: one Record object per watched directory?
    # TODO: deprecate

    attr_reader :root

    def initialize(directory, silencer, clock: nil)
      reset_tree
      @root = directory.to_s
      @silencer = silencer
      @clock = clock || MonotonicTime
      @built = false
      @coverage_mutex = Mutex.new
      @unreadable = {}
      @gaps = []
      @observed_unreadable = nil
    end

    def add_dir(rel_path)
      if !empty_dirname?(rel_path.to_s)
        @tree[rel_path.to_s]
      end
    end

    def update_file(rel_path, data)
      dirname, basename = Pathname(rel_path).split.map(&:to_s)
      _fast_update_file(dirname, basename, data)
    end

    def unset_path(rel_path)
      dirname, basename = Pathname(rel_path).split.map(&:to_s)
      _fast_unset_path(dirname, basename)
      _close_gaps_in_subtree(_coverage_key(rel_path), reason: :removed)
    end

    def file_data(rel_path)
      dirname, basename = Pathname(rel_path).split.map(&:to_s)
      if empty_dirname?(dirname)
        @tree[basename].dup
      else
        @tree[dirname][basename] ||= {}
        @tree[dirname][basename].dup
      end
    end

    def unreadable_paths
      @coverage_mutex.synchronize { @unreadable.keys.sort }
    end

    def unreadable?(rel_path)
      @coverage_mutex.synchronize { @unreadable.key?(_coverage_key(rel_path)) }
    end

    def complete?
      @coverage_mutex.synchronize { @built && @unreadable.empty? }
    end

    def coverage
      @coverage_mutex.synchronize do
        {
          complete: @built && @unreadable.empty?,
          scanned: @built,
          unreadable_paths: @unreadable.keys.sort,
          gaps: @gaps.map(&:dup)
        }
      end
    end

    def mark_unreadable(rel_path, exception = nil)
      key = _coverage_key(rel_path)
      @coverage_mutex.synchronize do
        @observed_unreadable[key] = true if @observed_unreadable
        @unreadable[key] ||= _open_gap(key, exception)
      end
    end

    def _open_gap(key, exception)
      now = _clock_now
      reason = exception.nil? ? :unknown : _exception_label(exception)
      {
        path: key,
        opened_at: now,
        closed_at: nil,
        reason: reason,
        exception: exception&.class&.name
      }.tap { |gap| @gaps << gap }
    end

    def mark_readable(rel_path)
      key = _coverage_key(rel_path)
      @coverage_mutex.synchronize { _close_gap(key, reason: :readable) }
    end

    def dir_entries(rel_path)
      rel_path_s = rel_path.to_s
      subtree = if empty_dirname?(rel_path_s)
        @tree
      else
        @tree[rel_path_s]
      end

      subtree.each_with_object({}) do |(key, values), result|
        # only return data for file entries inside the dir (which will each be sub-hashes)
        if values.is_a?(Hash)
          result[key] = values.has_key?(:mtime) ? values : {}
        end
      end
    end

    def build
      previous_tree = @tree
      reset_tree
      @coverage_mutex.synchronize do
        @built = false
        @observed_unreadable = {}
      end
      # TODO: test with a file name given
      # TODO: test other permissions
      # TODO: test with mixed encoding
      symlink_detector = SymlinkDetector.new
      remaining = ::Queue.new
      remaining << Entry.new(root, nil, nil)
      _fast_build_dir(remaining, symlink_detector, previous_tree) until remaining.empty?
      @coverage_mutex.synchronize do
        _close_stale_gaps
        @observed_unreadable = nil
        @built = true
      end
    end

    private

    def empty_dirname?(dirname)
      ['.', ''].include?(dirname)
    end

    def _coverage_key(rel_path)
      rel_path_s = rel_path.to_s
      empty_dirname?(rel_path_s) ? '.' : rel_path_s
    end

    def _clock_now
      if @clock.respond_to?(:now)
        @clock.now
      else
        @clock.to_f
      end
    end

    def _exception_label(exception)
      "#{exception.class.name}: #{exception.message}"
    end

    def _close_gap(rel_path, reason:)
      key = _coverage_key(rel_path)
      gap = @unreadable.delete(key)
      return unless gap
      gap[:closed_at] = _clock_now
      gap[:closed_by] = reason
    end

    # A gap that was open before a full rebuild but was neither observed
    # unreadable nor shadowed by an unreadable ancestor is genuinely gone:
    # its parent was enumerated successfully and no longer lists it.
    def _close_stale_gaps
      return unless @observed_unreadable

      @unreadable.each_key do |key|
        next if @observed_unreadable[key]
        next if _has_unreadable_ancestor(key)

        parent = Pathname.new(key).dirname.to_s
        next unless parent == '.' || @tree.key?(parent)

        gap = @unreadable.delete(key)
        gap[:closed_at] = _clock_now
        gap[:closed_by] = :removed
      end
    end

    def _has_unreadable_ancestor(key)
      Pathname.new(key).ascend do |ancestor|
        ancestor_s = ancestor.to_s
        next if ancestor_s == key
        return true if ancestor_s != '.' && @unreadable.key?(ancestor_s)
      end
      false
    end

    # Used when a path is removed or replaced as a whole; a single
    # unreadable gap is closed by the caller that proved readability.
    def _close_gaps_in_subtree(key, reason:)
      @coverage_mutex.synchronize do
        gaps = @unreadable.select do |path, _|
          path == key || path.start_with?("#{key}/")
        end
        now = _clock_now
        gaps.each do |path, gap|
          @unreadable.delete(path)
          gap[:closed_at] = now
          gap[:closed_by] = reason
        end
      end
    end

    def reset_tree
      @tree = Hash.new { |h, k| h[k] = {} }
    end

    def _fast_update_file(dirname, basename, data)
      if empty_dirname?(dirname.to_s)
        @tree[basename] = @tree[basename].merge(data)
      else
        @tree[dirname][basename] = (@tree[dirname][basename] || {}).merge(data)
      end
    end

    def _fast_unset_path(dirname, basename)
      # this may need to be reworked to properly remove
      # entries from a tree, without adding non-existing dirs to the record
      if empty_dirname?(dirname.to_s)
        if @tree.key?(basename)
          @tree.delete(basename)
        end
      elsif @tree.key?(dirname)
        @tree[dirname].delete(basename)
      end
    end

    def _fast_build_dir(remaining, symlink_detector, previous_tree)
      entry = remaining.pop
      return if @silencer.silenced?(entry.record_dir_key, :dir)

      children = _read_children(entry, previous_tree)
      return if children.nil?

      symlink_detector.verify_unwatched!(entry)
      children.each { |child| remaining << child }
      add_dir(entry.record_dir_key)
      mark_readable(entry.record_dir_key)
    rescue Errno::ENOTDIR
      _fast_try_file(entry)
    rescue SymlinkDetector::Error
      _fast_unset_path(entry.relative, entry.name)
    rescue SystemCallError => error
      _handle_build_error(entry, error, previous_tree)
    end

    # nil means the subtree was frozen as unverified; other errors keep
    # their previous (non-permission) meaning.
    def _read_children(entry, previous_tree)
      entry.children # NOTE: children() implicitly tests if dir
    rescue SystemCallError => error
      if ::Listen::Error.unreadable?(error)
        _fast_mark_unreadable(entry, error, previous_tree)
        return
      end
      raise
    end

    def _handle_build_error(entry, error, previous_tree)
      if ::Listen::Error.unreadable?(error)
        _fast_mark_unreadable(entry, error, previous_tree)
      else
        _fast_unset_path(entry.relative, entry.name)
      end
    end

    def _fast_mark_unreadable(entry, error, previous_tree)
      key = _coverage_key(entry.record_dir_key)
      add_dir(entry.record_dir_key)
      _restore_previous_subtree(key, previous_tree)
      mark_unreadable(entry.record_dir_key, error)
      Listen.logger.warn do
        "record: cannot read #{entry.sys_path.inspect} "
          "(#{_exception_label(error)}); keeping previous entries as unverified"
      end
    end

    # A full rebuild must not pretend an unreadable subtree is empty: the
    # last approved entries stay in the record, flagged as unverified by
    # mark_unreadable, until a later scan can read and replace them.
    def _restore_previous_subtree(key, previous_tree)
      return if previous_tree.equal?(@tree)

      if key == '.'
        _restore_entire_tree(previous_tree)
        return
      end

      previous_tree.each do |dir_key, entries|
        next unless dir_key == key || dir_key.start_with?("#{key}/")
        next unless entries.is_a?(Hash)

        restored = @tree[dir_key]
        entries.each do |basename, data|
          restored[basename] = data.dup
        end
      end
    end

    def _restore_entire_tree(previous_tree)
      previous_tree.each do |dir_key, entries|
        next unless entries.is_a?(Hash)
        restored = @tree[dir_key]
        entries.each { |basename, data| restored[basename] = data.dup }
      end
    end

    def _fast_try_file(entry)
      _fast_update_file(entry.relative, entry.name, entry.meta)
      rel_path = ::File.join(*[entry.relative, entry.name].compact)
      mark_readable(rel_path) if unreadable?(rel_path)
    rescue SystemCallError => error
      if ::Listen::Error.unreadable?(error)
        mark_unreadable(::File.join(*[entry.relative, entry.name].compact), error)
      else
        _fast_unset_path(entry.relative, entry.name)
      end
    end
  end
end
