# frozen_string_literal: true

require 'set'
require 'listen/error'
require 'listen/filesystem'

module Listen
  # TODO: refactor (turn it into a normal object, cache the stat, etc)
  class Directory
    MAX_RESCAN_ATTEMPTS = 5

    # rubocop:disable Metrics/MethodLength
    def self.scan(snapshot, rel_path, options)
      record = snapshot.record
      dir = Pathname.new(record.root)
      previous = record.dir_entries(rel_path)

      # TODO: use children(with_directory: false)
      path = dir + rel_path
      current = _initial_children(record, rel_path, path)
      return if current.nil?

      record.add_dir(rel_path)

      Listen.logger.debug do
        format('%s: %s(%s): %s -> %s',
               (options[:silence] ? 'Recording' : 'Scanning'),
               rel_path, options.inspect, previous.inspect, current.inspect)
      end

      rescan_attempts = 0
      full_path = nil
      begin
        current.each do |full_path|
          type = _entry_type(full_path, record, dir)
          next if type.nil?

          item_rel_path = full_path.relative_path_from(dir).to_s
          _change(snapshot, type, item_rel_path, options)
        end
      rescue Errno::ENOENT
        # The directory changed meanwhile, so rescan it
        rescan_attempts += 1
        if rescan_attempts <= MAX_RESCAN_ATTEMPTS
          current = _initial_children(record, rel_path, path)
          return if current.nil?
          retry
        end

        current.delete(full_path)
        Listen.logger.debug do
          "scan remained unstable after #{MAX_RESCAN_ATTEMPTS} rescans: #{path}"
        end
      end

      # TODO: this is not tested properly
      previous = previous.reject { |entry, _| current.include?(path + entry) }

      _async_changes(snapshot, Pathname.new(rel_path), previous, options)
      _record_readable(record, rel_path)
    rescue Errno::ENOENT, Errno::EHOSTDOWN
      record.unset_path(rel_path)
      _async_changes(snapshot, Pathname.new(rel_path), previous, options)
    rescue Errno::ENOTDIR
      # TODO: path not tested
      record.unset_path(rel_path)
      _async_changes(snapshot, path, previous, options)
      _change(snapshot, :file, rel_path, options)
    rescue
      Listen.logger.warn do
        "scan DIED: #{$ERROR_INFO}:#{$ERROR_POSITION * "\n"}"
      end
      raise
    end
    # rubocop:enable Metrics/MethodLength

    def self.ascendant_of?(base, other)
      other.ascend do |ascendant|
        break true if base == ascendant
      end
    end

    # Reads the type of an entry without turning a per-entry permission
    # problem into a removal. The subtree whose metadata cannot be read is
    # frozen and reported as unverified instead.
    def self._entry_type(full_path, record, dir)
      type = Filesystem.lstat(full_path.to_s).directory? ? :dir : :file
      item_rel_path = full_path.relative_path_from(dir).to_s
      # A directory is only proven readable once its own scan enumerates
      # it; a successful lstat on the directory itself is not enough.
      _clear_readable_gap(record, item_rel_path) if type == :file
      type
    rescue SystemCallError => error
      _handle_entry_error(record, full_path, dir, error)
    end

    # nil means the directory is unreadable and was recorded as pending.
    def self._initial_children(record, rel_path, path)
      Set.new(_children(path))
    rescue SystemCallError => error
      raise unless ::Listen::Error.unreadable?(error)

      _record_unreadable(record, rel_path, error)
      nil
    end

    def self._handle_entry_error(record, full_path, dir, error)
      raise unless ::Listen::Error.unreadable?(error)

      item_rel_path = full_path.relative_path_from(dir).to_s
      _record_unreadable(record, item_rel_path, error)
      nil
    end

    def self._clear_readable_gap(record, rel_path)
      return unless record.respond_to?(:unreadable?)
      return unless record.unreadable?(rel_path)
      record.mark_readable(rel_path)
    end

    def self._record_unreadable(record, rel_path, error)
      return unless record.respond_to?(:mark_unreadable)
      record.add_dir(rel_path) if record.respond_to?(:add_dir)
      record.mark_unreadable(rel_path, error)
      Listen.logger.warn do
        "scan: cannot read #{rel_path.inspect} (#{error.class}: #{error.message}); "
          'keeping previous entries as unverified'
      end
    end

    def self._record_readable(record, rel_path)
      return unless record.respond_to?(:unreadable?) && record.unreadable?(rel_path)
      record.mark_readable(rel_path)
      Listen.logger.info { "scan: #{rel_path.inspect} readable again; coverage restored" }
    end

    def self._async_changes(snapshot, path, previous, options)
      fail "Not a Pathname: #{path.inspect}" unless path.respond_to?(:children)
      previous.each do |entry, data|
        # TODO: this is a hack with insufficient testing
        type = data.key?(:mtime) ? :file : :dir
        rel_path_s = (path + entry).to_s
        _change(snapshot, type, rel_path_s, options)
      end
    end

    def self._change(snapshot, type, path, options)
      return snapshot.invalidate(type, path, options) if type == :dir

      # Minor param cleanup for tests
      # TODO: use a dedicated Event class
      opts = options.dup
      opts.delete(:recursive)
      snapshot.invalidate(type, path, opts)
    end

    def self._children(path)
      return Filesystem.children(path) unless RUBY_ENGINE == 'jruby'

      # JRuby inconsistency workaround, see:
      # https://github.com/jruby/jruby/issues/3840
      exists = Filesystem.exist?(path)
      directory = Filesystem.directory?(path)
      exists && !directory and raise Errno::ENOTDIR, path.to_s
      Filesystem.children(path)
    end
  end
end
