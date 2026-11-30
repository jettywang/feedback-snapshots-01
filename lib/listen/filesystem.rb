# frozen_string_literal: true

module Listen
  # Injectable filesystem boundary used by the snapshot scanner.
  #
  # The default backend talks straight to ::Dir and ::File. Tests and local
  # drills may swap in a backend that raises transient errors for selected
  # paths, so partial readability can be exercised without depending on
  # real permission changes (which root ignores) or a slow network mount.
  module Filesystem
    module Native
      module_function

      def entries(dir)
        ::Dir.entries(dir)
      end

      def children(path)
        path.children
      end

      def lstat(path)
        ::File.lstat(path)
      end

      def realpath(path)
        ::File.realpath(path)
      end

      def exist?(path)
        ::File.exist?(path)
      end

      def directory?(path)
        ::File.directory?(path)
      end
    end

    # A backend that can report transient read failures for chosen paths.
    class Faulty
      attr_reader :faults

      def initialize(inner = Native)
        @inner = inner
        @faults = {}
      end

      # ops limits the fault to specific operations (:entries, :children,
      # :lstat, :realpath, :exist?, :directory?). nil faults every operation.
      def inject(path, exception_class = Errno::EACCES, message = nil, ops: nil)
        @faults[_key(path)] = { exception: exception_class, message: message, ops: ops&.map(&:to_sym) }
      end

      def clear(path = nil)
        path.nil? ? @faults.clear : @faults.delete(_key(path))
      end

      def entries(dir)
        _guard(dir, :entries) { @inner.entries(dir) }
      end

      def children(path)
        _guard(path, :children) { @inner.children(path) }
      end

      def lstat(path)
        _guard(path, :lstat) { @inner.lstat(path) }
      end

      def realpath(path)
        _guard(path, :realpath) { @inner.realpath(path) }
      end

      def exist?(path)
        _guard(path, :exist?) { @inner.exist?(path) }
      end

      def directory?(path)
        _guard(path, :directory?) { @inner.directory?(path) }
      end

      private

      def _key(path)
        Pathname.new(path.to_s).cleanpath.to_s
      end

      def _guard(path, operation)
        fault = @faults[_key(path)]
        if fault && (fault[:ops].nil? || fault[:ops].include?(operation))
          raise fault[:exception], fault[:message] || "injected #{fault[:exception]} for #{path}"
        end
        yield
      end
    end

    class << self
      attr_writer :backend

      def backend
        @backend ||= Native
      end

      def entries(dir)
        backend.entries(dir)
      end

      def children(path)
        backend.children(path)
      end

      def lstat(path)
        backend.lstat(path)
      end

      def realpath(path)
        backend.realpath(path)
      end

      def exist?(path)
        backend.exist?(path)
      end

      def directory?(path)
        backend.directory?(path)
      end

      def reset!
        @backend = nil
      end
    end
  end
end
