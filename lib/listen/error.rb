# frozen_string_literal: true

# Besides programming error exceptions like ArgumentError,
# all public interface exceptions should be declared here and inherit from Listen::Error.
module Listen
  class Error < RuntimeError
    class NotStarted < Error; end
    class SymlinkLoop < Error; end
    class INotifyMaxWatchesExceeded < Error; end

    # Filesystem errors that mean "the directory exists but its contents
    # cannot be enumerated right now". Unlike ENOENT, these say nothing
    # about whether the previous entries are still there, so their records
    # must be kept and reported as unverified instead of as removals.
    UNREADABLE_ERRNOS = %w[
      EACCES EPERM
    ].select { |name| Errno.const_defined?(name) }.
      map { |name| Errno.const_get(name) }.freeze

    def self.unreadable?(exception)
      UNREADABLE_ERRNOS.any? { |klass| exception.is_a?(klass) }
    end
  end
end
