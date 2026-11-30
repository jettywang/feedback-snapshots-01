# frozen_string_literal: true

# Besides programming error exceptions like ArgumentError,
# all public interface exceptions should be declared here and inherit from Listen::Error.
module Listen
  class Error < RuntimeError
    class NotStarted < Error; end
    class SymlinkLoop < Error; end
    class INotifyMaxWatchesExceeded < Error; end

    # Raised when a handover cannot be published because its full snapshot
    # is not complete.
    class IncompleteBaseline < Error; end

    # Raised when a directory handover is already being prepared.
    class HandoverPending < Error; end

    # Raised when a handover is published or abandoned from an invalid state.
    class HandoverState < Error; end

    # Raised when pending events for the old root could not be flushed before
    # the handover is published.
    class FlushTimeout < Error; end
  end
end
