# frozen_string_literal: true

require 'log_runtime/snapshot'

module LogRuntime
  # Remembers the stock Rails logging wiring as it existed before the manager
  # touched anything, and restores it on revert.
  #
  # The baseline is captured once at boot while the application is still in its
  # native state. Restoration re-attaches the framework ActionController and
  # ActionView log subscribers and detaches any Lograge subscriber the manager
  # registered, returning the process to ordinary Rails request logging.
  class NativeBaseline
    attr_reader :native_logger

    def initialize(native_logger:, framework_subscriber_classes:)
      @native_logger = native_logger
      @framework_subscriber_classes = framework_subscriber_classes
      @snapshot = Snapshot.new(
        generation: 0, mode: :native,
        native_logger: native_logger, lograge_logger: nil, formatter: nil
      )
    end

    def snapshot
      @snapshot
    end

    # Return a native snapshot carrying the current generation, so callers can
    # distinguish a fresh revert from the boot-time baseline while mode stays
    # :native and stock Rails logging is restored.
    def with_generation(generation)
      Snapshot.new(
        generation: generation, mode: :native,
        native_logger: @native_logger, lograge_logger: nil, formatter: nil
      )
    end

    # Re-attach the framework subscribers that lean/dual mode may have removed.
    # Detach every existing instance of the class first so repeated restores
    # (for example a revert that follows a live teardown which already
    # re-attached) converge on exactly one subscriber instead of accumulating.
    def restore!
      @framework_subscriber_classes.each do |klass, namespace|
        # Detach until no instance of this class remains. A single pass is not
        # enough because ActiveSupport::Subscriber.subscribers is a shared
        # class-variable array mutated by each detach, and a revert may run
        # after a live teardown already re-attached an instance.
        while klass.subscribers.any? { |subscriber| subscriber.instance_of?(klass) }
          klass.detach_from(namespace)
        end
        klass.attach_to(namespace)
      end
    end
  end
end
