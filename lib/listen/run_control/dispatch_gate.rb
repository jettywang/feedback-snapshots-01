# frozen_string_literal: true

module Listen
  module RunControl
    # Checkpoint B: publication / dispatch.
    #
    # Mirrors the boundary in Listen::Event::Processor#_process_changes right
    # before `config.call` invokes the user callback. Everything parked in the
    # pending queue has already been admitted at checkpoint A. This gate decides
    # per event whether the public callback may fire.
    #
    # During an emergency pause the affected (quarantined) batches are dropped
    # and the drop is recorded; every other event is re-parked so it can still
    # be delivered under the current rules once processing resumes.
    class DispatchGate
      def initialize(controller, audit)
        @controller = controller
        @audit = audit
      end

      # Drains the pending queue. Returns the labels that were published.
      def drain
        published = []
        @controller.queue.pop_all.each do |event|
          if @controller.quarantined?(event.batch_id)
            @audit.record_drop(event, @controller.drop_reason(event))
          elsif @controller.paused?
            # Freeze publication without losing the event: it waits for resume.
            @controller.queue.push(event)
          else
            fire_callback(event)
            @audit.record_publish(event)
            published << event.label
          end
        end
        published
      end

      private

      def fire_callback(event)
        @controller.public_callback.call(event)
      end
    end
  end
end
