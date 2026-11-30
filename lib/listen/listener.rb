# frozen_string_literal: true

require 'English'

require 'listen/version'

require 'listen/backend'

require 'listen/silencer'
require 'listen/silencer/controller'

require 'listen/queue_optimizer'

require 'listen/fsm'

require 'listen/event/loop'
require 'listen/event/queue'
require 'listen/event/config'

require 'listen/handover'
require 'listen/listener/config'

module Listen
  class Listener
    include Listen::FSM

    # Initializes the directories listener.
    #
    # @param [String] directory the directories to listen to
    # @param [Hash] options the listen options (see Listen::Listener::Options)
    #
    # @yield [modified, added, removed] the changed files
    # @yieldparam [Array<String>] modified the list of modified files
    # @yieldparam [Array<String>] added the list of added files
    # @yieldparam [Array<String>] removed the list of removed files
    #
    # rubocop:disable Metrics/MethodLength
    def initialize(*dirs, &block)
      options = dirs.last.is_a?(Hash) ? dirs.pop : {}

      @config = Config.new(options)

      eq_config = Event::Queue::Config.new(@config.relative?)
      queue = Event::Queue.new(eq_config)

      silencer = Silencer.new
      rules = @config.silencer_rules
      @silencer_controller = Silencer::Controller.new(silencer, rules)

      @backend = Backend.new(dirs, queue, silencer, @config)
      @event_queue = queue
      @generation = @config.generation

      optimizer_config = QueueOptimizer::Config.new(@backend, silencer)

      pconfig = Event::Config.new(
        self,
        queue,
        QueueOptimizer.new(optimizer_config),
        @backend.min_delay_between_events,
        &block)

      @processor = Event::Loop.new(pconfig)
      @event_config = pconfig
      @handover = Handover.new(silencer)

      initialize_fsm
    end
    # rubocop:enable Metrics/MethodLength

    start_state :initializing

    state :initializing, to: [:backend_started, :stopped]

    state :backend_started, to: [:processing_events, :stopped] do
      @backend.start
    end

    state :processing_events, to: [:paused, :stopped] do
      @processor.start
    end

    state :paused, to: [:processing_events, :stopped] do
      @processor.pause
    end

    state :stopped, to: [:backend_started] do
      @backend.stop # halt events ASAP
      @processor.stop
    end

    # Identifies the approved root/base pair currently owned by the listener.
    # Incremental batches are attributed to this generation via the optional
    # batch observer.
    attr_reader :generation

    # Optional audit hook. It receives the same three arrays as the public
    # callback plus :sources => [{root:, generation:}, ...]. The public
    # callback signature is unchanged.
    def batch_observer=(callable)
      @event_config.batch_observer = callable
    end

    def handover_state
      @handover.state
    end

    # True while filesystem events are waiting to be delivered. Operators use
    # this to distinguish an empty old-root backlog from an undrained one.
    def pending_events?
      !@event_queue.empty?
    end

    # The generation whose full snapshot has been published and is now the
    # effective baseline. Nil until a handover is published.
    def baseline_generation
      @handover.effective? ? @handover.generation : nil
    end

    # Returns a detached view of the staged full scan for operator review.
    def handover_snapshot
      @handover.snapshot
    end

    # Scans +new_root+ while the current root keeps running. The scan never
    # becomes visible as a callback; it is held as a staged snapshot.
    #
    # @return [Handover::Snapshot] with state :ready or :failed
    # @raise [Error::IncompleteBaseline] when the full scan cannot complete
    def prepare_handover(new_root)
      unless %i[processing_events paused backend_started].include?(state)
        raise Error::HandoverState,
              "cannot prepare handover from state #{state.inspect}"
      end

      previous_root = @backend.directories.map(&:to_s).join(', ')
      @handover.prepare(previous_root, @generation, new_root)
    end

    # Publishes the staged scan. Pending events for the old root are drained
    # first and are delivered as ordinary batches; only then does the new
    # root take ownership. The new adapter reconciles against the staged tree
    # so edits made during the switch are reported as a new-generation batch.
    #
    # @return [Handover::Snapshot] the published snapshot
    # @raise [Error::IncompleteBaseline] when the staged scan is not ready
    # @raise [Error::FlushTimeout] when old events could not be drained
    def publish_handover(flush_timeout: 5.0)
      unless processing?
        raise Error::HandoverState,
              "cannot publish handover from state #{state.inspect}"
      end

      staged = @handover.snapshot
      unless staged&.ready?
        detail = staged&.error ? "#{staged.error.class}: #{staged.error.message}" : 'no staged scan'
        raise Error::IncompleteBaseline, "handover baseline incomplete (#{detail})"
      end

      # The staged root may have disappeared since it was scanned. Refuse
      # before detaching the old root so the listener stays usable.
      unless Pathname.new(staged.root).directory?
        raise Error::IncompleteBaseline,
              "staged root is no longer a directory: #{staged.root}"
      end

      # Stop old ingestion first, reconcile changes that landed just before
      # detach, then drain everything already queued. This keeps old-root
      # batches ordered before the new root takes ownership.
      @backend.detach
      drain_old_events(flush_timeout)

      next_generation = @generation + 1
      roots = @backend.switch_to([staged.root], generation: next_generation)
      seed = roots.each_with_object({}) { |root, hash| hash[root] = staged.tree }
      @backend.start(seed: seed)
      @generation = next_generation
      @handover.publish(next_generation)
    end

    # Discards a staged scan. No callback or ownership change occurs.
    def abandon_handover
      @handover.abandon
    end

    # Starts processing events and starts adapters
    # or resumes invoking callbacks if paused
    def start
      case state
      when :initializing
        transition :backend_started
        transition :processing_events
      when :paused
        transition :processing_events
      else
        raise ArgumentError, "cannot start from state #{state.inspect}"
      end
    end

    # Stops both listening for events and processing them
    def stop
      @handover.abandon if @handover.pending?
      transition :stopped
    end

    # Stops invoking callbacks (messages pile up)
    def pause
      transition :paused
    end

    # processing means callbacks are called
    def processing?
      state == :processing_events
    end

    def paused?
      state == :paused
    end

    def stopped?
      state == :stopped
    end

    def ignore(regexps)
      @silencer_controller.append_ignores(regexps)
    end

    def ignore!(regexps)
      @silencer_controller.replace_with_bang_ignores(regexps)
    end

    def only(regexps)
      @silencer_controller.replace_with_only(regexps)
    end

    private

    def drain_old_events(timeout)
      unless @event_queue.flush(timeout: timeout)
        raise Error::FlushTimeout,
              "old root events were not drained within #{timeout}s"
      end
    end
  end
end
