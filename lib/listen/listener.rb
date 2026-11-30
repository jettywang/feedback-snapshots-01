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

      optimizer_config = QueueOptimizer::Config.new(@backend, silencer)

      pconfig = Event::Config.new(
        self,
        queue,
        QueueOptimizer.new(optimizer_config),
        @backend.min_delay_between_events,
        &block)
      @event_config = pconfig

      @processor = Event::Loop.new(pconfig)

      # Root-scoped callbacks. Authorization is based on the canonical
      # (realpath) watched directories, never on the displayed path.
      @subscribers = {}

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

    # Registers a callback that only receives changes whose events originate
    # from the given watched directory.
    #
    # Authorization uses the canonical real path of the approved watched
    # directories (see Listen::Adapter::Config), so the display name or a
    # relative spelling of the path can never grant access to another root.
    #
    # @param [String, Pathname] directory one of the directories given to
    #   Listen.to (resolved with File.realpath)
    #
    # @yield [modified, added, removed] the changed files for this root only
    # @yieldparam [Array<String>] modified the list of modified files
    # @yieldparam [Array<String>] added the list of added files
    # @yieldparam [Array<String>] removed the list of removed files
    #
    # @raise [ArgumentError] if the directory is not an approved watched root
    def subscribe(directory, &block)
      fail ArgumentError, 'a block is required' unless block

      root = _approved_root(directory)
      (@subscribers[root] ||= []) << block
      block
    end

    # @api private
    # Canonical watched directories a subscriber may be registered for.
    def approved_roots
      @backend.directories.map { |dir| Pathname.new(dir.to_s) }
    end

    # @api private
    # @return [Boolean] whether any root-scoped callbacks are registered
    def subscribers?
      @subscribers.any?
    end

    # @api private
    # Dispatches a squashed batch of root-tagged changes.
    #
    # Entries whose root cannot be confirmed against an approved watched
    # directory are logged for diagnosis and never reach a root-scoped
    # callback; they still go to the legacy shared callback so its behavior
    # and path display options stay unchanged.
    def dispatch_changes(squashed)
      tagged = _tag_roots(squashed)
      _dispatch_legacy(tagged)
      _dispatch_subscribers(tagged)
    end

    private

    def _approved_root(directory)
      root = Pathname.new(directory.to_s).realpath
      return root if @backend.directories.include?(root)

      fail ArgumentError,
           "not an approved watched directory: #{directory.inspect} " \
           "(approved roots: #{@backend.directories.map(&:to_s).inspect})"
    rescue Errno::ENOENT
      fail ArgumentError, "watched directory does not exist: #{directory.inspect}"
    end

    # Splits every change into either a confirmed root or the unknown bucket.
    def _tag_roots(squashed)
      confirmed = Hash.new { |hash, key| hash[key] = { modified: [], added: [], removed: [] } }
      unknown = { modified: [], added: [], removed: [] }

      squashed.each do |type, entries|
        entries.each do |path, root|
          if root && @backend.directories.include?(root)
            confirmed[root][type] << path
          else
            Listen.logger.warn do
              "listen: event with unconfirmable root #{root.inspect} " \
              "(#{type}: #{path.inspect}) is excluded from root-scoped callbacks"
            end
            unknown[type] << path
          end
        end
      end

      [confirmed, unknown]
    end

    def _dispatch_legacy(tagged)
      return unless @event_config.callable?

      confirmed, unknown = tagged
      merged = { modified: [], added: [], removed: [] }.tap do |result|
        confirmed.each_value do |changes|
          changes.each { |type, paths| result[type].concat(paths) }
        end
        unknown.each { |type, paths| result[type].concat(paths) }
      end
      return if merged.values.all?(&:empty?)

      @event_config.call(merged[:modified], merged[:added], merged[:removed])
    end

    def _dispatch_subscribers(tagged)
      confirmed, = tagged
      @subscribers.each do |root, callbacks|
        changes = confirmed[root]
        next if changes.nil? || changes.values.all?(&:empty?)

        callbacks.each do |callback|
          Listen::Thread.rescue_and_log('root-scoped callback') do
            callback.call(changes[:modified], changes[:added], changes[:removed])
          end
        end
      end
    end
  end
end
