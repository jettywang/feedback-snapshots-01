# frozen_string_literal: true

require 'active_support/notifications'
require 'log_runtime/manager'
require 'log_runtime/native_baseline'
require 'log_runtime/gating_subscriber'
require 'lograge'

module LogRuntime
  # High level, repeatable entry point the service calls to publish a logging
  # configuration or revert to native Rails. It assembles the ordered,
  # individually-tear-down-able registration steps handed to the Manager, which
  # owns the atomic commit and partial-failure rollback.
  class Coordinator
    def initialize(rails_app:, rails_logger:, lograge_logger:, admin_logger: nil)
      # +rails_app+ is accepted to mirror the wiring a real service needs even
      # though this coordinator drives notifications rather than the app object.
      @rails_app = rails_app
      @rails_logger = rails_logger
      @lograge_logger = lograge_logger
      @framework = [
        [ActionController::LogSubscriber, :action_controller],
        [ActionView::LogSubscriber, :action_view]
      ]
      @baseline = NativeBaseline.new(
        native_logger: rails_logger, framework_subscriber_classes: @framework
      )
      @manager = Manager.new(native_baseline: @baseline, logger: admin_logger)
    end

    attr_reader :manager

    def current
      @manager.snapshot
    end

    # Publish :dual or :lean. +inject_failure_after+ simulates a registration
    # that breaks partway through.
    def publish(mode:, formatter: Lograge::Formatters::KeyValue.new,
                inject_failure_after: nil, meta: nil)
      raise ArgumentError, 'mode must be :dual or :lean' unless %i[dual lean].include?(mode)

      subscriber_class = GatingSubscriber.build
      steps = build_steps(mode, subscriber_class)

      @manager.publish(
        mode: mode, native_logger: @rails_logger, lograge_logger: @lograge_logger,
        formatter: formatter, steps: steps,
        inject_failure_after: inject_failure_after, meta: meta
      )
    end

    def revert
      @manager.revert(steps: [native_restore_step])
    end

    # Force the process back to a known native state. Used to isolate examples
    # that share the single process-wide Rails application: it detaches any
    # gating subscriber and restores the framework subscribers, tolerating an
    # already-native configuration.
    def reset!
      @manager.force_native!(@baseline)
    end

    private

    # Step 1: attach a fresh gating Lograge subscriber. Its teardown detaches
    # exactly this subclass, so a later rollback cannot remove a sibling
    # generation's listener.
    def attach_lograge_step(subscriber_class)
      step('attach_lograge_subscriber') do |ctx|
        subscriber_class.attach_to(:action_controller)
        instance = subscriber_class.subscribers.last
        ctx.subscriber = instance
        ctx.patterns.merge!(instance.patterns)
        -> { subscriber_class.detach_from(:action_controller) }
      end
    end

    # Step 2 (lean only): remove the framework ActionController/ActionView
    # subscribers so Rails stops writing its own request lines. The teardown
    # re-attaches only the subscribers this step actually removed, so it is a
    # no-op for subscribers already absent (e.g. an active lean config) and can
    # never double-register on rollback.
    def silence_native_step
      step('silence_native_subscribers') do |ctx|
        removed = @framework.select do |klass, namespace|
          present?(klass, namespace).tap do |attached|
            klass.detach_from(namespace) if attached
          end
        end
        ctx.record_listener('framework:action_controller', :removed)
        -> { removed.each { |klass, namespace| klass.attach_to(namespace) } }
      end
    end

    # Whether the framework subscriber class currently has an attached instance
    # for the given notification namespace.
    def present?(klass, namespace)
      klass.subscribers.any? { |subscriber| subscriber.instance_of?(klass) }
    end

    def native_restore_step
      step('restore_native_subscribers') do |ctx|
        @framework.each { |klass, namespace| ctx.record_listener("framework:#{namespace}", :restored) }
        -> { @framework.each { |klass, namespace| klass.detach_from(namespace) } }
      end
    end

    def build_steps(mode, subscriber_class)
      steps = [attach_lograge_step(subscriber_class)]
      steps << silence_native_step if mode == :lean
      steps
    end

    def step(name, &block)
      block.define_singleton_method(:name) { name }
      block
    end
  end
end
