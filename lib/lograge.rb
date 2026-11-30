# frozen_string_literal: true

require 'logger'
require 'lograge/version'
require 'lograge/field_policy'
require 'lograge/formatters/helpers/method_and_path'
require 'lograge/formatters/helpers/safe_json'
require 'lograge/formatters/cee'
require 'lograge/formatters/json'
require 'lograge/formatters/graylog2'
require 'lograge/formatters/key_value'
require 'lograge/formatters/key_value_deep'
require 'lograge/formatters/l2met'
require 'lograge/formatters/lines'
require 'lograge/formatters/logstash'
require 'lograge/formatters/ltsv'
require 'lograge/formatters/raw'
require 'lograge/log_subscribers/base'
require 'lograge/log_subscribers/action_cable'
require 'lograge/log_subscribers/action_controller'
require 'lograge/silent_logger'
require 'lograge/ordered_options'
require 'active_support'
require 'active_support/core_ext/module/attribute_accessors'
require 'active_support/core_ext/string/inflections'

module Lograge
  module_function

  mattr_accessor :logger, :application, :ignore_tests

  # Custom options that will be appended to log line
  #
  # Currently supported formats are:
  #  - Hash
  #  - Any object that responds to call and returns a hash
  #
  mattr_writer :custom_options
  self.custom_options = nil

  def custom_options(event)
    if @@custom_options.respond_to?(:call)
      @@custom_options.call(event)
    else
      @@custom_options
    end
  end

  # Before format allows you to change the structure of the output.
  # You've to pass in something callable
  #
  mattr_writer :before_format
  self.before_format = nil

  def before_format(data, payload)
    result = nil
    result = @@before_format.call(data, payload) if @@before_format
    result || data
  end

  # Protected fields are identity-bearing values (for example an audit actor
  # identifier) that must only be populated from an approved source. Configure
  # them as a Hash of +field name => source+, where source is one of
  # +:payload+, +:built_in+, +:custom_options+ or +:custom_payload+. A bare
  # field name (String/Symbol or Array of them) defaults to +:payload+.
  #
  # Values for a protected field from any other source are moved to a
  # +custom_<field>+ key before the formatter runs, so existing custom fields
  # keep working without being able to define the identity. Nested data that
  # would flatten onto a protected name is moved the same way.
  mattr_accessor :protected_fields
  self.protected_fields = nil

  # The diagnostics from the most recent event on the current thread,
  # describing which source supplied each protected field and what happened to
  # rejected candidates. This is an in-process, controlled view; it is never
  # added to the log line.
  def field_diagnostics
    Thread.current[:lograge_field_diagnostics]
  end

  def field_diagnostics=(diagnostics)
    Thread.current[:lograge_field_diagnostics] = diagnostics
  end

  # Optional callable that receives the field diagnostics for each event, for
  # applications that want to forward them to a separate controlled channel.
  mattr_accessor :field_diagnostics_callback
  self.field_diagnostics_callback = nil

  def record_field_diagnostics(diagnostics)
    self.field_diagnostics = diagnostics.map(&:to_h)
    callback = @@field_diagnostics_callback
    callback.call(self.field_diagnostics) if callback
    self.field_diagnostics
  end

  def field_policy
    FieldPolicy.new(@@protected_fields)
  end

  # Set conditions for events that should be ignored
  #
  # Currently supported formats are:
  #  - A single string representing a controller action, e.g. 'UsersController#sign_in'
  #  - An array of strings representing controller actions
  #  - An object that responds to call with an event argument and returns
  #    true iff the event should be ignored.
  #
  # The action ignores are given to 'ignore_actions'. The callable ignores
  # are given to 'ignore'.  Both methods can be called multiple times, which
  # just adds more ignore conditions to a list that is checked before logging.

  def ignore_actions(actions)
    ignore(lambda do |event|
             params = event.payload
             Array(actions).include?("#{controller_field(params)}##{params[:action]}")
           end)
  end

  def controller_field(params)
    params[:controller] || params[:channel_class] || params[:connection_class]
  end

  def ignore_tests
    @ignore_tests ||= []
  end

  def ignore(test)
    ignore_tests.push(test) if test
  end

  def ignore_nothing
    @ignore_tests = []
  end

  def ignore?(event)
    ignore_tests.any? { |ignore_test| ignore_test.call(event) }
  end

  # Loglines are emitted with this log level
  mattr_accessor :log_level
  self.log_level = :info

  # The emitted log format
  #
  # Currently supported formats are>
  #  - :lograge - The custom tense lograge format
  #  - :logstash - JSON formatted as a Logstash Event.
  mattr_accessor :formatter

  def remove_existing_log_subscriptions
    ActiveSupport::LogSubscriber.log_subscribers.each do |subscriber|
      case subscriber
      when ActionView::LogSubscriber
        unsubscribe(:action_view, subscriber)
      when ActionController::LogSubscriber
        unsubscribe(:action_controller, subscriber)
      end
    end

    remove_event_reporter_log_subscriptions
  end

  # Rails 8.2+ framework log subscribers inherit from
  # ActiveSupport::EventReporter::LogSubscriber and are subscribed to
  # ActiveSupport.event_reporter instead of ActiveSupport::Notifications.
  def remove_event_reporter_log_subscriptions
    rails_event_reporter_log_subscriber_classes.each do |klass|
      ActiveSupport.event_reporter.unsubscribe(klass)
    end
  end

  def rails_event_reporter_log_subscriber_classes
    return [] unless defined?(ActiveSupport::EventReporter::LogSubscriber)

    [ActionController::LogSubscriber, ActionView::LogSubscriber].select do |klass|
      klass < ActiveSupport::EventReporter::LogSubscriber
    end
  end
  private_class_method :remove_event_reporter_log_subscriptions, :rails_event_reporter_log_subscriber_classes

  def unsubscribe(component, subscriber)
    events = subscriber.public_methods(false).reject { |method| method.to_s == 'call' }
    events.each do |event|
      Lograge.notification_listeners_for("#{event}.#{component}").each do |listener|
        ActiveSupport::Notifications.unsubscribe listener if rails_log_subscriber?(listener, subscriber)
      end
    end
  end

  def rails_log_subscriber?(listener, subscriber)
    delegate = listener.instance_variable_get('@delegate')
    return true if delegate == subscriber

    # Rails 7.1+ attaches a separate ActionView::LogSubscriber::Start listener
    # alongside ActionView::LogSubscriber to log the start of template rendering.
    defined?(ActionView::LogSubscriber::Start) && delegate.is_a?(ActionView::LogSubscriber::Start)
  end

  def setup(app)
    self.application = app
    disable_rack_cache_verbose_output
    keep_original_rails_log

    attach_to_action_controller
    attach_to_action_cable if defined?(ActionCable)

    set_lograge_log_options
    setup_custom_payload
    support_deprecated_config # TODO: Remove with version 1.0
    set_formatter
    set_ignores
  end

  def set_ignores
    Lograge.ignore_actions(lograge_config.ignore_actions)
    Lograge.ignore(lograge_config.ignore_custom)
  end

  def set_formatter
    Lograge.formatter = lograge_config.formatter || Lograge::Formatters::KeyValue.new
  end

  def attach_to_action_controller
    Lograge::LogSubscribers::ActionController.attach_to :action_controller
  end

  def attach_to_action_cable
    require 'lograge/rails_ext/action_cable/channel/base'
    require 'lograge/rails_ext/action_cable/connection/base'

    Lograge::LogSubscribers::ActionCable.attach_to :action_cable
  end

  def setup_custom_payload
    return unless lograge_config.custom_payload_method.respond_to?(:call)

    base_classes = Array(lograge_config.base_controller_class)
    base_classes.map! { |klass| klass.try(:constantize) }
    base_classes << ActionController::Base if base_classes.empty?

    base_classes.each do |base_class|
      extend_base_class(base_class)
    end
  end

  def extend_base_class(klass)
    append_payload_method = klass.instance_method(:append_info_to_payload)
    custom_payload_method = lograge_config.custom_payload_method

    klass.send(:define_method, :append_info_to_payload) do |payload|
      append_payload_method.bind(self).call(payload)
      payload[:custom_payload] = custom_payload_method.call(self)
    end
  end

  def set_lograge_log_options
    Lograge.logger = lograge_config.logger
    Lograge.custom_options = lograge_config.custom_options
    Lograge.before_format = lograge_config.before_format
    Lograge.protected_fields = lograge_config.protected_fields
    Lograge.field_diagnostics_callback = lograge_config.field_diagnostics
    Lograge.log_level = lograge_config.log_level || :info
  end

  def disable_rack_cache_verbose_output
    application.config.action_dispatch.rack_cache[:verbose] = false if rack_cache_hashlike?(application)
  end

  def keep_original_rails_log
    return if lograge_config.keep_original_rails_log

    require 'lograge/rails_ext/rack/logger'

    require 'lograge/rails_ext/action_cable/server/base' if defined?(ActionCable)

    Lograge.remove_existing_log_subscriptions
  end

  def rack_cache_hashlike?(app)
    app.config.action_dispatch.rack_cache&.respond_to?(:[]=)
  end
  private_class_method :rack_cache_hashlike?

  # TODO: Remove with version 1.0

  def support_deprecated_config
    return unless lograge_config.log_format

    legacy_log_format = lograge_config.log_format
    warning = 'config.lograge.log_format is deprecated. Use config.lograge.formatter instead.'
    deprecator.warn(warning, caller)
    legacy_log_format = :key_value if legacy_log_format == :lograge
    lograge_config.formatter = "Lograge::Formatters::#{legacy_log_format.to_s.classify}".constantize.new
  end

  def lograge_config
    application.config.lograge
  end

  def deprecator
    @deprecator ||= ActiveSupport::Deprecation.new('1.0', 'Lograge')
  end

  if ::ActiveSupport::VERSION::MAJOR >= 8 ||
     (::ActiveSupport::VERSION::MAJOR >= 7 && ::ActiveSupport::VERSION::MINOR >= 1)
    def notification_listeners_for(name)
      ActiveSupport::Notifications.notifier.all_listeners_for(name)
    end
  else
    def notification_listeners_for(name)
      ActiveSupport::Notifications.notifier.listeners_for(name)
    end
  end
end

require 'lograge/railtie' if defined?(Rails)
